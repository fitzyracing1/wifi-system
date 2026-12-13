"""Raw IEEE 802.11 + Radiotap codec and libpcap (DLT_IEEE802_11_RADIO) reader/writer.

Everything here is byte-exact and dependency free.  Frames built here open natively in
Wireshark / tcpdump.

Radiotap header written by build_radiotap() (24 bytes, present = 0x0000082F):

    off  size  field
      0     1  it_version = 0
      1     1  it_pad
      2     2  it_len (LE)
      4     4  it_present (LE)            TSFT|Flags|Rate|Channel|dBm antenna signal|Antenna
      8     8  TSFT  (us, 8-aligned)
     16     1  Flags (0x10 = FCS present at end of frame)
     17     1  Rate  (500 kbps units)
     18     2  Channel frequency (MHz)
     20     2  Channel flags
     22     1  dBm antenna signal (signed)
     23     1  Antenna index

802.11 Vendor-Specific Public Action frame (ESP-NOW style), subtype 13:

    FC(2)=D0 00 | Duration(2) | addr1=DA(6) | addr2=SA(6) | addr3=BSSID(6) | SeqCtl(2)
    Category 0x7F | OUI(3) | random(4) | IE 221: len | OUI(3) | type | payload (<=250) | FCS(4, LE CRC32)

802.11 Beacon, subtype 8:

    FC(2)=80 00 | Duration | DA=ff:ff:ff:ff:ff:ff | SA | BSSID | SeqCtl
    Timestamp(8) | Interval(2) | Capability(2) | SSID IE | Rates IE | DS-Params IE | Vendor IE 221 | FCS
"""
from __future__ import annotations

import hashlib
import struct
import zlib
from dataclasses import dataclass, field

BROADCAST = b"\xff" * 6
DEFAULT_OUI = bytes.fromhex("025749")      # locally administered "WI"
CATEGORY_VENDOR = 0x7F                      # IEEE 802.11 action category: vendor-specific
IE_SSID, IE_RATES, IE_DS, IE_VENDOR = 0, 1, 3, 221
VTYPE_ACTION = 0x04                         # vendor type byte inside the action frame's IE (same as ESP-NOW)
VTYPE_BEACON = 0x05                         # vendor type byte inside a beacon's IE
MAX_VENDOR_PAYLOAD = 250                    # bytes of system payload per vendor IE (IE length = 3+1+250 = 254)
DLT_IEEE802_11_RADIO = 127
RT_FLAG_FCS = 0x10
TYPE_MGMT, TYPE_CTRL, TYPE_DATA = 0, 1, 2
SUB_BEACON, SUB_PROBE_REQ, SUB_ACTION = 8, 4, 13
BASIC_RATES = bytes([0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24])


class FrameError(ValueError):
    """Structurally invalid radiotap / 802.11 data."""


# ------------------------------------------------------------------ helpers
def mac_bytes(s: str | bytes) -> bytes:
    if isinstance(s, (bytes, bytearray)):
        if len(s) != 6:
            raise ValueError("MAC must be 6 bytes")
        return bytes(s)
    parts = s.replace("-", ":").split(":")
    if len(parts) != 6:
        raise ValueError(f"bad MAC address {s!r}")
    return bytes(int(p, 16) for p in parts)


def mac_str(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def freq_to_channel(freq: int) -> int:
    if freq == 2484:
        return 14
    if 2412 <= freq <= 2472:
        return (freq - 2407) // 5
    if 5000 <= freq <= 5900:
        return (freq - 5000) // 5
    raise ValueError(f"unsupported frequency {freq}")


def channel_to_freq(ch: int) -> int:
    if 1 <= ch <= 13:
        return 2407 + 5 * ch
    if ch == 14:
        return 2484
    if 32 <= ch <= 177:
        return 5000 + 5 * ch
    raise ValueError(f"unsupported channel {ch}")


def crc32_fcs(data: bytes) -> bytes:
    return struct.pack("<I", zlib.crc32(data) & 0xFFFFFFFF)


def airtime_us(nbytes: int, rate_500k: int = 12) -> int:
    """Rough OFDM airtime: 20 us PLCP preamble/header + payload bits at the PHY rate."""
    mbps = rate_500k / 2
    return 20 + int(-(-nbytes * 8 // mbps))


# ------------------------------------------------------------------ radiotap
# bit -> (alignment, size) for the fields we know how to skip over
_RT_FIELDS = {0: (8, 8), 1: (1, 1), 2: (1, 1), 3: (2, 4), 4: (2, 2), 5: (1, 1), 6: (1, 1), 7: (2, 2),
              8: (2, 2), 9: (2, 2), 10: (1, 1), 11: (1, 1), 12: (1, 1), 13: (1, 1), 14: (2, 2),
              15: (2, 2), 16: (1, 1), 17: (1, 1), 18: (4, 8), 19: (1, 3), 20: (4, 8), 21: (2, 12)}
CHAN_OFDM, CHAN_2GHZ, CHAN_5GHZ, CHAN_CCK = 0x0040, 0x0080, 0x0100, 0x0020


@dataclass
class Radiotap:
    length: int
    present: int
    tsft: int | None = None
    flags: int | None = None
    rate: int | None = None
    freq: int | None = None
    chan_flags: int | None = None
    signal_dbm: int | None = None
    antenna: int | None = None

    @property
    def has_fcs(self) -> bool:
        return bool(self.flags is not None and self.flags & RT_FLAG_FCS)


def build_radiotap(freq: int = 2437, signal_dbm: int = -40, rate: int = 12, tsft: int = 0,
                   fcs: bool = True, antenna: int = 0) -> bytes:
    present = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 5) | (1 << 11)
    chan_flags = (CHAN_2GHZ if freq < 3000 else CHAN_5GHZ) | CHAN_OFDM
    flags = RT_FLAG_FCS if fcs else 0
    body = struct.pack("<QBBHHbB", tsft & 0xFFFFFFFFFFFFFFFF, flags, rate & 0xFF, freq, chan_flags,
                       max(-128, min(127, int(signal_dbm))), antenna & 0xFF)
    return struct.pack("<BBHI", 0, 0, 8 + len(body), present) + body


def parse_radiotap(data: bytes) -> Radiotap:
    if len(data) < 8:
        raise FrameError("radiotap: truncated header")
    ver, _pad, length, present = struct.unpack("<BBHI", data[:8])
    if ver != 0:
        raise FrameError(f"radiotap: unsupported version {ver}")
    if length < 8 or length > len(data):
        raise FrameError("radiotap: bad length")
    rt = Radiotap(length=length, present=present)
    off, word = 8, present
    while word & (1 << 31):                    # extended present bitmaps
        if off + 4 > length:
            raise FrameError("radiotap: truncated present words")
        (word,) = struct.unpack("<I", data[off:off + 4])
        off += 4
    for bit in range(0, 29):
        if not present & (1 << bit):
            continue
        if bit not in _RT_FIELDS:
            break                              # unknown field: size unknown, stop (length still valid)
        align, size = _RT_FIELDS[bit]
        off = (off + align - 1) & ~(align - 1)
        if off + size > length:
            raise FrameError("radiotap: field overruns header")
        chunk = data[off:off + size]
        if bit == 0:
            rt.tsft = struct.unpack("<Q", chunk)[0]
        elif bit == 1:
            rt.flags = chunk[0]
        elif bit == 2:
            rt.rate = chunk[0]
        elif bit == 3:
            rt.freq, rt.chan_flags = struct.unpack("<HH", chunk)
        elif bit == 5:
            rt.signal_dbm = struct.unpack("<b", chunk)[0]
        elif bit == 11:
            rt.antenna = chunk[0]
        off += size
    return rt


# ------------------------------------------------------------------ 802.11 build
def _hdr(subtype: int, ftype: int, dst: bytes, src: bytes, bssid: bytes, seq: int,
         retry: bool = False, duration: int = 0) -> bytes:
    fc0 = (subtype << 4) | (ftype << 2)            # protocol version 0
    fc1 = 0x08 if retry else 0
    return (struct.pack("<BBH", fc0, fc1, duration) + dst + src + bssid
            + struct.pack("<H", (seq & 0xFFF) << 4))


def vendor_ie(oui: bytes, vtype: int, payload: bytes) -> bytes:
    if len(oui) != 3:
        raise ValueError("OUI must be 3 bytes")
    if len(payload) > MAX_VENDOR_PAYLOAD:
        raise ValueError(f"vendor payload {len(payload)} > {MAX_VENDOR_PAYLOAD}")
    body = oui + bytes([vtype]) + payload
    return bytes([IE_VENDOR, len(body)]) + body


def build_action(src: bytes, dst: bytes, bssid: bytes, seq: int, payload: bytes,
                 oui: bytes = DEFAULT_OUI, rand: bytes | None = None, retry: bool = False) -> bytes:
    """Vendor-Specific Public Action frame (without FCS)."""
    if rand is None:
        rand = hashlib.sha256(src + struct.pack(">H", seq & 0xFFFF) + payload).digest()[:4]
    body = bytes([CATEGORY_VENDOR]) + oui + rand + vendor_ie(oui, VTYPE_ACTION, payload)
    return _hdr(SUB_ACTION, TYPE_MGMT, dst, src, bssid, seq, retry) + body


def build_beacon(src: bytes, ssid: str | bytes, seq: int, tsf_us: int = 0, channel: int = 6,
                 vendor: tuple[bytes, int, bytes] | None = None, bssid: bytes | None = None,
                 interval_tu: int = 100, capability: int = 0x0401) -> bytes:
    """802.11 Beacon (without FCS) with optional vendor IE (oui, vendor_type, payload)."""
    s = ssid.encode() if isinstance(ssid, str) else bytes(ssid)
    if len(s) > 32:
        raise ValueError("SSID longer than 32 bytes")
    body = struct.pack("<QHH", tsf_us & 0xFFFFFFFFFFFFFFFF, interval_tu, capability)
    body += bytes([IE_SSID, len(s)]) + s
    body += bytes([IE_RATES, len(BASIC_RATES)]) + BASIC_RATES
    body += bytes([IE_DS, 1, channel])
    if vendor is not None:
        body += vendor_ie(*vendor)
    return _hdr(SUB_BEACON, TYPE_MGMT, BROADCAST, src, bssid or src, seq) + body


def build_probe_request(src: bytes, ssid: str, seq: int) -> bytes:
    s = ssid.encode()
    body = bytes([IE_SSID, len(s)]) + s + bytes([IE_RATES, len(BASIC_RATES)]) + BASIC_RATES
    return _hdr(SUB_PROBE_REQ, TYPE_MGMT, BROADCAST, src, BROADCAST, seq) + body


def build_qos_data(src: bytes, dst: bytes, bssid: bytes, seq: int, payload: bytes) -> bytes:
    """QoS Data (to-DS=0, from-DS=0 style): a stand-in for somebody else's encrypted traffic."""
    fc0 = (8 << 4) | (TYPE_DATA << 2)
    return (struct.pack("<BBH", fc0, 0x40, 0) + dst + src + bssid + struct.pack("<H", (seq & 0xFFF) << 4)
            + b"\x00\x00" + payload)


def build_ack(ra: bytes) -> bytes:
    return struct.pack("<BBH", (13 << 4) | (TYPE_CTRL << 2), 0, 0) + ra


def build_packet(dot11: bytes, freq: int = 2437, signal_dbm: int = -40, rate: int = 12,
                 tsft: int = 0, fcs: bool = True) -> bytes:
    """Radiotap + 802.11 frame (+ FCS)."""
    return build_radiotap(freq, signal_dbm, rate, tsft, fcs) + dot11 + (crc32_fcs(dot11) if fcs else b"")


# ------------------------------------------------------------------ 802.11 parse
@dataclass
class Dot11Frame:
    ftype: int
    subtype: int
    flags: int
    kind: str                       # action | beacon | probe_req | data | ctrl | mgmt
    addr1: bytes = b""
    addr2: bytes = b""
    addr3: bytes = b""
    seq: int = 0
    frag: int = 0
    body: bytes = b""
    ies: list = field(default_factory=list)       # [(id, bytes)]
    category: int | None = None
    action_oui: bytes | None = None
    vendor_oui: bytes | None = None
    vendor_type: int | None = None
    vendor_payload: bytes | None = None
    ssid: str | None = None
    channel: int | None = None
    tsf: int | None = None

    @property
    def retry(self) -> bool:
        return bool(self.flags & 0x08)


def parse_ies(data: bytes) -> list[tuple[int, bytes]]:
    out, pos = [], 0
    while pos < len(data):
        if pos + 2 > len(data):
            raise FrameError("IE: truncated header")
        eid, ln = data[pos], data[pos + 1]
        if pos + 2 + ln > len(data):
            raise FrameError("IE: length overruns frame")
        out.append((eid, data[pos + 2:pos + 2 + ln]))
        pos += 2 + ln
    return out


def _apply_vendor(fr: Dot11Frame) -> None:
    for eid, d in fr.ies:
        if eid == IE_VENDOR and len(d) >= 4 and fr.vendor_oui is None:
            fr.vendor_oui, fr.vendor_type, fr.vendor_payload = d[:3], d[3], d[4:]
        elif eid == IE_SSID and fr.ssid is None:
            fr.ssid = d.decode("utf-8", "replace")
        elif eid == IE_DS and len(d) == 1:
            fr.channel = d[0]


def parse_dot11(data: bytes) -> Dot11Frame:
    """Parse an 802.11 frame WITHOUT FCS."""
    if len(data) < 10:
        raise FrameError("802.11: frame shorter than 10 bytes")
    fc0, fc1 = data[0], data[1]
    if fc0 & 0x03:
        raise FrameError("802.11: unsupported protocol version")
    ftype, subtype = (fc0 >> 2) & 3, fc0 >> 4
    if ftype == TYPE_CTRL:
        fr = Dot11Frame(ftype, subtype, fc1, "ctrl", addr1=data[4:10])
        if len(data) >= 16:
            fr.addr2 = data[10:16]
        return fr
    if len(data) < 24:
        raise FrameError("802.11: truncated MAC header")
    a1, a2, a3 = data[4:10], data[10:16], data[16:22]
    (sc,) = struct.unpack("<H", data[22:24])
    fr = Dot11Frame(ftype, subtype, fc1, "mgmt" if ftype == TYPE_MGMT else "data", a1, a2, a3,
                    sc >> 4, sc & 0xF, data[24:])
    if ftype == TYPE_DATA:
        return fr
    if ftype != TYPE_MGMT:
        raise FrameError("802.11: reserved frame type")
    if subtype == SUB_ACTION:
        fr.kind = "action"
        fr.category = fr.body[0] if fr.body else None
        if fr.category == CATEGORY_VENDOR:
            if len(fr.body) < 8:
                raise FrameError("action: truncated vendor header")
            fr.action_oui = fr.body[1:4]
            fr.ies = parse_ies(fr.body[8:])
            _apply_vendor(fr)
            if fr.vendor_oui is None:
                raise FrameError("action: vendor action without vendor IE")
    elif subtype == SUB_BEACON:
        fr.kind = "beacon"
        if len(fr.body) < 12:
            raise FrameError("beacon: truncated fixed fields")
        fr.tsf = struct.unpack("<Q", fr.body[:8])[0]
        fr.ies = parse_ies(fr.body[12:])
        _apply_vendor(fr)
    elif subtype == SUB_PROBE_REQ:
        fr.kind = "probe_req"
        fr.ies = parse_ies(fr.body)
        _apply_vendor(fr)
    return fr


@dataclass
class Packet:
    rt: Radiotap
    frame: Dot11Frame
    fcs_ok: bool | None             # None: capture carried no FCS
    dot11: bytes                    # 802.11 frame without FCS
    raw: bytes


def split_packet(raw: bytes) -> tuple[Radiotap, bytes, bool | None]:
    """-> (radiotap, 802.11 frame without FCS, fcs_ok)."""
    rt = parse_radiotap(raw)
    body = raw[rt.length:]
    if rt.has_fcs:
        if len(body) < 14:
            raise FrameError("802.11: frame too short for FCS")
        ok = body[-4:] == crc32_fcs(body[:-4])
        return rt, body[:-4], ok
    return rt, body, None


def decode_packet(raw: bytes) -> Packet:
    rt, dot11, ok = split_packet(raw)
    if ok is False:
        # bad FCS: headers cannot be trusted, so do not parse beyond the radiotap
        return Packet(rt, Dot11Frame(-1, -1, 0, "corrupt"), False, dot11, raw)
    return Packet(rt, parse_dot11(dot11), ok, dot11, raw)


def fix_fcs(raw: bytes) -> bytes:
    """Recompute the trailing FCS of a radiotap packet (models an attacker who repairs the FCS)."""
    rt = parse_radiotap(raw)
    body = raw[rt.length:-4]
    return raw[:rt.length] + body + crc32_fcs(body)


# ------------------------------------------------------------------ pcap
PCAP_MAGIC_US, PCAP_MAGIC_NS = 0xA1B2C3D4, 0xA1B23C4D


class PcapError(ValueError):
    pass


class PcapWriter:
    """Classic libpcap file, little-endian, microsecond timestamps, linktype 127."""

    def __init__(self, path: str, linktype: int = DLT_IEEE802_11_RADIO, snaplen: int = 65535):
        self.f = open(path, "wb")
        self.f.write(struct.pack("<IHHiIII", PCAP_MAGIC_US, 2, 4, 0, 0, snaplen, linktype))
        self.count = 0

    def write(self, pkt: bytes, ts: float = 0.0) -> None:
        sec = int(ts)
        usec = int(round((ts - sec) * 1_000_000))
        if usec >= 1_000_000:
            sec, usec = sec + 1, usec - 1_000_000
        self.f.write(struct.pack("<IIII", sec, usec, len(pkt), len(pkt)) + pkt)
        self.count += 1

    def close(self) -> None:
        self.f.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def write_pcap(path: str, packets: list[bytes], t0: float = 1_700_000_000.0, step: float = 0.001) -> int:
    with PcapWriter(path) as w:
        for i, p in enumerate(packets):
            ts = t0 + i * step
            try:
                rt = parse_radiotap(p)
                if rt.tsft:
                    ts = t0 + rt.tsft / 1e6
            except FrameError:
                pass
            w.write(p, ts)
        return w.count


def read_pcap(path: str, expect_linktype: int | None = DLT_IEEE802_11_RADIO) -> list[tuple[float, bytes]]:
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 24:
        raise PcapError("pcap: truncated global header")
    magic = struct.unpack("<I", data[:4])[0]
    if magic in (PCAP_MAGIC_US, PCAP_MAGIC_NS):
        e = "<"
    elif struct.unpack(">I", data[:4])[0] in (PCAP_MAGIC_US, PCAP_MAGIC_NS):
        e = ">"
        magic = struct.unpack(">I", data[:4])[0]
    else:
        raise PcapError("pcap: bad magic")
    _maj, _min, _tz, _sig, _snap, link = struct.unpack(e + "HHiIII", data[4:24])
    if expect_linktype is not None and link != expect_linktype:
        raise PcapError(f"pcap: linktype {link}, expected {expect_linktype}")
    div = 1e9 if magic == PCAP_MAGIC_NS else 1e6
    out, pos = [], 24
    while pos < len(data):
        if pos + 16 > len(data):
            raise PcapError("pcap: truncated record header")
        sec, frac, incl, _orig = struct.unpack(e + "IIII", data[pos:pos + 16])
        pos += 16
        if pos + incl > len(data):
            raise PcapError("pcap: truncated record")
        out.append((sec + frac / div, data[pos:pos + incl]))
        pos += incl
    return out


def pcap_linktype(path: str) -> int:
    with open(path, "rb") as f:
        h = f.read(24)
    e = "<" if struct.unpack("<I", h[:4])[0] in (PCAP_MAGIC_US, PCAP_MAGIC_NS) else ">"
    return struct.unpack(e + "I", h[20:24])[0]

import shutil
import struct
import subprocess
import zlib

import pytest

from wifi_system import wifi80211 as w

SRC, DST = w.mac_bytes("02:57:49:00:00:02"), w.mac_bytes("02:57:49:00:00:01")


def test_mac_and_channel_helpers():
    assert w.mac_str(w.mac_bytes("AA-bb-cc-00-11-22")) == "aa:bb:cc:00:11:22"
    with pytest.raises(ValueError):
        w.mac_bytes("aa:bb")
    assert [w.freq_to_channel(f) for f in (2412, 2437, 2462, 2484, 5180)] == [1, 6, 11, 14, 36]
    assert [w.channel_to_freq(c) for c in (1, 6, 11, 14, 36)] == [2412, 2437, 2462, 2484, 5180]


def test_radiotap_byte_layout():
    rt = w.build_radiotap(freq=2437, signal_dbm=-47, rate=12, tsft=0x0102030405060708)
    assert len(rt) == 24
    ver, pad, length, present = struct.unpack("<BBHI", rt[:8])
    assert (ver, pad, length) == (0, 0, 24)
    assert present == 0x0000082F                      # TSFT|Flags|Rate|Channel|dBm signal|Antenna
    assert rt[8:16] == bytes.fromhex("0807060504030201")      # TSFT, LE, 8-aligned
    assert rt[16] == w.RT_FLAG_FCS and rt[17] == 12
    assert struct.unpack("<HH", rt[18:22]) == (2437, w.CHAN_2GHZ | w.CHAN_OFDM)
    assert struct.unpack("<b", rt[22:23])[0] == -47


def test_radiotap_parse_roundtrip_and_5ghz():
    p = w.parse_radiotap(w.build_radiotap(5180, -60, 24, 12345, fcs=False) + b"payload")
    assert (p.freq, p.signal_dbm, p.rate, p.tsft, p.length, p.has_fcs) == (5180, -60, 24, 12345, 24, False)
    assert p.chan_flags & w.CHAN_5GHZ


def test_radiotap_parser_skips_fields_with_alignment():
    # fields in bit order: Flags(1) | pad | Channel(3, 2-aligned) | dBm noise(6) | Antenna(11) | MCS(19, 3 bytes)
    present = (1 << 1) | (1 << 3) | (1 << 6) | (1 << 11) | (1 << 19)
    body = bytes([0x10, 0]) + struct.pack("<HH", 2462, 0x80) + bytes([0xA0, 2]) + bytes([0x1F, 0, 7])
    raw = struct.pack("<BBHI", 0, 0, 8 + len(body), present) + body
    p = w.parse_radiotap(raw)
    assert (p.flags, p.freq, p.antenna, p.has_fcs) == (0x10, 2462, 2, True)


def test_radiotap_rejects_garbage():
    for bad in (b"", b"\x00\x00\x08", struct.pack("<BBHI", 1, 0, 8, 0), struct.pack("<BBHI", 0, 0, 99, 0),
                struct.pack("<BBHI", 0, 0, 9, 1 << 3) + b"\x00"):
        with pytest.raises(w.FrameError):
            w.parse_radiotap(bad)


def test_action_frame_byte_layout_and_fcs():
    payload = bytes(range(100))
    d11 = w.build_action(SRC, DST, SRC, seq=0x123, payload=payload, rand=b"\xde\xad\xbe\xef")
    assert d11[0] == 0xD0 and d11[1] == 0x00                      # mgmt, subtype 13 (Action)
    assert d11[4:10] == DST and d11[10:16] == SRC and d11[16:22] == SRC
    assert struct.unpack("<H", d11[22:24])[0] == 0x123 << 4
    assert d11[24] == 0x7F                                         # vendor-specific category
    assert d11[25:28] == w.DEFAULT_OUI and d11[28:32] == b"\xde\xad\xbe\xef"
    assert d11[32] == 221 and d11[33] == 3 + 1 + len(payload)
    assert d11[34:37] == w.DEFAULT_OUI and d11[37] == w.VTYPE_ACTION and d11[38:] == payload
    pkt = w.build_packet(d11)
    assert pkt[-4:] == struct.pack("<I", zlib.crc32(d11))
    pk = w.decode_packet(pkt)
    assert pk.fcs_ok is True and pk.frame.kind == "action"
    f = pk.frame
    assert (f.addr1, f.addr2, f.addr3, f.seq) == (DST, SRC, SRC, 0x123)
    assert f.category == 0x7F and f.vendor_oui == w.DEFAULT_OUI and f.vendor_payload == payload


def test_vendor_ie_holds_250_bytes_not_251():
    d = w.build_action(SRC, DST, SRC, 1, b"x" * 250)
    assert w.decode_packet(w.build_packet(d)).frame.vendor_payload == b"x" * 250
    assert d[33] == 254
    with pytest.raises(ValueError):
        w.build_action(SRC, DST, SRC, 1, b"x" * 251)


def test_beacon_byte_layout():
    d11 = w.build_beacon(SRC, "lab-net", seq=7, tsf_us=0x1122334455, channel=11,
                         vendor=(w.DEFAULT_OUI, w.VTYPE_BEACON, b"hello"))
    assert d11[0] == 0x80 and d11[1] == 0
    assert d11[4:10] == w.BROADCAST and d11[10:16] == SRC and d11[16:22] == SRC
    assert struct.unpack("<QHH", d11[24:36]) == (0x1122334455, 100, 0x0401)
    assert d11[36:38] == b"\x00\x07" and d11[38:45] == b"lab-net"
    pk = w.decode_packet(w.build_packet(d11))
    f = pk.frame
    assert f.kind == "beacon" and f.ssid == "lab-net" and f.channel == 11 and f.tsf == 0x1122334455
    assert (f.vendor_oui, f.vendor_type, f.vendor_payload) == (w.DEFAULT_OUI, w.VTYPE_BEACON, b"hello")
    assert [i for i, _ in f.ies] == [0, 1, 3, 221]
    with pytest.raises(ValueError):
        w.build_beacon(SRC, "x" * 33, 1)


def test_fcs_detects_every_single_bit_flip():
    pkt = w.build_packet(w.build_action(SRC, DST, SRC, 5, b"payload!" * 4))
    rt = w.parse_radiotap(pkt).length
    for bit in range((len(pkt) - rt) * 8):
        b = bytearray(pkt)
        b[rt + bit // 8] ^= 1 << (bit % 8)
        assert w.decode_packet(bytes(b)).fcs_ok is False
    assert w.decode_packet(pkt).fcs_ok is True
    assert w.decode_packet(w.fix_fcs(bytes(b))).fcs_ok is True


def test_background_frame_types_parse():
    mac = w.mac_bytes("aa:bb:cc:dd:ee:ff")
    for d11, kind in [(w.build_probe_request(mac, "wifi", 3), "probe_req"),
                      (w.build_qos_data(mac, DST, DST, 4, b"x" * 40), "data"), (w.build_ack(DST), "ctrl")]:
        assert w.decode_packet(w.build_packet(d11)).frame.kind == kind


def test_malformed_frames_raise():
    rt = w.build_radiotap()
    for body in (b"\xd0\x00", b"\xd0\x00" + b"\x00" * 22 + b"\x7f\x01\x02", b"\x01\x00" + b"\x00" * 30):
        with pytest.raises(w.FrameError):
            w.decode_packet(rt + body + w.crc32_fcs(body))
    bad_ie = w.build_beacon(SRC, "a", 1)[:-1] + b"\x00"
    ie_trunc = bad_ie + b"\xdd\x40ab"
    with pytest.raises(w.FrameError):
        w.decode_packet(w.build_packet(ie_trunc))


def test_pcap_roundtrip_and_header_bytes(tmp_path):
    pkts = [w.build_packet(w.build_action(SRC, DST, SRC, i, bytes([i]) * 20), tsft=i * 1000) for i in range(5)]
    p = tmp_path / "a.pcap"
    assert w.write_pcap(str(p), pkts, t0=1_700_000_000.0) == 5
    raw = p.read_bytes()
    assert raw[:4] == bytes.fromhex("d4c3b2a1")                       # LE microsecond magic
    assert struct.unpack("<HHiIII", raw[4:24]) == (2, 4, 0, 0, 65535, 127)
    assert w.pcap_linktype(str(p)) == w.DLT_IEEE802_11_RADIO == 127
    recs = w.read_pcap(str(p))
    assert [r for _, r in recs] == pkts
    assert recs[3][0] == pytest.approx(1_700_000_000.0 + 0.003, abs=1e-6)


def test_pcap_variants_and_errors(tmp_path):
    pkt = w.build_packet(w.build_ack(DST))
    be = tmp_path / "be.pcap"                                  # big-endian writer
    be.write_bytes(struct.pack(">IHHiIII", w.PCAP_MAGIC_US, 2, 4, 0, 0, 65535, 127)
                   + struct.pack(">IIII", 10, 500000, len(pkt), len(pkt)) + pkt)
    assert w.read_pcap(str(be)) == [(10.5, pkt)]
    ns = tmp_path / "ns.pcap"                                  # nanosecond resolution
    ns.write_bytes(struct.pack("<IHHiIII", w.PCAP_MAGIC_NS, 2, 4, 0, 0, 65535, 127)
                   + struct.pack("<IIII", 10, 250000000, len(pkt), len(pkt)) + pkt)
    assert w.read_pcap(str(ns))[0][0] == 10.25
    eth = tmp_path / "eth.pcap"
    eth.write_bytes(struct.pack("<IHHiIII", w.PCAP_MAGIC_US, 2, 4, 0, 0, 65535, 1))
    with pytest.raises(w.PcapError):
        w.read_pcap(str(eth))
    assert w.read_pcap(str(eth), expect_linktype=None) == []
    junk = tmp_path / "junk"
    junk.write_bytes(b"not a pcap at all, definitely not")
    with pytest.raises(w.PcapError):
        w.read_pcap(str(junk))
    trunc = tmp_path / "trunc.pcap"
    good = tmp_path / "g.pcap"
    w.write_pcap(str(good), [pkt])
    trunc.write_bytes(good.read_bytes()[:-3])
    with pytest.raises(w.PcapError):
        w.read_pcap(str(trunc))


@pytest.mark.skipif(shutil.which("tcpdump") is None, reason="tcpdump not installed")
def test_tcpdump_reads_our_pcap(tmp_path):
    from wifi_system.node import Node
    from wifi_system.protocol import Identity, MsgType
    n = Node(":memory:", Identity.generate("n"), "02:57:49:00:00:01")
    _, pk = n.request(MsgType.SET, [b"k", b"v" * 400], "02:57:49:00:00:02")
    pk.append(n.beacon_packet("x"))
    p = tmp_path / "t.pcap"
    w.write_pcap(str(p), pk)
    r = subprocess.run(["tcpdump", "-e", "-n", "-r", str(p)], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    assert "802.11" in r.stdout or "Beacon" in r.stdout or "Action" in r.stdout
    assert "02:57:49:00:00:02" in r.stdout and "wifisys-n" in r.stdout
    assert len([ln for ln in r.stdout.splitlines() if ln.strip()]) == len(pk)


def test_scapy_cross_check_if_available(tmp_path):
    scapy = pytest.importorskip("scapy.all")
    from wifi_system.node import Node
    from wifi_system.protocol import Identity, MsgType
    n = Node(":memory:", Identity.generate("n"), "02:57:49:00:00:01")
    _, pk = n.request(MsgType.SET, [b"k", b"v" * 400], "02:57:49:00:00:02")
    pk.append(n.beacon_packet("x"))
    p = tmp_path / "t.pcap"
    w.write_pcap(str(p), pk)
    got = scapy.rdpcap(str(p))
    assert len(got) == len(pk)
    for g in got[:-1]:
        assert g[scapy.RadioTap].ChannelFrequency == 2437 and g.haslayer(scapy.Dot11FCS)
        assert g[scapy.Dot11FCS].subtype == 13 and g[scapy.Dot11FCS].addr1 == "02:57:49:00:00:02"
    assert got[-1].haslayer(scapy.Dot11Beacon) and got[-1][scapy.Dot11Beacon].network_stats()["ssid"] == "wifisys-n"
    for g, raw in zip(got, pk):
        assert g[scapy.Dot11FCS].fcs == struct.unpack("<I", raw[-4:])[0]

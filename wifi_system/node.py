"""A Wi-Fi-signal node: identity + MAC + runtime, speaking only raw 802.11 frames.

process_packet() is the whole ingest pipeline (every drop reason has a telemetry counter):

    radiotap/802.11 parse ........ malformed
    FCS check .................... fcs_fail
    not a vendor action / beacon,
      not addressed to us ........ dropped_bg   (other networks' traffic)
    OUI mismatch ................. bad_oui
    protocol CRC / structure ..... malformed
    sender key lookup ............ untrusted
    Ed25519 (binds SA + DA) ...... bad_sig
    sequence freshness ........... replay
    reassembly (dup chunks) ...... dup_chunks
    -> execute command, emit signed Action reply frames (cached for retransmit)
"""
from __future__ import annotations

import json
import os
import struct
import time
from dataclasses import dataclass
from typing import Callable

from . import wifi80211 as w
from .protocol import (MAX_CHUNK, MAX_MESSAGE, Identity, MsgType, ProtocolError, Reassembler, chunk_message,
                       pack_frame, verify_frame)
from .runtime import OK, STATUS_NAMES, TOO_LARGE, Runtime, pack_args

IDENTITY_FILE = "identity.json"


@dataclass
class Response:
    node_id: int
    req_seq: int
    msg_type: int
    status: int
    data: bytes
    attempts: int = 1

    @property
    def ok(self) -> bool:
        return self.status == OK

    @property
    def status_name(self) -> str:
        return STATUS_NAMES.get(self.status, str(self.status))


class Node:
    def __init__(self, state_dir: str, identity: Identity, mac: bytes | str, *, oui: bytes = w.DEFAULT_OUI,
                 ssid: str | None = None, freq: int = 2437, rate: int = 12, tx_power_dbm: int = 15,
                 clock: Callable[[], float] = time.time):
        self.rt = Runtime(state_dir, identity.name, clock)
        self.ident = identity
        self.mac = w.mac_bytes(mac)
        self.oui, self.freq, self.rate, self.tx_power = oui, freq, rate, tx_power_dbm
        self.ssid = (ssid or f"wifisys-{identity.name}")[:32]
        self.clock = clock
        self.state_dir = state_dir
        self.reasm = Reassembler()
        self.events: list[dict] = []
        self.responses: dict[tuple[int, int], Response] = {}
        self.reply_cache: dict[tuple[int, int], list[bytes]] = {}
        self._burst: set[tuple[int, int]] = set()
        self._d11seq = int.from_bytes(self.mac[-2:], "big") & 0xFFF

    # ---------------------------------------------------------------- lifecycle
    @classmethod
    def create(cls, state_dir: str, name: str, mac: str, identity: Identity | None = None, **kw) -> "Node":
        os.makedirs(state_dir, exist_ok=True)
        ident = identity or Identity.generate(name)
        ident.name = name
        ident.save(os.path.join(state_dir, IDENTITY_FILE), {"mac": mac})
        return cls(state_dir, ident, mac, **kw)

    @classmethod
    def load(cls, state_dir: str, **kw) -> "Node":
        path = os.path.join(state_dir, IDENTITY_FILE)
        with open(path) as f:
            doc = json.load(f)
        ident = Identity.from_seed(bytes.fromhex(doc["private"]), doc.get("name", "node"))
        return cls(state_dir, ident, doc["mac"], **kw)

    def close(self) -> None:
        self.rt.close()

    @property
    def node_id(self) -> int:
        return self.ident.node_id

    def trust(self, name: str, public: bytes) -> int:
        return self.rt.trust(name, public)

    def counters(self) -> dict[str, int]:
        return self.rt.counters()

    # ---------------------------------------------------------------- tx
    def _next_d11seq(self) -> int:
        self._d11seq = (self._d11seq + 1) & 0xFFF
        return self._d11seq

    def _tsft(self) -> int:
        return int(self.clock() * 1_000_000)

    def _packets(self, msg_type: int, payload: bytes, dst: bytes) -> tuple[int, list[bytes]]:
        seq = self.rt.next_tx_seq()
        out = []
        for f in chunk_message(self.ident, self.mac, dst, msg_type, seq, payload):
            d11 = w.build_action(self.mac, dst, self.mac, self._next_d11seq(), f, self.oui)
            out.append(w.build_packet(d11, self.freq, -30, self.rate, self._tsft()))
        self.rt.bump("frames_tx", len(out))
        return seq, out

    def request(self, msg_type: int, args: list[bytes] | None = None, dst: bytes | str = w.BROADCAST,
                raw_payload: bytes | None = None) -> tuple[int, list[bytes]]:
        """Build the signed Action frames of one command.  Returns (seq, packets); resend the same
        packets to retransmit (the node de-duplicates by sequence number)."""
        payload = raw_payload if raw_payload is not None else (pack_args(args) if args else b"")
        seq, pkts = self._packets(msg_type, payload, w.mac_bytes(dst))
        self.rt.commit()
        return seq, pkts

    def beacon_packet(self, alert: str | None = None) -> bytes:
        payload = self.rt.beacon_payload(MAX_CHUNK, alert)
        seq = self.rt.next_tx_seq()
        frame = pack_frame(self.ident, self.mac, w.BROADCAST, MsgType.ANNOUNCE, seq, 0, 1, payload)
        tsf = self._tsft()
        d11 = w.build_beacon(self.mac, self.ssid, self._next_d11seq(), tsf, w.freq_to_channel(self.freq),
                             vendor=(self.oui, w.VTYPE_BEACON, frame))
        self.rt.bump("beacons_tx")
        self.rt.commit()
        return w.build_packet(d11, self.freq, -30, self.rate, tsf)

    # ---------------------------------------------------------------- rx
    def _ev(self, kind: str, what: str, **kw) -> None:
        self.events.append({"kind": kind, "what": what, **kw})
        if len(self.events) > 5000:
            del self.events[:1000]

    def _reject(self, counter: str, why: str) -> list[bytes]:
        self.rt.bump(counter)
        self._ev("reject", counter, why=why)
        return []

    def process_batch(self, packets: list[bytes]) -> list[bytes]:
        self._burst.clear()
        out: list[bytes] = []
        for p in packets:
            out += self.process_packet(p)
        self.rt.commit()
        return out

    def process_packet(self, raw: bytes) -> list[bytes]:
        rt = self.rt
        rt.bump("air_rx")
        try:
            pk = w.decode_packet(raw)
        except w.FrameError as e:
            return self._reject("malformed", str(e))
        if pk.fcs_ok is False:
            return self._reject("fcs_fail", "bad 802.11 FCS")
        f = pk.frame
        if f.kind == "action":
            if f.category != w.CATEGORY_VENDOR or f.addr1 not in (self.mac, w.BROADCAST):
                return self._reject("dropped_bg", "foreign or not addressed to us")
            if f.action_oui != self.oui or f.vendor_oui != self.oui:
                return self._reject("bad_oui", f"oui {(f.vendor_oui or b'').hex()}")
        elif f.kind == "beacon":
            if f.vendor_oui != self.oui or f.vendor_type != w.VTYPE_BEACON:
                return self._reject("dropped_bg", f"beacon ssid={f.ssid!r}")
        else:
            return self._reject("dropped_bg", f.kind)
        try:
            frame = verify_frame(f.vendor_payload, f.addr2, f.addr1, rt.trusted())
        except ProtocolError as e:
            return self._reject(e.counter, str(e))
        rt.bump("frames_rx")
        nid = frame.node_id
        if frame.msg_type == MsgType.ANNOUNCE:
            return self._on_beacon(frame, f, pk)
        state = rt.seq_state(nid, frame.seq)
        if state != "new":
            rt.bump("replay")
            self._ev("reject", "replay", node=f"{nid:08x}", seq=frame.seq, state=state)
            key = (nid, frame.seq)
            if state == "dup" and key in self.reply_cache and key not in self._burst:
                self._burst.add(key)
                rt.bump("reply_retx")
                return list(self.reply_cache[key])
            return []
        before = self.reasm.duplicates
        msg = self.reasm.add(frame)
        if self.reasm.duplicates != before:
            rt.bump("dup_chunks")
        if msg is None:
            return []
        rt.accept_seq(nid, msg.seq)
        rt.bump("msgs_ok")
        return self._dispatch(msg, f.addr2, pk)

    def _on_beacon(self, frame, f, pk) -> list[bytes]:
        nid = frame.node_id
        st = self.rt.accept_beacon_seq(nid, frame.seq)
        if st == "dup":
            self.rt.bump("dup_beacons")
            return []
        if st == "old":
            return self._reject("replay", "old beacon")
        self.rt.record_beacon(nid, frame.seq, frame.payload)
        self.rt.bump("beacons_rx")
        try:
            state = json.loads(frame.payload)
        except ValueError:
            state = {"raw": frame.payload.hex()}
        self._ev("beacon", "beacon", node=f"{nid:08x}", ssid=f.ssid, src=w.mac_str(f.addr2),
                 rssi=pk.rt.signal_dbm, state=state)
        return []

    def _dispatch(self, msg, src: bytes, pk) -> list[bytes]:
        nid, mt = msg.node_id, msg.msg_type
        if mt & 0x80:                                   # a response to something we sent
            if len(msg.payload) < 3:
                return self._reject("malformed", "short response")
            (req_seq,) = struct.unpack(">H", msg.payload[:2])
            r = Response(nid, req_seq, mt & 0x7F, msg.payload[2], msg.payload[3:])
            self.responses[(nid, req_seq)] = r
            self.rt.bump("responses_rx")
            self._ev("response", w.mac_str(src), req_seq=req_seq, status=r.status_name, bytes=len(r.data))
            return []
        ctx = {"node_id": nid, "mac": w.mac_str(self.mac), "rssi_dbm": pk.rt.signal_dbm, "freq": pk.rt.freq}
        extra: list[bytes] = []
        if mt == MsgType.BEACON:
            from .runtime import unpack_args
            try:
                args = unpack_args(msg.payload)
                alert = args[0].decode("utf-8") if args else None
                pkt = self.beacon_packet(alert)
                extra.append(pkt)
                res = bytes([OK]) + json.dumps({"beacon_bytes": len(pkt), "ssid": self.ssid},
                                               separators=(",", ":")).encode()
            except (ValueError, UnicodeDecodeError) as e:
                res = bytes([1]) + str(e).encode()[:120]
        else:
            res = self.rt.execute(mt, msg.payload, ctx)
        self.rt.bump("cmds_exec")
        self._ev("command", MsgType(mt).name if mt in MsgType._value2member_map_ else str(mt),
                 node=f"{nid:08x}", seq=msg.seq, status=STATUS_NAMES.get(res[0], res[0]))
        if len(res) + 2 > MAX_MESSAGE:
            res = bytes([TOO_LARGE]) + b"reply exceeds 32 KiB message limit"
        _, pkts = self._packets(mt | 0x80, struct.pack(">H", msg.seq) + res, src)
        self.reply_cache[(nid, msg.seq)] = pkts
        if len(self.reply_cache) > 64:
            self.reply_cache.pop(next(iter(self.reply_cache)))
        self._burst.add((nid, msg.seq))
        return pkts + extra

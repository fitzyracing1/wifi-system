"""Hostile-frame builders used by the demo and the tests (what an attacker with a radio can do)."""
from __future__ import annotations

from . import wifi80211 as w
from .protocol import recrc


def _parts(pkt: bytes):
    p = w.decode_packet(pkt)
    return p, p.frame


def rebuild(pkt: bytes, *, payload: bytes | None = None, dst: bytes | None = None, src: bytes | None = None,
            oui: bytes | None = None) -> bytes:
    """Rebuild an Action packet with some fields changed and a VALID 802.11 FCS."""
    p, f = _parts(pkt)
    return w.build_packet(
        w.build_action(src or f.addr2, dst or f.addr1, f.addr3, f.seq,
                       f.vendor_payload if payload is None else payload, oui or f.vendor_oui),
        p.rt.freq or 2437, p.rt.signal_dbm or -40, p.rt.rate or 12, p.rt.tsft or 0)


def tamper_payload(pkt: bytes) -> bytes:
    """Flip a payload bit, repair the protocol CRC32 and the FCS: only the Ed25519 signature can catch it."""
    _, f = _parts(pkt)
    b = bytearray(f.vendor_payload)
    b[12] ^= 0x01                       # first payload byte (just after the 12-byte header)
    return rebuild(pkt, payload=recrc(bytes(b)))


def tamper_no_crc_fix(pkt: bytes) -> bytes:
    """Flip a payload bit and repair only the FCS: the protocol CRC32 catches it."""
    _, f = _parts(pkt)
    b = bytearray(f.vendor_payload)
    b[12] ^= 0x01
    return rebuild(pkt, payload=bytes(b))


def break_fcs(pkt: bytes) -> bytes:
    b = bytearray(pkt)
    b[-1] ^= 0x80
    return bytes(b)


def wrong_oui(pkt: bytes, oui: bytes = bytes.fromhex("18fe34")) -> bytes:
    return rebuild(pkt, oui=oui)


def readdress(pkt: bytes, dst: bytes) -> bytes:
    return rebuild(pkt, dst=dst)


def respoof_source(pkt: bytes, src: bytes) -> bytes:
    return rebuild(pkt, src=src)

"""Compact signed message format that rides inside one 802.11 Vendor-Specific IE (<= 250 bytes).

Logical frame (exactly what goes in the IE payload):

    header  12 B   >B version  >B msg_type  >I node_id  >H seq  >B chunk_idx
                   >B chunk_total  >H payload_len
    payload payload_len B   (<= 170)
    sig     64 B   Ed25519 over  DOMAIN || SA(6) || DA(6) || header || payload
    crc32   4 B    over header || payload || sig

So the worst case is 12 + 170 + 64 + 4 = 250 bytes: one IE, one frame.  The signature binds the
802.11 source and destination MAC addresses, so a captured frame cannot be re-addressed or
re-sourced by an attacker.  Messages up to 32 KiB are split into up to 255 signed chunks and
re-assembled in any order, duplicates tolerated.
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
import zlib
from dataclasses import dataclass
from enum import IntEnum

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

VERSION = 1
DOMAIN = b"wifisys/1\x00"
HEADER_FMT = ">BBIHBBH"
HEADER_LEN = struct.calcsize(HEADER_FMT)          # 12
SIG_LEN = 64
CRC_LEN = 4
MAX_FRAME = 250                                   # == wifi80211.MAX_VENDOR_PAYLOAD
MAX_CHUNK = MAX_FRAME - HEADER_LEN - SIG_LEN - CRC_LEN   # 170 payload bytes per frame
MAX_CHUNKS = 255
MAX_MESSAGE = 32 * 1024
MIN_FRAME = HEADER_LEN + SIG_LEN + CRC_LEN


class MsgType(IntEnum):
    PING = 1
    STATUS = 2
    SET = 3
    GET = 4
    DEL = 5
    LIST = 6
    TASK = 7
    RUN = 8
    BEACON = 9        # command: "emit a signed 802.11 beacon now"
    ANNOUNCE = 10     # the message type carried inside beacon frames
    RESPONSE = 0x80   # OR-ed onto the request type in replies


# ------------------------------------------------------------------ errors (each names its telemetry counter)
class ProtocolError(Exception):
    counter = "malformed"


class FormatError(ProtocolError):
    counter = "malformed"


class UntrustedError(ProtocolError):
    counter = "untrusted"


class SignatureError(ProtocolError):
    counter = "bad_sig"


# ------------------------------------------------------------------ identity
def node_id_of(public: bytes) -> int:
    return int.from_bytes(hashlib.sha256(public).digest()[:4], "big")


class Identity:
    """Ed25519 keypair + name.  node_id = first 4 bytes of sha256(public key)."""

    def __init__(self, private: Ed25519PrivateKey, name: str = "node"):
        self._priv = private
        self.name = name
        self.public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.node_id = node_id_of(self.public)

    @classmethod
    def generate(cls, name: str = "node") -> "Identity":
        return cls(Ed25519PrivateKey.generate(), name)

    @classmethod
    def from_seed(cls, seed: bytes, name: str = "node") -> "Identity":
        return cls(Ed25519PrivateKey.from_private_bytes(seed), name)

    def seed(self) -> bytes:
        return self._priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                        serialization.NoEncryption())

    def sign(self, data: bytes) -> bytes:
        return self._priv.sign(data)

    def to_doc(self, private: bool = True) -> dict:
        d = {"name": self.name, "node_id": f"{self.node_id:08x}", "public": self.public.hex()}
        if private:
            d["private"] = self.seed().hex()
        return d

    def save(self, path: str, extra: dict | None = None) -> None:
        doc = {**self.to_doc(), **(extra or {})}
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(doc, f, indent=1)

    def save_public(self, path: str) -> None:
        with open(path, "w") as f:
            json.dump(self.to_doc(private=False), f, indent=1)

    @classmethod
    def load(cls, path: str) -> "Identity":
        with open(path) as f:
            doc = json.load(f)
        return cls.from_seed(bytes.fromhex(doc["private"]), doc.get("name", "node"))


def load_public(path: str) -> tuple[str, bytes]:
    with open(path) as f:
        doc = json.load(f)
    pub = bytes.fromhex(doc["public"])
    if len(pub) != 32:
        raise ValueError("bad public key file")
    return doc.get("name", "peer"), pub


def verify_sig(public: bytes, sig: bytes, data: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(sig, data)
        return True
    except (InvalidSignature, ValueError):
        return False


# ------------------------------------------------------------------ logical frame
@dataclass
class Frame:
    version: int
    msg_type: int
    node_id: int
    seq: int
    chunk_idx: int
    chunk_total: int
    payload: bytes


def pack_frame(ident: Identity, src: bytes, dst: bytes, msg_type: int, seq: int,
               chunk_idx: int, chunk_total: int, payload: bytes) -> bytes:
    if len(payload) > MAX_CHUNK:
        raise ValueError("payload too large for one frame")
    header = struct.pack(HEADER_FMT, VERSION, msg_type, ident.node_id, seq & 0xFFFF, chunk_idx,
                         chunk_total, len(payload))
    sig = ident.sign(DOMAIN + src + dst + header + payload)
    body = header + payload + sig
    return body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)


def recrc(raw: bytes) -> bytes:
    """Recompute the protocol CRC32 (models an attacker who repairs the checksum but cannot sign)."""
    body = raw[:-CRC_LEN]
    return body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)


def unpack_frame(raw: bytes) -> tuple[Frame, bytes, bytes]:
    """CRC + structural parse.  Returns (frame, header||payload, signature)."""
    if len(raw) < MIN_FRAME or len(raw) > MAX_FRAME:
        raise FormatError("frame length out of range")
    body, crc = raw[:-CRC_LEN], struct.unpack(">I", raw[-CRC_LEN:])[0]
    if zlib.crc32(body) & 0xFFFFFFFF != crc:
        raise FormatError("protocol crc mismatch")
    ver, mt, nid, seq, ci, ct, plen = struct.unpack(HEADER_FMT, body[:HEADER_LEN])
    if ver != VERSION:
        raise FormatError(f"unsupported version {ver}")
    if len(body) != HEADER_LEN + plen + SIG_LEN or plen > MAX_CHUNK:
        raise FormatError("length field mismatch")
    if ct == 0 or ci >= ct or ct > -(-MAX_MESSAGE // MAX_CHUNK):
        raise FormatError("bad chunk indices")
    return (Frame(ver, mt, nid, seq, ci, ct, body[HEADER_LEN:HEADER_LEN + plen]),
            body[:HEADER_LEN + plen], body[HEADER_LEN + plen:])


def verify_frame(raw: bytes, src: bytes, dst: bytes, trusted: dict[int, bytes]) -> Frame:
    """Full ingest check: CRC -> structure -> trusted key lookup -> Ed25519 (binding SA/DA)."""
    frame, signed, sig = unpack_frame(raw)
    pub = trusted.get(frame.node_id)
    if pub is None:
        raise UntrustedError(f"node {frame.node_id:08x} not trusted")
    if not verify_sig(pub, sig, DOMAIN + src + dst + signed):
        raise SignatureError("bad signature")
    return frame


# ------------------------------------------------------------------ chunking / reassembly
def chunk_message(ident: Identity, src: bytes, dst: bytes, msg_type: int, seq: int, payload: bytes) -> list[bytes]:
    if len(payload) > MAX_MESSAGE:
        raise ValueError("message too large")
    parts = [payload[i:i + MAX_CHUNK] for i in range(0, len(payload), MAX_CHUNK)] or [b""]
    if len(parts) > MAX_CHUNKS:
        raise ValueError("too many chunks")
    return [pack_frame(ident, src, dst, msg_type, seq, i, len(parts), p) for i, p in enumerate(parts)]


@dataclass
class Message:
    node_id: int
    seq: int
    msg_type: int
    payload: bytes


class Reassembler:
    """Collects verified chunks in any order; emits a Message once every chunk of (node, seq, type) arrived."""

    def __init__(self, max_pending: int = 32):
        self.pending: dict[tuple, dict[int, bytes]] = {}
        self.done: dict[tuple, None] = {}            # recently completed keys: late duplicate chunks are ignored
        self.max_pending = max_pending
        self.duplicates = 0

    def add(self, f: Frame) -> Message | None:
        if f.chunk_total == 1:
            return Message(f.node_id, f.seq, f.msg_type, f.payload)
        key = (f.node_id, f.seq, f.msg_type, f.chunk_total)
        if key in self.done:
            self.duplicates += 1
            return None
        slot = self.pending.get(key)
        if slot is None:
            if len(self.pending) >= self.max_pending:
                self.pending.pop(next(iter(self.pending)))
            slot = self.pending[key] = {}
        if f.chunk_idx in slot:
            self.duplicates += 1
            return None
        slot[f.chunk_idx] = f.payload
        if len(slot) == f.chunk_total:
            del self.pending[key]
            self.done[key] = None
            if len(self.done) > 256:
                self.done.pop(next(iter(self.done)))
            return Message(f.node_id, f.seq, f.msg_type, b"".join(slot[i] for i in range(f.chunk_total)))
        return None

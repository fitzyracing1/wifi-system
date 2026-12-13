import random
import struct

import pytest

from wifi_system import protocol as pr
from wifi_system import wifi80211 as w

A, B = b"\x02\x57\x49\x00\x00\x02", b"\x02\x57\x49\x00\x00\x01"


def test_max_frame_fits_one_vendor_ie():
    assert pr.MAX_CHUNK == 170 and pr.MAX_FRAME == w.MAX_VENDOR_PAYLOAD == 250
    ident = pr.Identity.generate("a")
    f = pr.pack_frame(ident, A, B, pr.MsgType.SET, 1, 0, 1, b"z" * pr.MAX_CHUNK)
    assert len(f) == 250
    with pytest.raises(ValueError):
        pr.pack_frame(ident, A, B, 1, 1, 0, 1, b"z" * 171)


def test_sign_verify_and_hostile_variants():
    ident, other = pr.Identity.generate("a"), pr.Identity.generate("b")
    trusted = {ident.node_id: ident.public}
    raw = pr.pack_frame(ident, A, B, pr.MsgType.GET, 9, 0, 1, b"hello")
    fr = pr.verify_frame(raw, A, B, trusted)
    assert (fr.node_id, fr.seq, fr.payload, fr.msg_type) == (ident.node_id, 9, b"hello", pr.MsgType.GET)
    with pytest.raises(pr.SignatureError):                       # MAC binding: re-addressed
        pr.verify_frame(raw, A, A, trusted)
    with pytest.raises(pr.SignatureError):                       # MAC binding: spoofed source
        pr.verify_frame(raw, B, B, trusted)
    t = bytearray(raw)
    t[13] ^= 1
    with pytest.raises(pr.FormatError):                          # stale CRC
        pr.verify_frame(bytes(t), A, B, trusted)
    with pytest.raises(pr.SignatureError):                       # repaired CRC, no valid signature
        pr.verify_frame(pr.recrc(bytes(t)), A, B, trusted)
    with pytest.raises(pr.UntrustedError):
        pr.verify_frame(pr.pack_frame(other, A, B, 1, 1, 0, 1, b""), A, B, trusted)
    for bad in (raw[:-1], raw + b"x", b"", raw[:20]):
        with pytest.raises(pr.FormatError):
            pr.verify_frame(bad, A, B, trusted)


def test_error_classes_name_their_counters():
    assert pr.FormatError.counter == "malformed" and pr.UntrustedError.counter == "untrusted"
    assert pr.SignatureError.counter == "bad_sig"


def test_identity_save_load(tmp_path):
    i = pr.Identity.generate("x")
    i.save(str(tmp_path / "k.json"))
    i.save_public(str(tmp_path / "k.pub.json"))
    assert oct((tmp_path / "k.json").stat().st_mode & 0o777) == "0o600"
    j = pr.Identity.load(str(tmp_path / "k.json"))
    assert j.public == i.public and j.node_id == i.node_id
    name, pub = pr.load_public(str(tmp_path / "k.pub.json"))
    assert pub == i.public and "private" not in (tmp_path / "k.pub.json").read_text()


def test_chunking_out_of_order_with_duplicates():
    ident = pr.Identity.generate("a")
    data = random.Random(5).randbytes(5000)
    frames = pr.chunk_message(ident, A, B, pr.MsgType.SET, 77, data)
    assert len(frames) == -(-5000 // 170) and all(len(f) <= 250 for f in frames)
    parsed = [pr.unpack_frame(f)[0] for f in frames]
    order = parsed + parsed[::3] + parsed[:5]            # duplicates
    random.Random(1).shuffle(order)
    r = pr.Reassembler()
    msgs = [m for m in (r.add(f) for f in order) if m]
    assert len(msgs) == 1 and msgs[0].payload == data and msgs[0].seq == 77
    assert r.duplicates == len(order) - len(parsed)
    assert not r.pending


def test_32_kib_message_roundtrip_and_limits():
    ident = pr.Identity.generate("a")
    data = random.Random(9).randbytes(pr.MAX_MESSAGE)
    frames = pr.chunk_message(ident, A, B, 3, 1, data)
    assert len(frames) == 193 and len(frames) <= pr.MAX_CHUNKS
    random.Random(2).shuffle(frames)
    r = pr.Reassembler()
    out = [m for m in (r.add(pr.unpack_frame(f)[0]) for f in frames) if m]
    assert out[0].payload == data
    with pytest.raises(ValueError):
        pr.chunk_message(ident, A, B, 3, 1, data + b"x")
    assert len(pr.chunk_message(ident, A, B, 3, 1, b"")) == 1


def test_rejects_bad_chunk_indices():
    ident = pr.Identity.generate("a")
    for idx, tot in ((5, 5), (0, 0), (0, 250)):
        raw = pr.pack_frame(ident, A, B, 1, 1, idx, tot, b"x")
        with pytest.raises(pr.FormatError):
            pr.unpack_frame(raw)


def test_reassembler_pending_limit():
    ident = pr.Identity.generate("a")
    r = pr.Reassembler(max_pending=4)
    for seq in range(10):
        r.add(pr.unpack_frame(pr.chunk_message(ident, A, B, 1, seq, b"q" * 400)[0])[0])
    assert len(r.pending) == 4

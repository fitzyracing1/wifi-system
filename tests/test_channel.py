import random

from wifi_system import wifi80211 as w
from wifi_system.channel import Channel, ChannelConfig, background_frame, impair_packets

SRC, DST = w.mac_bytes("02:57:49:00:00:02"), w.mac_bytes("02:57:49:00:00:01")


def frames(n=200):
    return [w.build_packet(w.build_action(SRC, DST, SRC, i, bytes([i % 256]) * 40)) for i in range(n)]


def seqs(pkts):
    out = []
    for p in pkts:
        d = w.decode_packet(p)
        if d.fcs_ok and d.frame.kind == "action" and d.frame.addr2 == SRC:
            out.append(d.frame.seq)
    return out


def test_clean_channel_is_transparent_and_rewrites_radiotap():
    ch = Channel(seed=3)
    got = ch.transmit(frames(20))
    assert seqs(got) == list(range(20))
    rt = w.parse_radiotap(got[0])
    assert rt.freq == 2437 and rt.has_fcs and -60 < rt.signal_dbm < -20
    assert [w.parse_radiotap(p).tsft for p in got] == sorted(w.parse_radiotap(p).tsft for p in got)
    assert ch.stats["delivered"] == 20 and ch.airtime_us > 0


def test_deterministic_for_a_seed():
    kw = dict(drop_rate=0.2, dup_rate=0.2, reorder_rate=0.3, flip_rate=0.2, interference=2.0)
    a = Channel(seed=9, **kw).transmit(frames(60))
    b = Channel(seed=9, **kw).transmit(frames(60))
    c = Channel(seed=10, **kw).transmit(frames(60))
    assert a == b and a != c


def test_drops_and_duplicates():
    ch = Channel(seed=1, drop_rate=0.3, dup_rate=0.2)
    got = seqs(ch.transmit(frames(500)))
    assert 0.2 < ch.stats["dropped"] / 500 < 0.4
    assert ch.stats["duplicated"] > 30
    assert len(set(got)) < 500 and len(got) > len(set(got))       # some lost, some doubled


def test_reorder_changes_order_without_losing_frames():
    ch = Channel(seed=2, reorder_rate=0.4, reorder_window=4)
    got = seqs(ch.transmit(frames(200)))
    assert sorted(got) == list(range(200)) and got != sorted(got)
    assert ch.stats["reordered"] > 40


def test_bit_flips_are_always_caught_by_fcs():
    ch = Channel(seed=4, flip_rate=1.0, max_flips=3)
    got = ch.transmit(frames(100))
    assert ch.stats["flipped"] == 100
    assert all(w.decode_packet(p).fcs_ok is False for p in got)


def test_interference_injects_foreign_traffic():
    ch = Channel(seed=5, interference=3.0)
    got = ch.transmit(frames(100))
    kinds = {}
    for p in got:
        d = w.decode_packet(p)
        assert d.fcs_ok
        kinds[d.frame.kind] = kinds.get(d.frame.kind, 0) + 1
    assert ch.stats["background"] > 200
    assert {"beacon", "probe_req", "data", "ctrl"} <= set(kinds)
    ssids = {w.decode_packet(p).frame.ssid for p in got if w.decode_packet(p).frame.kind == "beacon"}
    assert len(ssids - {None}) >= 5


def test_background_frames_all_parse():
    rng = random.Random(1)
    for _ in range(500):
        w.decode_packet(w.build_packet(background_frame(rng)))


def test_attenuation_lowers_rssi_and_low_snr_drops():
    near = Channel(seed=1, path_loss_db=40)
    far = Channel(seed=1, path_loss_db=70)
    rn = [w.parse_radiotap(p).signal_dbm for p in near.transmit(frames(30))]
    rf = [w.parse_radiotap(p).signal_dbm for p in far.transmit(frames(30))]
    assert sum(rn) / len(rn) > sum(rf) / len(rf) + 20
    dead = Channel(seed=1, path_loss_db=112)            # rssi -97 dBm, below the -95 dBm noise floor
    assert len(dead.transmit(frames(200))) < 20
    marginal = Channel(seed=1, path_loss_db=106)         # SNR ~4 dB < 6 dB: partial loss
    assert 30 < len(marginal.transmit(frames(200))) < 170


def test_impair_packets_helper():
    out, st = impair_packets(frames(50), seed=1, drop_rate=0.5)
    assert 10 < len(out) < 40 and st["sent"] == 50

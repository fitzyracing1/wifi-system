import json
import os

import pytest

from wifi_system import attacks
from wifi_system import wifi80211 as w
from wifi_system.channel import Channel
from wifi_system.link import Link, LinkTimeout
from wifi_system.node import Node
from wifi_system.protocol import Identity, MsgType, pack_frame
from wifi_system.runtime import BAD_REQUEST, BAD_TASK, NOT_FOUND, TASK_FAILED, TOO_LARGE
from conftest import CTL_MAC, NODE_MAC


def R(link, mt, *args):
    return link.request(mt, [a if isinstance(a, bytes) else a.encode() for a in args])


def test_ping_status_and_kv(clean_link):
    L = clean_link
    p = json.loads(R(L, MsgType.PING).data)
    assert p["name"] == "node" and p["mac"] == NODE_MAC and p["freq_mhz"] == 2437 and p["rssi_dbm"] < 0
    assert R(L, MsgType.SET, "a", "1").data == b"1"
    assert R(L, MsgType.SET, "a", "2").data == b"2"                  # version bumps
    assert R(L, MsgType.GET, "a").data == b"2"
    assert R(L, MsgType.GET, "zz").status == NOT_FOUND
    assert R(L, MsgType.SET, "b/1", "x").ok and R(L, MsgType.SET, "b/2", "y").ok
    assert json.loads(R(L, MsgType.LIST).data)["keys"] == ["a", "b/1", "b/2"]
    assert json.loads(R(L, MsgType.LIST, "b/").data)["keys"] == ["b/1", "b/2"]
    assert R(L, MsgType.DEL, "a").ok and R(L, MsgType.DEL, "a").status == NOT_FOUND
    s = json.loads(R(L, MsgType.STATUS).data)
    assert s["keys"] == 2 and s["health"] == "ok" and s["peers"] == 1 and s["cmds"] >= 10
    assert R(L, MsgType.SET, "k").status == BAD_REQUEST


def test_tasks_are_allowlisted(clean_link):
    L = clean_link
    assert R(L, MsgType.TASK, "echo", "hi", "there").data == b"hi there"
    assert R(L, MsgType.RUN, "echo", "x").data == b"x"
    R(L, MsgType.SET, "blob", "abc")
    import hashlib
    assert R(L, MsgType.TASK, "hash", "@blob").data.decode() == hashlib.sha256(b"abc").hexdigest()
    assert R(L, MsgType.TASK, "hash", "abc").data.decode() == hashlib.sha256(b"abc").hexdigest()
    assert R(L, MsgType.TASK, "eval-expr", "2**10 + sqrt(16)").data == b"1028.0"
    assert R(L, MsgType.TASK, "eval-expr", "__import__('os').system('id')").status == TASK_FAILED
    assert R(L, MsgType.TASK, "eval-expr", "9**9**9").status == TASK_FAILED
    assert R(L, MsgType.TASK, "rm", "-rf", "/").status == BAD_TASK
    assert "uptime_s" in json.loads(R(L, MsgType.TASK, "uptime").data)
    snap = json.loads(R(L, MsgType.TASK, "snapshot").data)
    assert snap["keys"] == 1 and len(snap["sha256"]) == 64
    assert set(json.loads(R(L, MsgType.TASK).data)) == {"echo", "hash", "eval-expr", "uptime", "snapshot"}


def test_multiframe_roundtrip_both_directions(clean_link, pair):
    c, n = pair
    L = clean_link
    big = os.urandom(4000)                                   # 24 signed frames each way
    R(L, MsgType.SET, "big", big)
    assert n.counters()["msgs_ok"] == 1 and n.counters()["frames_rx"] == -(-(4000 + 12) // 170)
    assert R(L, MsgType.GET, "big").data == big
    assert R(L, MsgType.SET, "toobig", os.urandom(4097)).status == TOO_LARGE


def test_near_32kib_reply_and_oversize_guard(clean_link, pair):
    c, n = pair
    L = clean_link
    for i in range(3):
        R(L, MsgType.SET, f"b{i}", os.urandom(4000))
    dump = R(L, MsgType.TASK, "snapshot", "dump")
    assert dump.ok and 20000 < len(dump.data) < 32768                 # ~145 chunks, reassembled out of one reply
    assert len(json.loads(dump.data)["keys"]) == 3
    for i in (3, 4):
        R(L, MsgType.SET, f"b{i}", os.urandom(4000))
    assert R(L, MsgType.TASK, "snapshot", "dump").status == TOO_LARGE   # would exceed 32 KiB: refused, node survives
    assert R(L, MsgType.PING).ok


def test_beacon_command_emits_real_beacon_frame(clean_link, pair):
    c, n = pair
    L = clean_link
    R(L, MsgType.SET, "alert/door", "open")
    r = R(L, MsgType.BEACON, "overheat")
    assert r.ok and json.loads(r.data)["ssid"] == "wifisys-node"
    beacons = [e for e in c.events if e["kind"] == "beacon"]
    assert len(beacons) == 1
    b = beacons[0]
    assert b["ssid"] == "wifisys-node" and "overheat" in b["state"]["al"] and "door=open" in b["state"]["al"]
    air = [p for p in L.taps.air if w.decode_packet(p).frame.kind == "beacon"]
    assert len(air) == 1 and w.decode_packet(air[0]).frame.vendor_type == w.VTYPE_BEACON
    assert c.counters()["beacons_rx"] == 1 and n.counters()["beacons_tx"] == 1


def test_beacon_replay_and_dup_semantics(pair):
    c, n = pair
    pkt = n.beacon_packet("a")
    c.process_batch([pkt, pkt])
    assert c.counters()["beacons_rx"] == 1 and c.counters()["dup_beacons"] == 1
    pkt2 = n.beacon_packet("b")
    c.process_batch([pkt2, pkt])                        # newer ok, then older rejected
    assert c.counters()["beacons_rx"] == 2 and c.counters()["replay"] == 1


def test_beacon_payload_always_fits_one_frame(pair):
    c, n = pair
    for i in range(40):
        n.rt.db.execute("INSERT INTO kv VALUES(?,?,?,1)", (f"alert/{i:02d}", b"x" * 60, 0.0))
    pkt = n.beacon_packet("y" * 300)
    f = w.decode_packet(pkt).frame
    assert len(f.vendor_payload) <= 250
    c.process_batch([pkt])
    assert c.counters()["beacons_rx"] == 1


def test_background_traffic_is_ignored(pair):
    c, n = pair
    import random
    from wifi_system.channel import background_frame
    rng = random.Random(3)
    noise = [w.build_packet(background_frame(rng)) for _ in range(300)]
    assert n.process_batch(noise) == []
    k = n.counters()
    assert k["frames_rx"] == 0 and k["cmds_exec"] == 0
    assert k["dropped_bg"] + k["bad_oui"] == 300 and k["dropped_bg"] > 250 and k["air_rx"] == 300


def test_hostile_frames_rejected_without_state_change(clean_link, pair):
    c, n = pair
    L = clean_link
    R(L, MsgType.SET, "keep", "me")
    first = L.last_packets[0]
    seq, evil = c.request(MsgType.SET, [b"evil", b"1"], n.mac)
    rogue = Node(":memory:", Identity.generate("rogue"), CTL_MAC)
    cases = [
        ("untrusted", rogue.request(MsgType.SET, [b"evil", b"2"], n.mac)[1]),
        ("bad_sig", [attacks.tamper_payload(evil[0])]),
        ("malformed", [attacks.tamper_no_crc_fix(evil[0])]),
        ("fcs_fail", [attacks.break_fcs(evil[0])]),
        ("bad_oui", [attacks.wrong_oui(evil[0])]),
        ("dropped_bg", [attacks.readdress(evil[0], w.mac_bytes("02:57:49:00:00:77"))]),
        ("bad_sig", [attacks.respoof_source(evil[0], w.mac_bytes("02:00:00:00:00:66"))]),
        ("replay", [first]),
    ]
    snap = n.rt._dump()
    for counter, pkts in cases:
        before = n.counters()[counter]
        L.inject(pkts, lossless=True)
        assert n.counters()[counter] == before + len(pkts), counter
        assert n.rt._dump() == snap
    assert n.counters()["cmds_exec"] == 1
    assert R(L, MsgType.GET, "evil").status == NOT_FOUND


def test_untrusted_peer_gets_no_reply(pair):
    c, n = pair
    rogue = Node(":memory:", Identity.generate("rogue"), CTL_MAC)
    _, pk = rogue.request(MsgType.PING, None, n.mac)
    assert n.process_batch(pk) == [] and n.counters()["untrusted"] == 1


def test_reply_retransmitted_on_duplicate_request_not_reexecuted(pair):
    c, n = pair
    seq, pk = c.request(MsgType.SET, [b"ctr", b"1"], n.mac)
    r1 = n.process_batch(pk)
    r2 = n.process_batch(pk)                           # controller never heard the reply: retransmit
    assert r1 == r2 and n.counters()["reply_retx"] == 1 and n.counters()["cmds_exec"] == 1
    assert n.counters()["replay"] == 1
    assert n.rt.db.execute("SELECT version FROM kv WHERE key='ctr'").fetchone()[0] == 1


def test_duplicate_in_same_batch_executes_once(pair):
    c, n = pair
    _, pk = c.request(MsgType.SET, [b"x", b"1"], n.mac)
    out = n.process_batch(pk + pk)
    assert n.counters()["cmds_exec"] == 1 and len(out) == 1


def test_seq_wraparound_and_old_rejected(pair):
    c, n = pair
    c.rt.set_meta("tx_seq", str(65534))
    for expect in (65535, 0, 1):
        seq, pk = c.request(MsgType.PING, None, n.mac)
        assert seq == expect
        assert len(n.process_batch(pk)) == 1
    n.rt.accept_seq(c.node_id, 100)
    c.rt.set_meta("tx_seq", str(40099))                  # 40000 ahead mod 2^16 (> 0x7FFF): counts as "behind"
    _, old = c.request(MsgType.PING, None, n.mac)
    assert n.process_batch(old) == [] and n.counters()["replay"] == 1


def test_lossy_link_reliability(pair):
    c, n = pair
    kw = dict(drop_rate=0.3, dup_rate=0.2, reorder_rate=0.3, flip_rate=0.1, interference=2.0)
    L = Link(c, n, Channel(seed=21, **kw), Channel(seed=22, **kw), max_attempts=80)
    for i in range(6):
        v = os.urandom(900)
        assert R(L, MsgType.SET, f"k{i}", v).ok
        assert R(L, MsgType.GET, f"k{i}").data == v
    k = n.counters()
    assert k["fcs_fail"] > 0 and k["dropped_bg"] > 0 and k["msgs_ok"] == 12 and k["cmds_exec"] == 12


def test_link_timeout_on_dead_channel(pair):
    c, n = pair
    L = Link(c, n, Channel(seed=1, drop_rate=1.0), max_attempts=3)
    with pytest.raises(LinkTimeout):
        L.request(MsgType.PING)
    assert n.counters()["cmds_exec"] == 0


def test_state_persists_across_restart(tmp_path):
    d = str(tmp_path / "n")
    n = Node.create(d, "node", NODE_MAC)
    c = Node.create(str(tmp_path / "c"), "ctl", CTL_MAC)
    n.trust("ctl", c.ident.public); c.trust("node", n.ident.public)
    L = Link(c, n, Channel(seed=1))
    R(L, MsgType.SET, "persist", "yes")
    nid = n.node_id
    n.close()
    n2 = Node.load(d)
    assert n2.node_id == nid and n2.mac == w.mac_bytes(NODE_MAC)
    assert n2.rt.trusted() == {c.node_id: c.ident.public}
    L2 = Link(c, n2, Channel(seed=1))
    assert R(L2, MsgType.GET, "persist").data == b"yes"
    assert json.loads(R(L2, MsgType.PING).data)["boots"] == 2
    # replay protection survived the restart too
    assert n2.process_batch([L.last_packets[0]]) == [] and n2.counters()["replay"] >= 1


def test_response_only_correlated_by_request_seq(pair):
    c, n = pair
    s1, p1 = c.request(MsgType.SET, [b"a", b"1"], n.mac)
    s2, p2 = c.request(MsgType.GET, [b"a"], n.mac)
    c.process_batch(n.process_batch(p1) + n.process_batch(p2))
    assert c.responses[(n.node_id, s1)].data == b"1" and c.responses[(n.node_id, s2)].data == b"1"
    assert c.responses[(n.node_id, s2)].msg_type == MsgType.GET

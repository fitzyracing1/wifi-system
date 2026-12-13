import json
import socket

import pytest

from wifi_system import cli
from wifi_system import wifi80211 as w
from wifi_system.demo import run_demo
from wifi_system.node import Node
from wifi_system.protocol import Identity, MsgType
from wifi_system.transport import RawSocketTransport, TransportError, iface_is_monitor, request_live, serve
from conftest import CTL_MAC, NODE_MAC
import threading


def test_monitor_mode_detection_and_errors(tmp_path):
    (tmp_path / "wlan0mon").mkdir(); (tmp_path / "wlan0mon" / "type").write_text("803\n")
    (tmp_path / "wlan0").mkdir(); (tmp_path / "wlan0" / "type").write_text("1\n")
    assert iface_is_monitor("wlan0mon", str(tmp_path)) and not iface_is_monitor("wlan0", str(tmp_path))
    assert not iface_is_monitor("nope", str(tmp_path))
    with pytest.raises(TransportError, match="not in monitor mode"):
        RawSocketTransport("wlan0", sysfs=str(tmp_path))
    with pytest.raises(TransportError):
        RawSocketTransport(None)
    with pytest.raises(TransportError):
        RawSocketTransport("wlan0mon", sysfs=str(tmp_path))      # monitor ok, but no raw-socket permission/device here


def test_send_strips_fcs_unless_asked():
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    pkt = w.build_packet(w.build_action(w.mac_bytes(CTL_MAC), w.mac_bytes(NODE_MAC), w.mac_bytes(CTL_MAC), 1, b"hi"))
    t = RawSocketTransport(sock=a)
    t.send(pkt)
    got = b.recv(4096)
    rt = w.parse_radiotap(got)
    assert not rt.has_fcs and got[rt.length:] == pkt[24:-4] and len(got) == len(pkt) - 4
    t2 = RawSocketTransport(sock=a, tx_fcs=True)
    t2.send(pkt)
    assert b.recv(4096) == pkt


def test_live_loopback_over_datagram_socketpair(pair):
    c, n = pair
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    ta, tb = RawSocketTransport(sock=a, tx_fcs=True), RawSocketTransport(sock=b, tx_fcs=True)
    th = threading.Thread(target=serve, args=(n, tb, 2.0), daemon=True)
    th.start()
    seq, pk = c.request(MsgType.SET, [b"live", b"v" * 700], n.mac)
    r = request_live(c, ta, pk, seq, n.node_id, timeout=2.0, attempts=1)
    assert r is not None and r.ok
    seq, pk = c.request(MsgType.GET, [b"live"], n.mac)
    r = request_live(c, ta, pk, seq, n.node_id, timeout=2.0, attempts=1)
    assert r.data == b"v" * 700
    th.join(3)


def run(*a):
    return cli.main([str(x) for x in a])


def test_cli_full_flow(tmp_path, capsys):
    d = lambda s: str(tmp_path / s)
    assert run("keygen", "--name", "node", "--out", d("n.json")) == 0
    assert run("keygen", "--name", "ctl", "--out", d("c.json")) == 0
    assert run("node-init", "--state-dir", d("node"), "--name", "node", "--mac", NODE_MAC, "--key", d("n.json")) == 0
    assert run("node-init", "--state-dir", d("ctl"), "--name", "ctl", "--mac", CTL_MAC, "--key", d("c.json")) == 0
    assert run("trust", "--state-dir", d("node"), "--pub", d("c.pub.json")) == 0
    assert run("trust", "--state-dir", d("ctl"), "--pub", d("n.pub.json")) == 0
    (tmp_path / "script.txt").write_text("hello " * 300)
    capsys.readouterr()
    assert run("tx", "--state-dir", d("ctl"), "--dst", NODE_MAC, "--out", d("tx.pcap"), "SET", "script", "@" + d("script.txt")) == 0
    assert "frames=11" in capsys.readouterr().out
    assert run("impair", "--in", d("tx.pcap"), "--out", d("tx_air.pcap"), "--dup", "0.5", "--reorder", "0.5", "--interference", "2", "--seed", "3") == 0
    assert run("rx", "--state-dir", d("node"), "--pcap", d("tx_air.pcap"), "--out", d("reply.pcap")) == 0
    out = capsys.readouterr().out
    assert "exec   SET" in out and "reject" in out
    assert run("decode", "--state-dir", d("ctl"), "--pcap", d("reply.pcap")) == 0
    assert "OK" in capsys.readouterr().out
    assert run("tx", "--state-dir", d("ctl"), "--dst", NODE_MAC, "--out", d("tx2.pcap"), "TASK", "hash", "@script") == 0
    assert run("rx", "--state-dir", d("node"), "--pcap", d("tx2.pcap"), "--out", d("reply2.pcap")) == 0
    capsys.readouterr()
    assert run("decode", "--state-dir", d("ctl"), "--pcap", d("reply2.pcap")) == 0
    import hashlib
    assert hashlib.sha256(("hello " * 300).encode()).hexdigest() in capsys.readouterr().out
    assert run("beacon", "--state-dir", d("node"), "--alert", "hot", "--out", d("b.pcap")) == 0
    assert run("decode", "--state-dir", d("ctl"), "--pcap", d("b.pcap")) == 0
    assert "beacon ssid=wifisys-node" in capsys.readouterr().out
    assert run("pcap-inspect", d("tx.pcap"), "--json") == 0
    lines = [json.loads(x) for x in capsys.readouterr().out.splitlines() if x.startswith("{")]
    assert len(lines) == 11 and lines[0]["wifisys"]["type"] == "SET" and lines[0]["fcs"] == "ok" and lines[-1]["wifisys"]["chunk"] == "11/11"
    assert run("pcap-inspect", d("tx_air.pcap"), "--summary") == 0
    assert "summary:" in capsys.readouterr().out
    # replaying the very same request pcap is refused
    assert run("rx", "--state-dir", d("node"), "--pcap", d("tx.pcap")) == 0
    assert "replay" in capsys.readouterr().out
    # live interface on a box without monitor mode: clean error, not a crash
    assert run("tx", "--state-dir", d("ctl"), "--dst", NODE_MAC, "--iface", "wlan0mon", "PING") == 3
    assert run("tx", "--state-dir", d("ctl"), "--dst", NODE_MAC, "NOPE") == 2
    assert run("rx", "--state-dir", d("node")) == 2
    assert run("rx", "--state-dir", d("node"), "--pcap", d("missing.pcap")) == 1


def test_bench_quick(capsys):
    from wifi_system.bench import run_bench
    rows = run_bench(quick=True, out=lambda s: None)
    cells = [r for r in rows if "drop" in r]
    assert len(cells) == 6 and all(r["ok"] == r["n"] for r in cells)
    assert cells[2]["avg_attempts"] > cells[0]["avg_attempts"]       # 50% loss needs more retransmits
    assert rows[-1]["cpu_frames_per_s"] > 200


def test_demo_end_to_end(tmp_path):
    lines = []
    res = run_demo(str(tmp_path), out=lines.append)
    assert lines[-1] == "DEMO PASSED"
    for name in ("session_air.pcap", "session_tx.pcap", "session_rx.pcap", "beacon.pcap"):
        assert w.pcap_linktype(str(tmp_path / name)) == 127 and w.read_pcap(str(tmp_path / name))
    assert res["script_bytes"] > 1500 and res["responses_redecoded"] >= 15
    assert set(res["hostile"].values()) >= {"untrusted", "bad_sig", "malformed", "fcs_fail", "bad_oui", "replay"}
    assert res["counters"]["fcs_fail"] >= 2 and res["counters"]["dropped_bg"] > 20
    assert sum(1 for l in lines if l.startswith("hostile:")) == 8

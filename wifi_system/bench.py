"""Sweep frame-drop rate x interference and measure reassembly reliability + goodput."""
from __future__ import annotations

import time

from . import wifi80211 as w
from .channel import Channel, ChannelConfig
from .link import Link, LinkTimeout
from .node import Node
from .protocol import Identity, MsgType


def make_pair(mac_n="02:57:49:00:00:01", mac_c="02:57:49:00:00:02") -> tuple[Node, Node]:
    n = Node(":memory:", Identity.generate("node"), mac_n)
    c = Node(":memory:", Identity.generate("ctl"), mac_c)
    n.trust("ctl", c.ident.public)
    c.trust("node", n.ident.public)
    return c, n


def run_cell(drop: float, interference: float, n_msgs: int, size: int, seed: int = 7) -> dict:
    c, n = make_pair()
    kw = dict(drop_rate=drop, dup_rate=0.10, reorder_rate=0.20, flip_rate=0.05, interference=interference)
    up = Channel(ChannelConfig(seed=seed, **kw))
    down = Channel(ChannelConfig(seed=seed + 1, **kw))
    link = Link(c, n, up, down, max_attempts=60)
    ok = attempts = 0
    for i in range(n_msgs):
        try:
            r = link.request(MsgType.SET, [f"k{i}".encode(), bytes([65 + i % 26]) * size])
            ok += 1 if r.ok else 0
            attempts += r.attempts
        except LinkTimeout:
            attempts += link.max_attempts
    air_s = (up.airtime_us + down.airtime_us) / 1e6
    st = {k: up.stats[k] + down.stats[k] for k in ("sent", "dropped", "flipped", "duplicated", "background")}
    out = {"drop": drop, "interference": interference, "ok": ok, "n": n_msgs, "avg_attempts": attempts / n_msgs,
           "goodput_bps": (ok * size * 8 / air_s) if air_s else 0.0, "air_ms": air_s * 1e3, **st,
           "fcs_fail": n.counters()["fcs_fail"], "keys": n.rt.kv_count()}
    c.close(); n.close()
    return out


def cpu_throughput(n_frames: int = 1500) -> float:
    """Signed-frame ingest rate (parse + FCS + Ed25519 verify + dedupe), frames per second."""
    c, n = make_pair()
    pk = []
    for i in range(n_frames // 8):
        _, p = c.request(MsgType.SET, [f"x{i}".encode(), b"z" * 1100], n.mac)    # 7 chunks
        pk += p
    t0 = time.perf_counter()
    n.process_batch(pk)
    dt = time.perf_counter() - t0
    assert n.rt.kv_count() == n_frames // 8
    return len(pk) / dt


def run_bench(quick: bool = False, out=print) -> list[dict]:
    drops = [0.0, 0.25, 0.5] if quick else [0.0, 0.10, 0.25, 0.40, 0.50]
    interf = [0.0, 2.0] if quick else [0.0, 1.0, 3.0]
    n_msgs, size = (4, 1000) if quick else (10, 1200)
    out(f"bench: {n_msgs} x SET of {size} B ({-(-size // 170) + 0} signed chunks each, +reply), dup 10%, "
        f"reorder 20%, bit-flip 5%, 6 Mbit/s OFDM")
    out(f"{'drop':>5} {'bg/frm':>6} {'ok':>6} {'attempts':>8} {'goodput':>12} {'air(ms)':>8} {'tx':>5} {'lost':>5} {'fcs':>4} {'bg':>5}")
    rows = []
    for itf in interf:
        for d in drops:
            r = run_cell(d, itf, n_msgs, size)
            rows.append(r)
            out(f"{d:>5.0%} {itf:>6.1f} {r['ok']:>3}/{r['n']:<2} {r['avg_attempts']:>8.2f} "
                f"{r['goodput_bps'] / 1000:>8.1f} kb/s {r['air_ms']:>8.1f} {r['sent']:>5} {r['dropped']:>5} "
                f"{r['fcs_fail']:>4} {r['background']:>5}")
    fps = cpu_throughput(400 if quick else 1500)
    out(f"ingest rate (parse+FCS+Ed25519+reassembly+SQLite): {fps:,.0f} signed frames/s on this CPU")
    rows.append({"cpu_frames_per_s": fps})
    return rows

"""End-to-end demo: controller <-> node over a lossy 802.11 channel full of other people's Wi-Fi traffic."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys

from . import attacks
from . import wifi80211 as w
from .channel import Channel, ChannelConfig
from .link import Link, Taps
from .node import Node
from .protocol import Identity, MsgType
from .runtime import pack_args

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NODE_MAC, CTL_MAC = "02:57:49:00:00:01", "02:57:49:00:00:02"


def _script() -> bytes:
    steps = [{"t": i * 5, "do": "set", "key": f"valve/{i}", "val": "open" if i % 2 else "shut"} for i in range(40)]
    return json.dumps({"name": "boot-script", "steps": steps}, separators=(",", ":")).encode()


def run_demo(outdir: str | None = None, out=print) -> dict:
    outdir = outdir or os.path.join(ROOT, "artifacts")
    os.makedirs(outdir, exist_ok=True)
    sd = os.path.join(outdir, "demo_node_state")
    shutil.rmtree(sd, ignore_errors=True)
    node = Node.create(os.path.join(sd, "node"), "node", NODE_MAC)
    ctl = Node.create(os.path.join(sd, "ctl"), "ctl", CTL_MAC)
    node.trust("ctl", ctl.ident.public)
    ctl.trust("node", node.ident.public)
    cfg = dict(drop_rate=0.15, dup_rate=0.10, reorder_rate=0.20, flip_rate=0.05, interference=1.5)
    up, down = Channel(ChannelConfig(seed=11, **cfg)), Channel(ChannelConfig(seed=12, **cfg))
    link = Link(ctl, node, up, down, max_attempts=40)
    out(f"node {w.mac_str(node.mac)} id={node.node_id:08x}   controller {w.mac_str(ctl.mac)} id={ctl.node_id:08x}")
    out(f"channel: drop 15%, dup 10%, reorder 20%, bit-flip 5%, ~1.5 foreign frames per frame, ch6 2437 MHz")
    out("-" * 78)
    results = {}

    def step(label, mt, args=None, show=lambda r: r.data.decode("utf-8", "replace")[:70]):
        r = link.request(mt, args)
        out(f"{label:<26} {r.status_name:<10} attempts={r.attempts:<2} {show(r)}")
        assert r.ok, (label, r.status_name, r.data)
        return r

    step("PING", MsgType.PING, show=lambda r: json.loads(r.data)["name"] + " rssi=" + str(json.loads(r.data)["rssi_dbm"]) + "dBm")
    step("SET temp=21.5", MsgType.SET, [b"sensor/temp", b"21.5"])
    got = step("GET temp", MsgType.GET, [b"sensor/temp"])
    assert got.data == b"21.5"
    script = _script()
    step(f"SET script ({len(script)} B)", MsgType.SET, [b"script/boot", script], show=lambda r: "version " + r.data.decode())
    back = step("GET script (multi-frame)", MsgType.GET, [b"script/boot"], show=lambda r: f"{len(r.data)} B round-trip")
    assert back.data == script, "multi-frame round trip mismatch"
    results["script_bytes"] = len(script)
    results["script_frames_each_way"] = -(-len(script) // 170)
    step("TASK echo", MsgType.TASK, [b"echo", b"hello", b"wifi"])
    h = step("TASK hash @script/boot", MsgType.TASK, [b"hash", b"@script/boot"])
    assert h.data.decode() == hashlib.sha256(script).hexdigest()
    step("TASK eval-expr", MsgType.TASK, [b"eval-expr", b"sqrt(2)*100+7"])
    step("TASK uptime", MsgType.RUN, [b"uptime"])
    step("TASK snapshot", MsgType.TASK, [b"snapshot"])
    step("SET alert/valve", MsgType.SET, [b"alert/valve", b"pressure high"])
    step("LIST", MsgType.LIST, [b""], show=lambda r: r.data.decode()[:70])
    step("DEL temp", MsgType.DEL, [b"sensor/temp"])
    r = step("BEACON cmd", MsgType.BEACON, [b"valve check"], show=lambda r: r.data.decode())
    # a standalone, periodic beacon
    bpkt = link.beacon()
    bev = [e for e in ctl.events if e["kind"] == "beacon"]
    assert bev, "controller never heard the beacon"
    out(f"{'BEACON frame heard':<26} {'OK':<10} ssid={bev[-1]['ssid']} rssi={bev[-1]['rssi']}dBm state={json.dumps(bev[-1]['state'], separators=(',', ':'))[:60]}")
    w.write_pcap(os.path.join(outdir, "beacon.pcap"), [bpkt])
    step("STATUS", MsgType.STATUS, show=lambda r: "keys=" + str(json.loads(r.data)["keys"]))
    out("-" * 78)

    # ---------------- hostile frames, injected clean (no channel loss) so each outcome is exact
    def snapshot_state():
        return hashlib.sha256(node.rt._dump()).hexdigest()

    base_state, base_keys = snapshot_state(), node.rt.kv_count()
    seq, evil = ctl.request(MsgType.SET, [b"evil", b"1"], node.mac)           # valid frame we never deliver
    rogue = Node(":memory:", Identity.generate("rogue"), CTL_MAC)
    _, rogue_pkts = rogue.request(MsgType.SET, [b"evil", b"2"], node.mac)
    first_set = next(p for p in link.taps.tx if w.decode_packet(p).frame.kind == "action")
    attacks_list = [
        ("untrusted key", rogue_pkts, "untrusted"),
        ("tampered payload (CRC+FCS fixed)", [attacks.tamper_payload(evil[0])], "bad_sig"),
        ("tampered payload (CRC stale)", [attacks.tamper_no_crc_fix(evil[0])], "malformed"),
        ("bad FCS", [attacks.break_fcs(evil[0])], "fcs_fail"),
        ("foreign OUI action frame", [attacks.wrong_oui(evil[0])], "bad_oui"),
        ("re-addressed frame", [attacks.readdress(evil[0], w.mac_bytes("02:57:49:00:00:99"))], "dropped_bg"),
        ("spoofed source MAC", [attacks.respoof_source(evil[0], w.mac_bytes("02:00:00:00:00:66"))], "bad_sig"),
        ("replay of first SET", [first_set], "replay"),
    ]
    results["hostile"] = {}
    for label, pkts, counter in attacks_list:
        before = node.counters()
        link.inject(pkts, lossless=True)
        after = node.counters()
        bumped = {k: after[k] - before[k] for k in after if after[k] != before[k] and k != "air_rx"}
        assert after[counter] == before[counter] + len(pkts), (label, counter, bumped)
        assert node.rt.kv_count() == base_keys and snapshot_state() == base_state, f"state changed by: {label}"
        out(f"hostile: {label:<34} -> {counter:<10} rejected, state unchanged")
        results["hostile"][label] = counter
    out("-" * 78)

    c = node.counters()
    out("node telemetry:  " + "  ".join(f"{k}={c[k]}" for k in ("air_rx", "frames_rx", "msgs_ok", "cmds_exec", "fcs_fail",
                                                                  "bad_oui", "malformed", "untrusted", "bad_sig",
                                                                  "replay", "dropped_bg", "dup_chunks", "reply_retx")))
    ch = {k: up.stats[k] + down.stats[k] for k in ("sent", "dropped", "duplicated", "reordered", "flipped", "background")}
    out("channel stats:   " + "  ".join(f"{k}={v}" for k, v in ch.items()))
    out(f"airtime: {(up.airtime_us + down.airtime_us) / 1e3:.1f} ms   command attempts: {link.attempts_total}")

    paths = link.taps.save(outdir, "session")
    for name, p in paths.items():
        n = len(w.read_pcap(p))
        out(f"wrote {p}  ({n} frames, DLT_IEEE802_11_RADIO)")
    out(f"wrote {os.path.join(outdir, 'beacon.pcap')}  (1 frame)")

    # a brand-new controller re-decodes the sniffer capture, proving the pcap is a complete record
    fresh = Node(":memory:", ctl.ident, CTL_MAC)
    fresh.trust("node", node.ident.public)
    fresh.process_batch([p for _, p in w.read_pcap(paths["air"])])
    nresp = len([e for e in fresh.events if e["kind"] == "response"])
    nbea = len([e for e in fresh.events if e["kind"] == "beacon"])
    out(f"re-decoded session_air.pcap offline: {nresp} signed responses, {nbea} beacons recovered")
    assert nresp >= 15 and nbea >= 1
    results.update(counters=c, channel=ch, pcaps=paths, responses_redecoded=nresp, beacons_redecoded=nbea)
    node.close(); ctl.close(); fresh.close()
    out("DEMO PASSED")
    return results


def main(argv=None) -> int:
    run_demo(argv[0] if argv else None)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

"""Command line: python3 -m wifi_system <command>."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import wifi80211 as w
from .channel import impair_packets
from .node import IDENTITY_FILE, Node, Response
from .protocol import Identity, MsgType, ProtocolError, load_public, unpack_frame
from .runtime import pack_args

CMDS = {"PING": MsgType.PING, "STATUS": MsgType.STATUS, "SET": MsgType.SET, "GET": MsgType.GET,
        "DEL": MsgType.DEL, "LIST": MsgType.LIST, "TASK": MsgType.TASK, "RUN": MsgType.RUN,
        "BEACON": MsgType.BEACON}


def _show(data: bytes) -> str:
    try:
        s = data.decode("utf-8")
        if s.isprintable():
            return s if len(s) <= 400 else s[:400] + f"... ({len(data)} B)"
    except UnicodeDecodeError:
        pass
    return "0x" + data[:64].hex() + ("..." if len(data) > 64 else "")


def _arg_bytes(a: str) -> bytes:
    if a.startswith("@") and len(a) > 1 and os.path.isfile(a[1:]):
        with open(a[1:], "rb") as f:
            return f.read()
    return a.encode()


def _read_packets(path: str) -> list[bytes]:
    return [p for _, p in w.read_pcap(path)]


def cmd_keygen(a) -> int:
    ident = Identity.generate(a.name)
    ident.save(a.out)
    pub = a.pub or (a.out[:-5] if a.out.endswith(".json") else a.out) + ".pub.json"
    ident.save_public(pub)
    print(f"identity {ident.node_id:08x}  private={a.out}  public={pub}")
    return 0


def cmd_node_init(a) -> int:
    ident = Identity.load(a.key) if a.key else None
    if ident:
        ident.name = a.name
    n = Node.create(a.state_dir, a.name, a.mac, ident)
    print(f"node {a.name} mac={a.mac} id={n.node_id:08x} state={a.state_dir}")
    n.close()
    return 0


def cmd_trust(a) -> int:
    n = Node.load(a.state_dir)
    name, pub = load_public(a.pub)
    nid = n.trust(a.name or name, pub)
    print(f"trusted {a.name or name} id={nid:08x}")
    n.close()
    return 0


def cmd_tx(a) -> int:
    n = Node.load(a.state_dir)
    cmd = a.command.upper()
    if cmd not in CMDS:
        print(f"unknown command {cmd}; one of {', '.join(CMDS)}", file=sys.stderr)
        return 2
    args = [_arg_bytes(x) for x in a.args]
    seq, pkts = n.request(CMDS[cmd], args, a.dst)
    print(f"{cmd} seq={seq} frames={len(pkts)} payload_bytes={len(pack_args(args)) if args else 0} dst={a.dst}")
    if a.out:
        w.write_pcap(a.out, pkts)
        print(f"wrote {a.out}")
    rc = 0
    if a.iface:
        from .transport import RawSocketTransport, TransportError, request_live
        try:
            t = RawSocketTransport(a.iface, tx_fcs=a.tx_fcs)
        except TransportError as e:
            print(f"transport: {e}", file=sys.stderr)
            return 3
        peer = next((nid for nid in n.rt.trusted()), None)
        r = request_live(n, t, pkts, seq, peer, timeout=a.timeout)
        t.close()
        if r is None:
            print("no response")
            rc = 1
        else:
            print(f"response {r.status_name}: {_show(r.data)}")
    n.close()
    return rc


def _summarise(node: Node, start: int) -> None:
    for e in node.events[start:]:
        if e["kind"] == "command":
            print(f"  exec   {e['what']:<8} seq={e['seq']} from {e['node']} -> {e['status']}")
        elif e["kind"] == "beacon":
            print(f"  beacon ssid={e['ssid']} from {e['src']} rssi={e['rssi']}dBm state={json.dumps(e['state'], separators=(',', ':'))}")
        elif e["kind"] == "response":
            print(f"  response req_seq={e['req_seq']} {e['status']} ({e['bytes']} B)")
        elif e["kind"] == "reject":
            print(f"  reject {e['what']:<10} {e.get('why', '')}")


def cmd_rx(a) -> int:
    n = Node.load(a.state_dir)
    rc = 0
    if a.iface:
        from .transport import RawSocketTransport, TransportError, serve
        try:
            t = RawSocketTransport(a.iface, tx_fcs=a.tx_fcs)
        except TransportError as e:
            print(f"transport: {e}", file=sys.stderr)
            return 3
        print(f"serving on {a.iface} for {a.duration}s ...")
        cnt = serve(n, t, a.duration)
        t.close()
        print(f"{cnt} packets received")
    else:
        pkts = _read_packets(a.pcap)
        replies = n.process_batch(pkts)
        print(f"{len(pkts)} packets in, {len(replies)} reply frames out")
        _summarise(n, 0)
        if a.out:
            w.write_pcap(a.out, replies)
            print(f"wrote {a.out}")
    c = n.counters()
    print("counters: " + " ".join(f"{k}={v}" for k, v in c.items() if v))
    n.close()
    return rc


def cmd_decode(a) -> int:
    n = Node.load(a.state_dir)
    n.process_batch(_read_packets(a.pcap))
    for (nid, rs), r in sorted(n.responses.items()):
        print(f"response from {nid:08x} to seq {rs}: {r.status_name}  {_show(r.data)}")
    _summarise(n, 0)
    n.close()
    return 0


def cmd_beacon(a) -> int:
    n = Node.load(a.state_dir)
    pkt = n.beacon_packet(a.alert)
    f = w.decode_packet(pkt).frame
    print(f"beacon ssid={f.ssid} ch={f.channel} {len(pkt)} bytes; vendor payload {len(f.vendor_payload)} B")
    if a.out:
        w.write_pcap(a.out, [pkt])
        print(f"wrote {a.out}")
    if a.iface:
        from .transport import RawSocketTransport, TransportError
        try:
            t = RawSocketTransport(a.iface, tx_fcs=a.tx_fcs)
        except TransportError as e:
            print(f"transport: {e}", file=sys.stderr)
            return 3
        t.send(pkt)
        t.close()
    n.close()
    return 0


def cmd_impair(a) -> int:
    pkts = _read_packets(a.inp)
    out, st = impair_packets(pkts, seed=a.seed, drop_rate=a.drop, dup_rate=a.dup, reorder_rate=a.reorder,
                             flip_rate=a.flip, interference=a.interference, path_loss_db=a.path_loss)
    w.write_pcap(a.out, out)
    print(f"{len(pkts)} frames in, {len(out)} out -> {a.out}   " + " ".join(f"{k}={v}" for k, v in sorted(st.items())))
    return 0


def inspect_packet(i: int, ts: float, raw: bytes) -> dict:
    d: dict = {"n": i, "ts": round(ts, 6), "len": len(raw)}
    try:
        rt, d11, ok = w.split_packet(raw)
    except w.FrameError as e:
        d["error"] = str(e)
        return d
    d.update(freq=rt.freq, channel=w.freq_to_channel(rt.freq) if rt.freq else None, rssi_dbm=rt.signal_dbm,
             rate_mbps=(rt.rate or 0) / 2, fcs=("ok" if ok else "BAD") if ok is not None else "none")
    if ok is False:
        d["kind"] = "corrupt"
        return d
    try:
        f = w.parse_dot11(d11)
    except w.FrameError as e:
        d["error"] = str(e)
        return d
    d.update(kind=f.kind, sa=w.mac_str(f.addr2) if f.addr2 else None, da=w.mac_str(f.addr1), sn=f.seq)
    if f.ssid is not None:
        d["ssid"] = f.ssid
    if f.vendor_oui is not None:
        d["oui"] = f.vendor_oui.hex(":") if hasattr(f.vendor_oui, "hex") else None
        if f.vendor_payload is not None and f.vendor_type in (w.VTYPE_ACTION, w.VTYPE_BEACON):
            try:
                fr, _, _ = unpack_frame(f.vendor_payload)
                d["wifisys"] = {"type": (MsgType(fr.msg_type & 0x7F).name if (fr.msg_type & 0x7F) in MsgType._value2member_map_ else fr.msg_type)
                                + (" (resp)" if fr.msg_type & 0x80 else ""),
                                "node": f"{fr.node_id:08x}", "seq": fr.seq, "chunk": f"{fr.chunk_idx + 1}/{fr.chunk_total}",
                                "payload": fr.payload_len if hasattr(fr, "payload_len") else len(fr.payload)}
            except ProtocolError:
                d["wifisys"] = "undecodable"
    return d


def cmd_inspect(a) -> int:
    recs = w.read_pcap(a.pcap)
    print(f"{a.pcap}: libpcap linktype {w.pcap_linktype(a.pcap)} (DLT_IEEE802_11_RADIO), {len(recs)} frames")
    summary: dict[str, int] = {}
    for i, (ts, raw) in enumerate(recs, 1):
        d = inspect_packet(i, ts, raw)
        k = d.get("kind", "error")
        if "wifisys" in d:
            k += "*"
        summary[k] = summary.get(k, 0) + 1
        if a.json:
            print(json.dumps(d))
        elif not a.summary:
            ws = d.get("wifisys")
            extra = (f" {ws['type']} node={ws['node']} seq={ws['seq']} chunk={ws['chunk']} len={ws['payload']}"
                     if isinstance(ws, dict) else (f" ssid={d['ssid']}" if d.get("ssid") else ""))
            print(f"{i:>4} {d.get('rssi_dbm', ''):>4}dBm ch{d.get('channel')} fcs={d.get('fcs')} {d.get('kind', 'error'):<9} "
                  f"{d.get('sa', '-')}->{d.get('da', '-')} sn={d.get('sn', '-')}{extra}")
    print("summary: " + ", ".join(f"{k}={v}" for k, v in sorted(summary.items())) + "   (* = wifi-system frames)")
    return 0


def cmd_bench(a) -> int:
    from .bench import run_bench
    run_bench(quick=a.quick)
    return 0


def cmd_demo(a) -> int:
    from .demo import run_demo
    try:
        run_demo(a.outdir)
    except AssertionError as e:
        print(f"DEMO FAILED: {e}", file=sys.stderr)
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="wifi_system", description="A stateful system that lives inside raw 802.11 frames")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("keygen", help="generate an Ed25519 identity")
    s.add_argument("--name", default="node"); s.add_argument("--out", required=True); s.add_argument("--pub")
    s.set_defaults(fn=cmd_keygen)

    s = sub.add_parser("node-init", help="create a node (or controller) state directory")
    s.add_argument("--state-dir", required=True); s.add_argument("--name", default="node")
    s.add_argument("--mac", required=True); s.add_argument("--key", help="existing identity json (else generated)")
    s.set_defaults(fn=cmd_node_init)

    s = sub.add_parser("trust", help="trust a peer's public key")
    s.add_argument("--state-dir", required=True); s.add_argument("--pub", required=True); s.add_argument("--name")
    s.set_defaults(fn=cmd_trust)

    s = sub.add_parser("tx", help="build (and optionally inject) a signed command")
    s.add_argument("--state-dir", required=True); s.add_argument("--dst", required=True, help="target node MAC")
    s.add_argument("--out", help="write the frames to a pcap"); s.add_argument("--iface", help="monitor-mode interface, e.g. wlan0mon")
    s.add_argument("--timeout", type=float, default=3.0); s.add_argument("--tx-fcs", action="store_true")
    s.add_argument("command"); s.add_argument("args", nargs="*", help="arguments; @file reads a file")
    s.set_defaults(fn=cmd_tx)

    s = sub.add_parser("rx", help="run a node over a pcap or a live monitor-mode interface")
    s.add_argument("--state-dir", required=True); s.add_argument("--pcap"); s.add_argument("--out")
    s.add_argument("--iface"); s.add_argument("--duration", type=float, default=60.0); s.add_argument("--tx-fcs", action="store_true")
    s.set_defaults(fn=cmd_rx)

    s = sub.add_parser("decode", help="verify and print the responses / beacons found in a pcap")
    s.add_argument("--state-dir", required=True); s.add_argument("--pcap", required=True)
    s.set_defaults(fn=cmd_decode)

    s = sub.add_parser("beacon", help="emit a signed 802.11 Beacon frame")
    s.add_argument("--state-dir", required=True); s.add_argument("--alert"); s.add_argument("--out")
    s.add_argument("--iface"); s.add_argument("--tx-fcs", action="store_true")
    s.set_defaults(fn=cmd_beacon)

    s = sub.add_parser("impair", help="pass a pcap through the lossy 802.11 channel simulator")
    s.add_argument("--in", dest="inp", required=True); s.add_argument("--out", required=True)
    s.add_argument("--seed", type=int, default=1); s.add_argument("--drop", type=float, default=0.0)
    s.add_argument("--dup", type=float, default=0.0); s.add_argument("--reorder", type=float, default=0.0)
    s.add_argument("--flip", type=float, default=0.0); s.add_argument("--interference", type=float, default=0.0)
    s.add_argument("--path-loss", type=float, default=55.0)
    s.set_defaults(fn=cmd_impair)

    s = sub.add_parser("pcap-inspect", help="dissect a pcap without keys")
    s.add_argument("pcap"); s.add_argument("--json", action="store_true"); s.add_argument("--summary", action="store_true")
    s.set_defaults(fn=cmd_inspect)

    s = sub.add_parser("bench", help="sweep drop rate x interference")
    s.add_argument("--quick", action="store_true"); s.set_defaults(fn=cmd_bench)

    s = sub.add_parser("demo", help="full controller <-> node session over a lossy channel")
    s.add_argument("--outdir"); s.set_defaults(fn=cmd_demo)
    return p


def main(argv=None) -> int:
    a = build_parser().parse_args(argv)
    if a.cmd == "rx" and not (a.pcap or a.iface):
        print("rx needs --pcap or --iface", file=sys.stderr)
        return 2
    try:
        return a.fn(a)
    except (OSError, ValueError, w.PcapError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

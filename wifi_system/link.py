"""A simulated over-the-air link between a controller Node and a target Node, with pcap taps."""
from __future__ import annotations

import os
from dataclasses import dataclass, field

from . import wifi80211 as w
from .channel import Channel
from .node import Node, Response


class LinkTimeout(RuntimeError):
    pass


@dataclass
class Taps:
    tx: list = field(default_factory=list)      # clean frames the controller transmitted
    rx: list = field(default_factory=list)      # frames the controller received (post-channel)
    air: list = field(default_factory=list)     # monitor-mode sniffer: everything post-channel, both directions

    def save(self, outdir: str, prefix: str = "session") -> dict[str, str]:
        os.makedirs(outdir, exist_ok=True)
        paths = {}
        for name in ("tx", "rx", "air"):
            p = os.path.join(outdir, f"{prefix}_{name}.pcap")
            w.write_pcap(p, getattr(self, name))
            paths[name] = p
        return paths


class Link:
    def __init__(self, controller: Node, target: Node, up: Channel, down: Channel | None = None,
                 max_attempts: int = 40, taps: Taps | None = None):
        self.c, self.n = controller, target
        self.up, self.down = up, down or up
        self.max_attempts = max_attempts
        self.taps = taps or Taps()
        self.attempts_total = 0

    def deliver(self, pkts: list[bytes]) -> list[bytes]:
        """controller -> air -> target -> air -> controller.  Returns the packets the target replied with (pre-air)."""
        self.taps.tx.extend(pkts)
        got = self.up.transmit(pkts)
        self.taps.air.extend(got)
        replies = self.n.process_batch(got)
        back = self.down.transmit(replies)
        self.taps.air.extend(back)
        self.taps.rx.extend(back)
        self.c.process_batch(back)
        return replies

    def request(self, msg_type: int, args: list[bytes] | None = None) -> Response:
        seq, pkts = self.c.request(msg_type, args, self.n.mac)
        self.last_packets = pkts
        for attempt in range(1, self.max_attempts + 1):
            self.attempts_total += 1
            self.deliver(pkts)
            r = self.c.responses.pop((self.n.node_id, seq), None)
            if r is not None:
                r.attempts = attempt
                return r
        raise LinkTimeout(f"no response to seq {seq} after {self.max_attempts} attempts")

    def beacon(self, alert: str | None = None) -> bytes:
        pkt = self.n.beacon_packet(alert)
        back = self.down.transmit([pkt])
        self.taps.air.extend(back)
        self.taps.rx.extend(back)
        self.c.process_batch(back)
        return pkt

    def inject(self, pkts: list[bytes], lossless: bool = False) -> None:
        """Hostile / extra frames from an arbitrary radio, straight onto the air toward the target
        (lossless=True skips the channel model so each frame arrives exactly as built)."""
        got = list(pkts) if lossless else self.up.transmit(pkts)
        self.taps.air.extend(got)
        replies = self.n.process_batch(got)
        back = self.down.transmit(replies)
        self.taps.air.extend(back)
        self.taps.rx.extend(back)
        self.c.process_batch(back)

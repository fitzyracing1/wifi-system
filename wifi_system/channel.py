"""Lossy 802.11 RF channel simulator.

Takes radiotap packets in, returns what a monitor-mode receiver would capture:

  * RSSI from tx power - path loss + log-normal shadowing, versus a noise floor; frames whose SNR is
    below min_snr_db are dropped with rising probability
  * random frame drops, duplicate retransmits (Retry bit not set: a MAC-level repeat of the same frame)
  * out-of-order delivery (a frame is held back by 1..reorder_window slots)
  * bit flips inside the 802.11 frame (the FCS catches them)
  * interference: other networks' beacons, probe requests, QoS data, ACKs, and foreign ESP-NOW-style
    action frames (18:fe:34), injected at a mean rate of "interference" frames per signal frame
"""
from __future__ import annotations

import math
import random
from collections import Counter
from dataclasses import dataclass

from . import wifi80211 as w

FOREIGN_SSIDS = ["HomeWiFi-5G", "xfinitywifi", "NETGEAR42", "CoffeeShop_Guest", "ESP_ab12cd", "linksys",
                 "TP-Link_9F2A", "AndroidAP", "iot-cam-07", "Hidden-Lab"]
WMM_OUI = bytes.fromhex("0050f2")
ESPNOW_OUI = bytes.fromhex("18fe34")


@dataclass
class ChannelConfig:
    seed: int = 1
    freq: int = 2437
    rate: int = 12                  # 6 Mbit/s
    tx_power_dbm: float = 15.0
    path_loss_db: float = 55.0
    shadow_sigma_db: float = 2.0
    noise_floor_dbm: float = -95.0
    min_snr_db: float = 6.0
    drop_rate: float = 0.0
    dup_rate: float = 0.0
    reorder_rate: float = 0.0
    reorder_window: int = 3
    flip_rate: float = 0.0
    max_flips: int = 3
    interference: float = 0.0


def background_frame(rng: random.Random) -> bytes:
    """One 802.11 frame (no radiotap / FCS) from some other network."""
    mac = bytes([rng.choice([0x00, 0x02, 0x10, 0x3c, 0xa4, 0xd8]), *rng.randbytes(5)])
    peer = bytes([0x00, *rng.randbytes(5)])
    seq = rng.randrange(4096)
    kind = rng.choices(["beacon", "probe", "data", "ack", "foreign_action"], [4, 3, 4, 2, 1])[0]
    if kind == "beacon":
        return w.build_beacon(mac, rng.choice(FOREIGN_SSIDS), seq, tsf_us=rng.getrandbits(40),
                              channel=rng.choice([1, 6, 11]),
                              vendor=(WMM_OUI, 2, bytes([1, 1, 0x80, 0, 3, 0xA4, 0, 0])) if rng.random() < 0.5 else None)
    if kind == "probe":
        return w.build_probe_request(mac, rng.choice(FOREIGN_SSIDS), seq)
    if kind == "data":
        return w.build_qos_data(mac, peer, peer, seq, rng.randbytes(rng.randrange(24, 200)))
    if kind == "ack":
        return w.build_ack(peer)
    return w.build_action(mac, w.BROADCAST, mac, seq, rng.randbytes(rng.randrange(8, 64)), oui=ESPNOW_OUI)


def _poisson(rng: random.Random, lam: float) -> int:
    if lam <= 0:
        return 0
    if lam > 30:
        return max(0, int(rng.gauss(lam, math.sqrt(lam))))
    limit, k, p = math.exp(-lam), 0, 1.0
    while True:
        p *= rng.random()
        if p <= limit:
            return k
        k += 1


class Channel:
    def __init__(self, config: ChannelConfig | None = None, **kw):
        self.cfg = config or ChannelConfig(**kw)
        self.rng = random.Random(self.cfg.seed)
        self.stats: Counter = Counter()
        self.airtime_us = 0
        self.time_us = 1_000_000

    def _emit(self, dot11_fcs: bytes, rssi: float) -> bytes:
        c = self.cfg
        at = w.airtime_us(len(dot11_fcs), c.rate)
        self.time_us += at + 50
        return w.build_radiotap(c.freq, round(rssi), c.rate, self.time_us, fcs=True) + dot11_fcs

    def transmit(self, packets: list[bytes]) -> list[bytes]:
        c, rng, st = self.cfg, self.rng, self.stats
        items: list[tuple[float, bytes, float]] = []     # (sort key, dot11+fcs, rssi)
        pos = 0
        for pkt in packets:
            try:
                rt = w.parse_radiotap(pkt)
            except w.FrameError:
                st["invalid_tx"] += 1
                continue
            body = pkt[rt.length:]
            if not rt.has_fcs:
                body += w.crc32_fcs(body)
            st["sent"] += 1
            self.airtime_us += w.airtime_us(len(body), c.rate)
            for _ in range(_poisson(rng, c.interference)):
                bg = background_frame(rng)
                bgf = bg + w.crc32_fcs(bg)
                items.append((pos, bgf, rng.uniform(-92, -45)))
                self.airtime_us += w.airtime_us(len(bgf), c.rate)
                st["background"] += 1
                pos += 1
            rssi = c.tx_power_dbm - c.path_loss_db + rng.gauss(0, c.shadow_sigma_db)
            snr = rssi - c.noise_floor_dbm
            p_drop = c.drop_rate
            if snr < c.min_snr_db:
                p_drop = max(p_drop, min(1.0, (c.min_snr_db - snr) / 6.0))
            if rng.random() < p_drop:
                st["dropped"] += 1
                pos += 1
                continue
            copies = 2 if rng.random() < c.dup_rate else 1
            if copies == 2:
                st["duplicated"] += 1
                self.airtime_us += w.airtime_us(len(body), c.rate)
            for k in range(copies):
                data = bytearray(body)
                if rng.random() < c.flip_rate:
                    for _ in range(rng.randint(1, c.max_flips)):
                        i = rng.randrange(len(data) * 8)
                        data[i // 8] ^= 1 << (i % 8)
                    st["flipped"] += 1
                key = pos + 0.01 * k
                if rng.random() < c.reorder_rate:
                    key += rng.randint(1, c.reorder_window)
                    st["reordered"] += 1
                items.append((key, bytes(data), rssi + rng.gauss(0, 0.7)))
            pos += 1
        items.sort(key=lambda t: t[0])
        out = [self._emit(d, r) for _, d, r in items]
        st["delivered"] += len(out)
        return out


def impair_packets(packets: list[bytes], **kw) -> tuple[list[bytes], Counter]:
    ch = Channel(**kw)
    return ch.transmit(packets), ch.stats

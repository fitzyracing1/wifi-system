"""Real Linux monitor-mode transport over an AF_PACKET / SOCK_RAW socket.

Not used by demo / tests on the box.  To use it on a real adapter:

    sudo ip link set wlan0 down && sudo iw dev wlan0 set type monitor && sudo ip link set wlan0 up
    sudo iw dev wlan0 set channel 6
    sudo python3 -m wifi_system rx --state-dir node --iface wlan0 --duration 60

Received buffers start with a radiotap header, exactly the format of the .pcap files.  Transmit
buffers are radiotap + 802.11 frame WITHOUT FCS by default (the driver appends it, as with aireplay-ng /
scapy injection); use tx_fcs=True for drivers that expect an FCS in the buffer.

The socket object is injectable, so the tests drive this class over an AF_UNIX datagram socketpair.
"""
from __future__ import annotations

import select
import socket
import struct
import time

from . import wifi80211 as w

ETH_P_ALL = 0x0003
ARPHRD_IEEE80211_RADIOTAP = 803


class TransportError(RuntimeError):
    pass


def iface_is_monitor(iface: str, sysfs: str = "/sys/class/net") -> bool:
    try:
        with open(f"{sysfs}/{iface}/type") as f:
            return int(f.read().strip()) == ARPHRD_IEEE80211_RADIOTAP
    except (OSError, ValueError):
        return False


class RawSocketTransport:
    def __init__(self, iface: str | None = None, sock: socket.socket | None = None, tx_fcs: bool = False,
                 require_monitor: bool = True, sysfs: str = "/sys/class/net"):
        self.iface, self.tx_fcs = iface, tx_fcs
        if sock is None:
            if not hasattr(socket, "AF_PACKET"):
                raise TransportError("AF_PACKET is not available on this platform (Linux only)")
            if not iface:
                raise TransportError("an interface name (e.g. wlan0mon) is required")
            if require_monitor and not iface_is_monitor(iface, sysfs):
                raise TransportError(f"{iface} is not in monitor mode (ARPHRD_IEEE80211_RADIOTAP / type 803); "
                                     "see the README for the iw commands")
            try:
                sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
                sock.bind((iface, 0))
            except PermissionError as e:
                raise TransportError("raw sockets need root (or CAP_NET_RAW)") from e
            except OSError as e:
                raise TransportError(f"cannot open {iface}: {e}") from e
        self.sock = sock
        self.sent = 0
        self.received = 0

    def send(self, packet: bytes) -> None:
        rt = w.parse_radiotap(packet)
        if rt.has_fcs and not self.tx_fcs:
            # strip the trailing FCS and clear the radiotap FCS flag so the driver appends its own
            body = packet[rt.length:-4]
            hdr = bytearray(packet[:rt.length])
            off = self._flags_offset(rt)
            if off is not None:
                hdr[off] &= ~w.RT_FLAG_FCS & 0xFF
            packet = bytes(hdr) + body
        self.sock.send(packet)
        self.sent += 1

    @staticmethod
    def _flags_offset(rt: w.Radiotap) -> int | None:
        if not rt.present & 0x2:
            return None
        return 16 if rt.present & 0x1 else 8

    def recv(self, timeout: float = 0.5) -> bytes | None:
        r, _, _ = select.select([self.sock], [], [], timeout)
        if not r:
            return None
        data = self.sock.recv(65535)
        self.received += 1
        return data

    def close(self) -> None:
        self.sock.close()


def serve(node, transport: RawSocketTransport, duration: float, idle: float = 0.2) -> int:
    """Receive on the transport, feed the node, transmit its replies.  Returns number of packets received."""
    end, n = time.monotonic() + duration, 0
    while time.monotonic() < end:
        pkt = transport.recv(min(idle, max(0.0, end - time.monotonic())))
        if pkt is None:
            continue
        n += 1
        try:
            replies = node.process_batch([pkt])
        except w.FrameError:
            continue
        for r in replies:
            transport.send(r)
    return n


def request_live(controller, transport: RawSocketTransport, packets: list[bytes], seq: int, peer_id: int,
                 timeout: float = 3.0, attempts: int = 5):
    """Send request packets, wait for the matching response, retransmitting on timeout."""
    for _ in range(attempts):
        for p in packets:
            transport.send(p)
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            pkt = transport.recv(0.1)
            if pkt is None:
                continue
            controller.process_batch([pkt])
            r = controller.responses.pop((peer_id, seq), None)
            if r is not None:
                return r
    return None

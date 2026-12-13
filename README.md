# wifi-system

A real, stateful system that lives **inside raw IEEE 802.11 frames**. Commands, state updates, tasks, replies
and one-way beacons are all Ed25519-signed messages carried in Wi-Fi management frames. There is no router, no
association, no DHCP, no IP/TCP/HTTP and no agent: the "network" is the radio channel itself.

Pure Python 3.10+ stdlib plus `cryptography` (Ed25519). No scapy, no numpy, no root needed to run the demo,
the simulator or the tests.

```
 controller node                      the air (802.11 ch 6, 2437 MHz)                 target node
 ┌───────────────┐   Radiotap | Vendor Action frame | FCS    ┌──────────────────────────────┐
 │ signs + chunks│ ───────────────────────────────────────▶  │ FCS ▸ OUI ▸ CRC ▸ trusted key │
 │ retransmits   │                                           │ ▸ Ed25519 ▸ replay ▸ reassemble│
 │ same seq      │ ◀───────────────────────────────────────  │ ▸ execute ▸ SQLite state       │
 └───────────────┘   signed Action replies  +  Beacons       └──────────────────────────────┘
          lossy channel simulator: RSSI, drops, dups, reorder, bit flips, other people's Wi-Fi
```

## On-air format

Radiotap header (24 B: TSFT, flags with FCS, rate, channel, dBm signal, antenna) followed by one of

**Vendor-Specific Public Action frame** (ESP-NOW style, subtype 13) carrying commands and replies:

```
D0 00 | dur(2) | DA(6) | SA(6) | BSSID(6) | seqctl(2) |
7F | OUI(3) | rand(4) | DD len OUI(3) type(1) PAYLOAD(<=250) | FCS(4, LE CRC32)
```

**Beacon frame** (subtype 8): fixed fields, SSID IE (`wifisys-<name>`), rates, DS-params and a vendor IE carrying
a signed state / alert summary. A beacon is the one-way broadcast plane: any receiver in range with the
sender's public key gets authenticated state with no round trip.

The PAYLOAD is one signed protocol frame, at most 250 bytes (see `protocol.py`):

```
header 12 B  ver, type, node_id(4), seq(2), chunk_idx, chunk_total, len
payload      <= 170 B
signature    64 B  Ed25519 over DOMAIN || SA || DA || header || payload
crc32        4 B
```

The signature **binds the 802.11 source and destination MACs**, so a captured frame cannot be re-addressed or
re-sourced. Messages up to **32 KiB** are split into up to 255 signed chunks, reassembled in any order, with
duplicate chunks ignored. Replay protection is a per-peer 16-bit sequence number (strictly newer, mod 2^16).
A retransmitted request (same seq) is **not** re-executed; the node re-sends its cached reply instead.

## Ingest pipeline and telemetry counters

| counter | meaning |
|---|---|
| `fcs_fail` | 802.11 FCS mismatch (bit errors, injected garbage) |
| `dropped_bg` | other networks' traffic, or an action frame not addressed to this node |
| `bad_oui` | vendor action frame with a foreign OUI (e.g. real ESP-NOW 18:fe:34) |
| `malformed` | bad radiotap / 802.11 structure, protocol CRC, length or chunk fields |
| `untrusted` | signer's node_id is not in the trusted peer registry |
| `bad_sig` | Ed25519 failed (tampered, re-addressed, spoofed source MAC) |
| `replay` | sequence number not newer than the last accepted from that peer |
| `dup_chunks`, `reply_retx`, `dup_beacons` | benign duplicate handling |

Also `air_rx`, `frames_rx`, `frames_tx`, `msgs_ok`, `cmds_exec`, `responses_rx`, `beacons_rx`, `beacons_tx`.
The `STATUS` command returns them over the air.

## Commands

`PING`, `STATUS`, `SET k v`, `GET k`, `DEL k`, `LIST [prefix]`, `TASK|RUN name args...` (allowlist: `echo`,
`hash` (`@key` hashes a stored value), `eval-expr` (AST-whitelisted math), `uptime`, `snapshot [dump]`) and
`BEACON [alert]` (node emits a real signed 802.11 Beacon). State is a SQLite file per node.

## Quick start

```
pip install cryptography pytest          # scapy optional (extra cross-check test)
python3 -m pytest -q
python3 demo.py                          # writes artifacts/*.pcap  (gitignored)
python3 bench.py --quick
```

Demo output: `artifacts/session_air.pcap` (monitor-mode sniffer view, both directions, with other networks'
traffic), `session_tx.pcap` (controller's transmitted frames), `session_rx.pcap` (frames the controller
received), `beacon.pcap`. All are libpcap, linktype **127 (DLT_IEEE802_11_RADIO)** and open in Wireshark /
`tcpdump -e -n -r`. `python3 -m wifi_system pcap-inspect artifacts/session_air.pcap` dissects them without keys.

### CLI

```
python3 -m wifi_system keygen --name node --out node.key.json        # also writes node.key.pub.json
python3 -m wifi_system keygen --name ctl  --out ctl.key.json
python3 -m wifi_system node-init --state-dir node --name node --mac 02:57:49:00:00:01 --key node.key.json
python3 -m wifi_system node-init --state-dir ctl  --name ctl  --mac 02:57:49:00:00:02 --key ctl.key.json
python3 -m wifi_system trust --state-dir node --pub ctl.key.pub.json
python3 -m wifi_system trust --state-dir ctl  --pub node.key.pub.json

python3 -m wifi_system tx --state-dir ctl --dst 02:57:49:00:00:01 --out tx.pcap SET greeting hello
python3 -m wifi_system tx --state-dir ctl --dst 02:57:49:00:00:01 --out big.pcap SET script @script.txt   # multi-frame
python3 -m wifi_system impair --in tx.pcap --out tx_air.pcap --drop 0.2 --dup 0.3 --reorder 0.3 --interference 2
python3 -m wifi_system rx --state-dir node --pcap tx_air.pcap --out reply.pcap
python3 -m wifi_system decode --state-dir ctl --pcap reply.pcap
python3 -m wifi_system beacon --state-dir node --alert "valve open" --out beacon.pcap
python3 -m wifi_system pcap-inspect reply.pcap [--json|--summary]
python3 -m wifi_system bench [--quick]     ;  python3 -m wifi_system demo [--outdir DIR]
```

## Real hardware (Linux monitor mode)

Everything above is simulated on the box. `transport.py` implements the real radio path with an
`AF_PACKET` / `SOCK_RAW` socket; it is enabled only by an explicit `--iface` and refuses interfaces that are not
in monitor mode (ARPHRD type 803). It was exercised in tests over an AF_UNIX datagram socketpair, **not** on a
real adapter. You need root (or CAP_NET_RAW) and a card/driver that supports monitor mode + injection
(e.g. Atheros ath9k/ath9k_htc, MediaTek mt76 (mt7612u/mt7921u), Realtek rtl88xxau with the aircrack-ng driver):

```
sudo ip link set wlan0 down
sudo iw dev wlan0 set type monitor
sudo ip link set wlan0 up
sudo iw dev wlan0 set channel 6
sudo python3 -m wifi_system rx --state-dir node --iface wlan0 --duration 120      # the node, on air
sudo python3 -m wifi_system tx --state-dir ctl --dst 02:57:49:00:00:01 --iface wlan0 PING   # controller, on another radio
sudo python3 -m wifi_system beacon --state-dir node --alert "hello" --iface wlan0
```

Transmit buffers are radiotap + 802.11 **without FCS** by default (the driver appends it, as with aireplay-ng);
add `--tx-fcs` if your driver expects the FCS in the buffer. Run node and controller on two radios (or two
machines); a single radio does not hear its own injected frames on most drivers. Use channel 1/6/11 and
respect your local regulations on transmit power and frame injection.

**ESP32 / ESP-NOW interop.** The action frame layout is ESP-NOW's: category 0x7F, OUI, 4 random bytes, vendor
IE with type 0x04. To talk to an ESP32, construct `Node(..., oui=bytes.fromhex("18fe34"))` (ESP-NOW's OUI)
and implement the same 250-byte signed frame (`protocol.py` is ~200 lines; Ed25519 is in mbedTLS / libsodium)
in firmware, then use `esp_wifi_set_promiscuous` to receive raw frames or `esp_now_send` with the node's MAC as
peer. ESP-NOW's own MAC-level encryption and ACK retries sit underneath this layer. Not tested on hardware here.

## Layout

```
wifi_system/wifi80211.py   Radiotap + 802.11 Action/Beacon codec, FCS, libpcap reader/writer (DLT 127)
wifi_system/protocol.py    signed <=250 B frames, chunking/reassembly, identities
wifi_system/runtime.py     SQLite state, replay protection, commands, tasks, telemetry
wifi_system/node.py        the node: ingest pipeline, replies, reply cache, beacons
wifi_system/channel.py     lossy 802.11 RF simulator + background traffic
wifi_system/link.py        simulated controller<->node link with pcap taps
wifi_system/transport.py   AF_PACKET monitor-mode transport (behind --iface)
wifi_system/attacks.py     hostile frame builders for tests/demo
wifi_system/cli.py demo.py bench.py
tests/                     pytest suite
```

## Limits (honest)

* No encryption: frames are authenticated, not confidential (state is readable by anyone in range).
* Replay window is "strictly newer"; a reboot of a *sender* that resets its counter must re-trust or bump seq.
* Simulator results are model results, not measured RF performance; real adapters add their own MAC
  retries, rate adaptation and regulatory limits.

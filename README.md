# CAN Bus Reverse Engineering with SocketCAN & can-utils

A hands-on project analyzing automotive CAN bus traffic on Linux. Starting from a raw Wireshark capture of a real car's CAN bus, the project converts the traffic into SocketCAN's log format, replays it on a virtual CAN interface, and reverse-engineers unknown frame payloads — including decoding the vehicle's VIN and recovering the speed signal to find the car's top speed during the recording.

> Educational project from a Cyber-Physical Systems Security lab. All analysis was done on a recorded capture replayed to a virtual CAN interface (`vcan0`) — no live vehicle was involved.

## Overview

- **Stage 1 — Capture conversion:** Converted a Wireshark `.pcap` (Linux cooked capture v1, `SOCK_DGRAM`) into a SocketCAN log file by replaying it on a dummy network interface, translating each packet into a `struct can_frame` with a custom C converter, and recording the result with `candump`.
- **Stage 2 — Traffic analysis:** Replayed the log with `canplayer` and inspected it live with `cansniffer` to enumerate CAN IDs, measure their cycle times, separate static from dynamic payloads, and decode the VIN broadcast.
- **Stage 3 — Signal reverse engineering:** Mapped the byte layout of the unknown CAN ID `0x5A0`, identified the speed field and its endianness, plotted it over time, and scaled it to km/h to find the maximum speed.

## Stage 1: Creating the SocketCAN Log File

The capture was recorded with Wireshark using `SOCK_DGRAM`, so libpcap wrapped every frame in a dummy L2 header. `can-utils` can't read that directly, so the conversion pipeline was:

```
exercise_dump.pcap ──tcpreplay──▶ eth_dummy ──converter (raw socket)──▶ vcan0 ──candump──▶ socketCAN .log
```

```bash
# Interfaces
sudo ip link add eth_dummy type dummy && sudo ip link set eth_dummy up
sudo modprobe vcan && sudo ip link add vcan0 type vcan && sudo ip link set vcan0 up

# Build the converter
gcc converter.c -o converter

# Record (zero-based timestamps, log format to stdout + file)
candump -t z -L -l vcan0

# Convert (needs CAP_NET_RAW)
sudo ./converter

# Replay the capture
sudo tcpreplay -i eth_dummy exercise_dump.pcap
```

`tcpreplay` pushed **13,748 packets (439,936 bytes)** in ~40 s with zero failed or truncated packets, producing a clean SocketCAN log.

## Stage 2: Analyzing Traffic with cansniffer

```bash
canplayer -I <logfile>.log
cansniffer -t 0 vcan0
```

### CAN IDs and cycle times

**18 distinct CAN IDs** appeared on the bus. Cycle times as measured in `cansniffer`:

| CAN ID | Cycle (ms) | Payload |
|---|---|---|
| `050` | ~20 | static |
| `0C2` | ~84 | dynamic |
| `1A0` | ~99 | dynamic |
| `280` | ~98 | dynamic |
| `320` | ~17 | dynamic |
| `3D0` | ~86 | dynamic |
| `420` | ~200 | static |
| `470` | ~500 | dynamic |
| `520` | ~198 | dynamic |
| `52A` | ~1000 | static |
| `531` | ~500 | dynamic |
| `5A0` | ~23 | dynamic |
| `5D2` | ~195 | dynamic (multiplexed) |
| `60E` | ~1000 | static |
| `621` | ~100 | static |
| `62E` | ~1000 | dynamic |
| `635` | ~99 | static |
| `727` | ~99 | static |

- **Static payload (7):** `050`, `420`, `52A`, `60E`, `621`, `635`, `727`
- **Dynamic payload (11):** `0C2`, `1A0`, `280`, `320`, `3D0`, `470`, `520`, `531`, `5A0`, `5D2`, `62E`

### Decoding the VIN (CAN ID `0x5D2`)

`0x5D2` is a multiplexed frame: byte 0 is a sequence index and the remaining bytes carry ASCII characters of the VIN.

| Index | Payload | ASCII |
|---|---|---|
| `00` | `00 00 00 00 00 56 53 53` | `VSS` |
| `01` | `01 5A 5A 5A 36 4A 5A 39` | `ZZZ6JZ9` |
| `02` | `02 52 30 32 36 35 31 39` | `R026519` |

**VIN: `VSSZZZ6JZ9R026519`** → resolved via an online VIN decoder as a **SEAT Ibiza**.

### Why send frames that never change?

Periodic frames with constant payloads act as a **heartbeat / liveness signal**. The receiver cares less about the value than about the frame arriving on schedule: without a steady cadence, it couldn't tell "the value hasn't changed" apart from "the sending ECU has died or the wire is cut". A missed deadline is itself the fault signal.

*Example:* the airbag control unit continuously broadcasts an "OK, no fault" status. The value never changes during normal driving, but if the instrument cluster stops receiving it, the airbag warning lamp is lit.

## Stage 3: Reverse Engineering CAN ID `0x5A0` (Speed)

### Byte layout

Counting distinct values per byte across the whole recording:

| Byte | Distinct values | Role |
|---|---|---|
| 0 | 1 | static (`00`) |
| 1 | 225 | **dynamic — speed (low byte)** |
| 2 | 38 | **dynamic — speed (high byte)** |
| 3 | 1 | static (`00`) |
| 4 | 1 | static (`00`) |
| 5 | 256 | dynamic — counter (low byte) |
| 6 | 16 | dynamic — counter (high byte) |
| 7 | 1 | static (`EB`) |

Bytes 1–2 and 5–6 each form a **16-bit little-endian** field: the low byte changes rapidly and wraps, while the high byte moves slowly. For example, the payload `00 7D 07 00 00 AE 03 EB` gives a raw speed value of `0x077D` = 1917.

### Scaling to km/h

The speed signal is encoded as `km/h × 148`:

```
speed_kmh = ((byte2 << 8) | byte1) / 148
```

Both fields were plotted over time with `plot_can.py`. The raw 16-bit fields show the speed word (bytes 1–2) tracking the vehicle's motion while the counter word (bytes 5–6) climbs in a repeating sawtooth:

![Raw 0x5A0 fields: speed word vs counter word](figures/5A0_raw_fields.png)

Dividing the speed word by 148 gives the speed in km/h:

![Decoded speed over time](figures/5A0_speed_kmh.png)

**Result: maximum speed of ≈ 64.40 km/h, reached at frame index 1384 of `0x5A0`.**

## Key Takeaways

- Proprietary capture formats can be bridged into the Linux CAN stack with a small raw-socket converter, unlocking the full `can-utils` toolchain.
- `cansniffer`'s change highlighting makes it quick to separate counters, static identifiers, and real signals, even when the payload layout is undocumented.
- Multiplexed frames (like the VIN on `0x5D2`) spread one value across several frames with an index byte; ASCII-range bytes are a strong hint.
- Getting endianness right is essential: multi-byte CAN signals are often little-endian, and reading them the wrong way round produces a noisy, meaningless plot.
- Unchanging periodic frames still carry information — their timing is a health signal that receiving ECUs depend on.

## Repository Structure

```
.
├── README.md
├── CAN-protocol-lab-handout.pdf     # lab assignment / task description
├── CAN-protocol-analysis-report.pdf # full report with commands, screenshots, and results
├── figures/
│   ├── 5A0_raw_fields.png           # raw 16-bit speed word vs counter word
│   └── 5A0_speed_kmh.png            # decoded speed over time (max 64.40 km/h)
└── logs/
    └── candump-vcan0.log            # SocketCAN capture replayed and analysed
```

## Tooling

- Linux SocketCAN (`vcan`), `ip link`
- can-utils: `candump`, `canplayer`, `cansniffer`
- `tcpreplay`, Wireshark
- `gcc` (custom pcap → CAN frame converter)
- Python (`plot_can.py`) for signal plotting

*Educational project — not intended for use on vehicles you don't own or aren't authorized to test.*

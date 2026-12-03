# Project X

- Name: John Doe
- Email: johndoe@u.boisestate.edu
- Class: CS123-001

## Known Bugs or Issues

TODO: Are there any known issues?

## Experience

TODO: Describe your experience with the project (struggles, breakthroughs, etc.).

## Analysis

### Wireshark cross-check

I ran the installed Wireshark package's TShark on macOS because GUI access was
unavailable. On `day-in-the-life.pcap`, the TCP and UDP conversation totals
matched `myapp -s` for all five flows.

| Protocol | Endpoints | Packets | Bytes |
| --- | --- | ---: | ---: |
| TCP | `68.85.2.101:49152 ↔ 64.233.169.105:80` | 13 | 4403 |
| UDP | `0.0.0.0:68 ↔ 255.255.255.255:67` | 2 | 684 |
| UDP | `68.85.2.1:67 ↔ 255.255.255.255:68` | 2 | 684 |
| UDP | `68.85.2.101:51334 ↔ 68.87.71.226:53` | 2 | 164 |
| UDP | `68.85.2.101:41337 ↔ 64.233.169.105:33434` | 1 | 82 |

With TCP and UDP checksum validation enabled, TShark flagged only frame 15
in the full capture. The analyzer also printed `cksum=bad` for that TCP
frame. The raw TCP sequence and acknowledgment fields matched these samples.

| Frame | Raw sequence | Raw acknowledgment |
| ---: | ---: | ---: |
| 10 | 3127851020 | 0 |
| 11 | 2215467233 | 3127851021 |
| 15 | 2215467234 | 3127851098 |

In `snaplen.pcap`, frame 15 has 1514 bytes on the wire and 96 bytes captured.
TShark still reports a TCP segment length of 1460 and labels the checksum
unverified because the packet was cut short during capture. The analyzer
reports `len=1460 cksum=partial`. Both tools can read the TCP header and derive
the original payload length. Validating the checksum requires the missing
payload bytes. The cross-check required no parser changes.

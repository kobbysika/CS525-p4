# P4 - Packet Capture and Analysis

- Name: Perry Aryee
- Email: perryaryee@u.boisestate.edu
- Class: CS525 - P4

## Known Bugs or Issues

None.

## Experience

Testing with snaplen-truncated captures exposed a useful distinction. A complete
transport header can survive even when part of the payload is missing. Keeping
the declared packet length separate from the captured length lets the analyzer
report the original payload size and label the checksum as partial.

## Design

1. **Pcap reader.** Opens a byte buffer and walks the capture one record at a
   time. It reads either byte order, checks the remaining length before each
   read, and returns a view into the buffer without opening files or copying
   record data.
2. **Header parsers.** Ethernet, ARP, IPv4, TCP, and UDP each take a pointer and
   a length and return a parsed header or an error. This layer also provides
   checksum and address and flag formatting helpers. It performs no file I/O
   or allocation.
3. **Decoding and reporting.** The decoder walks one frame through the parsers
   and updates a bidirectional flow table. The capture runner writes the frame
   lines and flow summary to a caller-supplied `FILE *`. Tests can pass a
   `tmpfile()` and read the output back.

`main.c` handles command-line arguments, loads the file into memory, and calls
the capture runner. Use `make release` to build the analyzer and run
`./build/release/myapp [-s] <capture>`. The `-s` option prints only the flow
summary.

## Wireshark

I opened `day-in-the-life.pcap` in the Wireshark desktop app and compared
the **TCP** and **UDP** tabs under **Statistics → Conversations** with
`myapp -s`. All five flows matched. I enabled **Display raw data** to read
the exact TCP byte total. The totals count original frame lengths in both
directions.

| Protocol | Endpoints | Analyzer packets | Analyzer bytes | Wireshark packets | Wireshark bytes |
| --- | --- | ---: | ---: | ---: | ---: |
| TCP | `68.85.2.101:49152 ↔ 64.233.169.105:80` | 13 | 4403 | 13 | 4403 |
| UDP | `0.0.0.0:68 ↔ 255.255.255.255:67` | 2 | 684 | 2 | 684 |
| UDP | `68.85.2.1:67 ↔ 255.255.255.255:68` | 2 | 684 | 2 | 684 |
| UDP | `68.85.2.101:51334 ↔ 68.87.71.226:53` | 2 | 164 | 2 | 164 |
| UDP | `68.85.2.101:41337 ↔ 64.233.169.105:33434` | 1 | 82 | 1 | 82 |

With TCP and UDP checksum validation enabled, Wireshark marked the TCP
checksum in frame 15 as **Bad**. The packet contained `0xf96c` and Wireshark
calculated `0xf56c`. The analyzer also printed `cksum=bad`. In frame 8,
Wireshark marked the UDP checksum `0x6a18` as **Good** and showed a 32-byte
payload, matching the analyzer's `len=32 cksum=ok`. The raw TCP sequence and
acknowledgment fields in the packet details also matched the analyzer.

| Frame | Raw sequence | Raw acknowledgment |
| ---: | ---: | ---: |
| 10 | 3127851020 | 0 |
| 11 | 2215467233 | 3127851021 |
| 15 | 2215467234 | 3127851098 |

In `snaplen.pcap`, frame 15 has 1514 bytes on the wire and 96 bytes captured.
Wireshark still reports a TCP segment length of 1460 and labels the checksum
unverified because the packet was cut short during capture. The analyzer
reports `len=1460 cksum=partial`. Both tools can read the TCP header and derive
the original payload length. Validating the checksum requires the missing
payload bytes. The two labels describe the same capture limit. The
cross-check found no disagreements requiring a parser fix.

### Capture questions

1. **DHCP, frames 1–4.** The client sends Discover (frame 1) and Request
   (frame 3) from `0.0.0.0` because it has yet to configure its address. It
   broadcasts to `255.255.255.255` so a DHCP server on the local network can
   receive the messages. The server sends Offer (frame 2) and ACK (frame 4).
2. **ARP, frames 6–7.** Both have a 14-byte Ethernet header and a 28-byte ARP
   message. The laptop captured its outgoing request (frame 6) before its
   network card padded it, so the capture shows 42 bytes. It captured the
   incoming reply (frame 7) after the sender had added 18 bytes of Ethernet
   padding, so the capture shows 60 bytes. Both lengths exclude the frame
   check sequence.
3. **Bad TCP checksum, frames 15–19.** Frame 15 has the bad checksum. The
   receiver's duplicate ACK in frame 17 still requests the first byte of
   frame 15 and selectively acknowledges the later data from frame 16. The
   sender retransmits frame 15's data in frame 18. The cumulative ACK in
   frame 19 advances past both data segments.
4. **ICMP Time Exceeded, frames 23–24.** Frame 23 is a UDP traceroute probe
   sent with IPv4 TTL 1. The router at `68.85.2.1` decrements the TTL to zero,
   drops the probe, and sends ICMP Time Exceeded (type 11, code 0) in frame 24.
   The ICMP message quotes the probe's IP and UDP headers.

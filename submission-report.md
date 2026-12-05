# Submission Report

- Submission generated at 12/05/2026 at 02:10:45

- Machine info: Linux runnervm5g69j 7.0.0-1020-azure #21-Ubuntu SMP PREEMPT Tue Oct 27 22:34:38 UTC 2026 x86_64 GNU/Linux

## Note to Students

Please read this report carefully before submission.
Ensure that all sections are complete and accurate.
Look for any errors in the build or test outputs.
If you find any issues, correct them before submitting.
Post any questions on the class discussion board for help.


---

## README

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

---


## Build Output

This section was generated by running `make all` in the project root directory.

```bash
make[1]: Entering directory '/home/runner/work/CS525-p4/CS525-p4'
mkdir -p build/debug
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -c src/main.c -o build/debug/main.c.o
mkdir -p build/debug
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -c src/lab.c -o build/debug/lab.c.o
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address build/debug/main.c.o build/debug/lab.c.o -o build/debug/myapp_d -fsanitize=address
make[1]: Leaving directory '/home/runner/work/CS525-p4/CS525-p4'
make[1]: Entering directory '/home/runner/work/CS525-p4/CS525-p4'
mkdir -p build/release
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -c src/main.c -o build/release/main.c.o
mkdir -p build/release
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -c src/lab.c -o build/release/lab.c.o
src/lab.c: In function ‘sum_bytes’:
src/lab.c:56:5: warning: this ‘if’ clause does not guard... [-Wmisleading-indentation]
   56 |     if (i < n) sum += (uint32_t)p[i] << 8; return sum;
      |     ^~
src/lab.c:56:44: note: ...this statement, but the latter is misleadingly indented as if it were guarded by the ‘if’
   56 |     if (i < n) sum += (uint32_t)p[i] << 8; return sum;
      |                                            ^~~~~~
src/lab.c: In function ‘parse_ethernet’:
src/lab.c:63:5: warning: this ‘if’ clause does not guard... [-Wmisleading-indentation]
   63 |     if (!h || (!p && n)) return PARSE_ILLEGAL; if (n < 14) return PARSE_TRUNCATED;
      |     ^~
src/lab.c:63:48: note: ...this statement, but the latter is misleadingly indented as if it were guarded by the ‘if’
   63 |     if (!h || (!p && n)) return PARSE_ILLEGAL; if (n < 14) return PARSE_TRUNCATED;
      |                                                ^~
src/lab.c: In function ‘parse_arp’:
src/lab.c:67:5: warning: this ‘if’ clause does not guard... [-Wmisleading-indentation]
   67 |     if (!h || (!p && n)) return PARSE_ILLEGAL; if (n < 8) return PARSE_TRUNCATED;
      |     ^~
src/lab.c:67:48: note: ...this statement, but the latter is misleadingly indented as if it were guarded by the ‘if’
   67 |     if (!h || (!p && n)) return PARSE_ILLEGAL; if (n < 8) return PARSE_TRUNCATED;
      |                                                ^~
src/lab.c:69:5: warning: this ‘if’ clause does not guard... [-Wmisleading-indentation]
   69 |     if (n < 28) return PARSE_TRUNCATED; h->operation = be16(p + 6);
      |     ^~
src/lab.c:69:41: note: ...this statement, but the latter is misleadingly indented as if it were guarded by the ‘if’
   69 |     if (n < 28) return PARSE_TRUNCATED; h->operation = be16(p + 6);
      |                                         ^
src/lab.c: In function ‘parse_ipv4’:
src/lab.c:74:5: warning: this ‘if’ clause does not guard... [-Wmisleading-indentation]
   74 |     if (!h || (!p && n)) return PARSE_ILLEGAL; if (n < 20) return PARSE_TRUNCATED;
      |     ^~
src/lab.c:74:48: note: ...this statement, but the latter is misleadingly indented as if it were guarded by the ‘if’
   74 |     if (!h || (!p && n)) return PARSE_ILLEGAL; if (n < 20) return PARSE_TRUNCATED;
      |                                                ^~
src/lab.c: In function ‘format_tcp_flags’:
src/lab.c:108:5: warning: this ‘if’ clause does not guard... [-Wmisleading-indentation]
  108 |     if (!out) return; for (i = 0; i < sizeof(masks); ++i) if (flags & masks[i]) out[used++] = letters[i]; if (flags & 16U) out[used++] = '.'; out[used] = '\0';
      |     ^~
src/lab.c:108:23: note: ...this statement, but the latter is misleadingly indented as if it were guarded by the ‘if’
  108 |     if (!out) return; for (i = 0; i < sizeof(masks); ++i) if (flags & masks[i]) out[used++] = letters[i]; if (flags & 16U) out[used++] = '.'; out[used] = '\0';
      |                       ^~~
src/lab.c: In function ‘set_error’:
src/lab.c:185:5: warning: this ‘if’ clause does not guard... [-Wmisleading-indentation]
  185 |     if (!error || !n) return; if(frame)(void)snprintf(error,n,"%s at frame %" PRIu64,message,frame);else(void)snprintf(error,n,"%s",message);
      |     ^~
src/lab.c:185:31: note: ...this statement, but the latter is misleadingly indented as if it were guarded by the ‘if’
  185 |     if (!error || !n) return; if(frame)(void)snprintf(error,n,"%s at frame %" PRIu64,message,frame);else(void)snprintf(error,n,"%s",message);
      |                               ^~
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion build/release/main.c.o build/release/lab.c.o -o build/release/myapp 
make[1]: Leaving directory '/home/runner/work/CS525-p4/CS525-p4'
make[1]: Entering directory '/home/runner/work/CS525-p4/CS525-p4'
mkdir -p build/tests
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c src/main.c -o build/tests/main.c.o
mkdir -p build/tests
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c src/lab.c -o build/tests/lab.c.o
mkdir -p build/tests/
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c tests/lab-test.c -o build/tests/lab-test.c.o
mkdir -p build/tests/harness/
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c tests/harness/unity.c -o build/tests/harness/unity.c.o
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage build/tests/main.c.o build/tests/lab.c.o build/tests/lab-test.c.o build/tests/harness/unity.c.o -o build/tests/myapp_t -fprofile-arcs -ftest-coverage
make[1]: Leaving directory '/home/runner/work/CS525-p4/CS525-p4'
make[1]: Entering directory '/home/runner/work/CS525-p4/CS525-p4'
mkdir -p build/debug-test
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c src/main.c -o build/debug-test/main.c.o
mkdir -p build/debug-test
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c src/lab.c -o build/debug-test/lab.c.o
mkdir -p build/debug-test/
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c tests/lab-test.c -o build/debug-test/lab-test.c.o
mkdir -p build/debug-test/harness/
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c tests/harness/unity.c -o build/debug-test/harness/unity.c.o
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address build/debug-test/main.c.o build/debug-test/lab.c.o build/debug-test/lab-test.c.o build/debug-test/harness/unity.c.o -o build/debug-test/myapp_td -fsanitize=address
make[1]: Leaving directory '/home/runner/work/CS525-p4/CS525-p4'
Builds completed. You can run the application with: ./build/release/myapp
You can run the debug build with: ./build/debug/myapp_d
You can run the test build with: ./build/tests/myapp_t
You can run the debug-test build with: ./build/debug-test/myapp_td
```

---

## Coverage Report

This section was generated by running `make report` in the project root directory.

```bash
tests/lab-test.c:385:test_pcap_reader_rejects_seven_byte_header:PASS
tests/lab-test.c:386:test_pcap_reader_hands_out_record_without_copying:PASS
tests/lab-test.c:386:test_each_header_parser_is_bounded:PASS
tests/lab-test.c:387:test_parsers_reject_illegal_lengths:PASS
tests/lab-test.c:387:test_formatters_and_checksum:PASS
tests/lab-test.c:388:test_report_can_be_read_from_tmpfile:PASS
tests/lab-test.c:389:test_big_endian_record:PASS
tests/lab-test.c:390:test_truncated_pcap_records:PASS
tests/lab-test.c:391:test_malformed_frames_from_task_one:PASS
tests/lab-test.c:392:test_checksum_odd_length_and_double_carry:PASS
tests/lab-test.c:393:test_options_padding_and_transport_checksum:PASS
tests/lab-test.c:394:test_valid_arp_and_tcp_headers:PASS
tests/lab-test.c:395:test_snaplen_and_bidirectional_flow_report:PASS
tests/lab-test.c:396:test_reader_rejects_invalid_arguments_and_fields:PASS
tests/lab-test.c:397:test_invalid_helper_arguments:PASS
tests/lab-test.c:398:test_arp_address_layouts:PASS
tests/lab-test.c:399:test_capture_reports:PASS
tests/lab-test.c:400:test_flow_table_grows_and_distinguishes_endpoints:PASS
tests/lab-test.c:401:test_udp_padding_and_tcp_without_flags:PASS

-----------------------
19 Tests 0 Failures 0 Ignored 
OK
./build/tests/myapp_t
tests/lab-test.c:385:test_pcap_reader_rejects_seven_byte_header:PASS
tests/lab-test.c:386:test_pcap_reader_hands_out_record_without_copying:PASS
tests/lab-test.c:386:test_each_header_parser_is_bounded:PASS
tests/lab-test.c:387:test_parsers_reject_illegal_lengths:PASS
tests/lab-test.c:387:test_formatters_and_checksum:PASS
tests/lab-test.c:388:test_report_can_be_read_from_tmpfile:PASS
tests/lab-test.c:389:test_big_endian_record:PASS
tests/lab-test.c:390:test_truncated_pcap_records:PASS
tests/lab-test.c:391:test_malformed_frames_from_task_one:PASS
tests/lab-test.c:392:test_checksum_odd_length_and_double_carry:PASS
tests/lab-test.c:393:test_options_padding_and_transport_checksum:PASS
tests/lab-test.c:394:test_valid_arp_and_tcp_headers:PASS
tests/lab-test.c:395:test_snaplen_and_bidirectional_flow_report:PASS
tests/lab-test.c:396:test_reader_rejects_invalid_arguments_and_fields:PASS
tests/lab-test.c:397:test_invalid_helper_arguments:PASS
tests/lab-test.c:398:test_arp_address_layouts:PASS
tests/lab-test.c:399:test_capture_reports:PASS
tests/lab-test.c:400:test_flow_table_grows_and_distinguishes_endpoints:PASS
tests/lab-test.c:401:test_udp_padding_and_tcp_without_flags:PASS

-----------------------
19 Tests 0 Failures 0 Ignored 
OK
mkdir -p ./build/report/html
mkdir -p ./build/report/txt
gcovr -r . --html --html-details --exclude-directories build/tests/harness --exclude '.*main\.c$' --exclude '.*test\.c$' -o ./build/report/html/coverage_report.html
gcovr -r . --txt                 --exclude-directories build/tests/harness --exclude '.*main\.c$' --exclude '.*test\.c$'
------------------------------------------------------------------------------
                           GCC Code Coverage Report
Directory: .
------------------------------------------------------------------------------
File                                         Lines     Exec  Cover   Missing
------------------------------------------------------------------------------
src/lab.c                                      161      161   100%
------------------------------------------------------------------------------
TOTAL                                          161      161   100%
------------------------------------------------------------------------------
```

---

## Address Sanitizer Report

This section was generated by running `make leak-test` in the project root directory.

```bash
tests/lab-test.c:385:test_pcap_reader_rejects_seven_byte_header:PASS
tests/lab-test.c:386:test_pcap_reader_hands_out_record_without_copying:PASS
tests/lab-test.c:386:test_each_header_parser_is_bounded:PASS
tests/lab-test.c:387:test_parsers_reject_illegal_lengths:PASS
tests/lab-test.c:387:test_formatters_and_checksum:PASS
tests/lab-test.c:388:test_report_can_be_read_from_tmpfile:PASS
tests/lab-test.c:389:test_big_endian_record:PASS
tests/lab-test.c:390:test_truncated_pcap_records:PASS
tests/lab-test.c:391:test_malformed_frames_from_task_one:PASS
tests/lab-test.c:392:test_checksum_odd_length_and_double_carry:PASS
tests/lab-test.c:393:test_options_padding_and_transport_checksum:PASS
tests/lab-test.c:394:test_valid_arp_and_tcp_headers:PASS
tests/lab-test.c:395:test_snaplen_and_bidirectional_flow_report:PASS
tests/lab-test.c:396:test_reader_rejects_invalid_arguments_and_fields:PASS
tests/lab-test.c:397:test_invalid_helper_arguments:PASS
tests/lab-test.c:398:test_arp_address_layouts:PASS
tests/lab-test.c:399:test_capture_reports:PASS
tests/lab-test.c:400:test_flow_table_grows_and_distinguishes_endpoints:PASS
tests/lab-test.c:401:test_udp_padding_and_tcp_without_flags:PASS

-----------------------
19 Tests 0 Failures 0 Ignored 
OK
```

---

## Src Files
### lab.c

```c

#include "lab.h"
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

static uint16_t be16(const uint8_t *p) { return (uint16_t)(((uint16_t)p[0] << 8) | p[1]); }
static uint32_t be32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static uint16_t f16(const uint8_t *p, bool le) { return le ? (uint16_t)(p[0] | ((uint16_t)p[1] << 8)) : be16(p); }
static uint32_t f32(const uint8_t *p, bool le) { return le ? (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24) : be32(p); }

PcapStatus pcap_reader_open(PcapReader *r, const uint8_t *data, size_t length) {
    if (!r || (!data && length)) return PCAP_TRUNCATED_HEADER;
    memset(r, 0, sizeof(*r));
    if (length < 24) return PCAP_TRUNCATED_HEADER;
    if (data[0] == 0x0a && data[1] == 0x0d && data[2] == 0x0d && data[3] == 0x0a) return PCAP_NG_FORMAT;
    if (f32(data, true) == UINT32_C(0xa1b2c3d4)) r->little_endian = true;
    else if (f32(data, false) == UINT32_C(0xa1b2c3d4)) r->little_endian = false;
    else return PCAP_BAD_MAGIC;
    if (f16(data + 4, r->little_endian) != 2) return PCAP_BAD_VERSION;
    if (f32(data + 20, r->little_endian) != 1) return PCAP_BAD_LINKTYPE;
    r->data = data; r->length = length; r->offset = 24; return PCAP_OK;
}

PcapStatus pcap_reader_next(PcapReader *r, PcapRecord *record) {
    const uint8_t *p; uint32_t captured;
    if (!r || !record) return PCAP_TRUNCATED_RECORD_HEADER;
    if (r->offset == r->length) return PCAP_DONE;
    ++r->record_number;
    if (r->offset > r->length || r->length - r->offset < 16) return PCAP_TRUNCATED_RECORD_HEADER;
    p = r->data + r->offset; captured = f32(p + 8, r->little_endian);
    record->original_length = f32(p + 12, r->little_endian);
    if (captured > record->original_length) return PCAP_BAD_RECORD_LENGTH;
    r->offset += 16;
    if ((size_t)captured > r->length - r->offset) return PCAP_TRUNCATED_RECORD_DATA;
    record->seconds = f32(p, r->little_endian); record->microseconds = f32(p + 4, r->little_endian);
    record->captured_length = captured; record->data = r->data + r->offset; r->offset += captured;
    return PCAP_OK;
}

const char *pcap_status_message(PcapStatus s) {
    switch (s) {
    case PCAP_TRUNCATED_HEADER: return "pcap header is truncated";
    case PCAP_NG_FORMAT: return "file is pcapng, not pcap";
    case PCAP_BAD_MAGIC: return "bad pcap magic number";
    case PCAP_BAD_VERSION: return "unsupported pcap major version";
    case PCAP_BAD_LINKTYPE: return "pcap link type is not Ethernet";
    case PCAP_TRUNCATED_RECORD_HEADER: return "record header is truncated";
    case PCAP_BAD_RECORD_LENGTH: return "captured length exceeds original length";
    case PCAP_TRUNCATED_RECORD_DATA: return "record data is truncated";
    default: return "ok";
    }
}

static uint32_t sum_bytes(uint32_t sum, const uint8_t *p, size_t n) {
    size_t i = 0; while (i + 1 < n) { sum += be16(p + i); i += 2; }
    if (i < n) sum += (uint32_t)p[i] << 8; return sum;
}
static uint16_t sum_finish(uint32_t sum) { while (sum >> 16) sum = (sum & UINT32_C(0xffff)) + (sum >> 16); return (uint16_t)~sum; }
uint16_t internet_checksum(const uint8_t *p, size_t n) { return (!p && n) ? 0 : sum_finish(sum_bytes(0, p, n)); }
bool internet_checksum_valid(const uint8_t *p, size_t n) { return (!p && n) ? false : internet_checksum(p, n) == 0; }

ParseStatus parse_ethernet(const uint8_t *p, size_t n, EthernetHeader *h) {
    if (!h || (!p && n)) return PARSE_ILLEGAL; if (n < 14) return PARSE_TRUNCATED;
    memcpy(h->destination, p, 6); memcpy(h->source, p + 6, 6); h->type = be16(p + 12); h->payload = p + 14; h->payload_length = n - 14; return PARSE_OK;
}
ParseStatus parse_arp(const uint8_t *p, size_t n, ArpHeader *h) {
    if (!h || (!p && n)) return PARSE_ILLEGAL; if (n < 8) return PARSE_TRUNCATED;
    if (be16(p) != 1 || be16(p + 2) != UINT16_C(0x0800) || p[4] != 6 || p[5] != 4) return PARSE_ILLEGAL;
    if (n < 28) return PARSE_TRUNCATED; h->operation = be16(p + 6);
    memcpy(h->sender_mac, p + 8, 6); memcpy(h->sender_ip, p + 14, 4); memcpy(h->target_mac, p + 18, 6); memcpy(h->target_ip, p + 24, 4); return PARSE_OK;
}
ParseStatus parse_ipv4(const uint8_t *p, size_t n, Ipv4Header *h) {
    size_t hl; uint16_t total;
    if (!h || (!p && n)) return PARSE_ILLEGAL; if (n < 20) return PARSE_TRUNCATED;
    if ((p[0] >> 4) != 4 || (p[0] & 15U) < 5) return PARSE_ILLEGAL;
    hl = (size_t)(p[0] & 15U) * 4; if (hl > n) return PARSE_TRUNCATED;
    total = be16(p + 2); if (total < hl) return PARSE_ILLEGAL;
    h->header_length = hl; h->total_length = total; h->fragment = be16(p + 6); h->protocol = p[9];
    memcpy(h->source, p + 12, 4); memcpy(h->destination, p + 16, 4); h->checksum_valid = internet_checksum_valid(p, hl);
    h->payload = p + hl; h->payload_length = n - hl; if (h->payload_length > (size_t)total - hl) h->payload_length = (size_t)total - hl; return PARSE_OK;
}
ParseStatus parse_tcp(const uint8_t *p, size_t n, TcpHeader *h) {
    size_t hl; if (!h || (!p && n)) return PARSE_ILLEGAL; if (n < 20) return PARSE_TRUNCATED;
    hl = (size_t)(p[12] >> 4) * 4; if (hl < 20) return PARSE_ILLEGAL; if (hl > n) return PARSE_TRUNCATED;
    h->source_port = be16(p); h->destination_port = be16(p + 2); h->sequence = be32(p + 4); h->acknowledgement = be32(p + 8);
    h->header_length = hl; h->flags = p[13]; h->window = be16(p + 14); h->checksum = be16(p + 16); h->payload = p + hl; h->payload_length = n - hl; return PARSE_OK;
}
ParseStatus parse_udp(const uint8_t *p, size_t n, UdpHeader *h) {
    uint16_t total; if (!h || (!p && n)) return PARSE_ILLEGAL; if (n < 8) return PARSE_TRUNCATED;
    total = be16(p + 4); if (total < 8) return PARSE_ILLEGAL;
    h->source_port = be16(p); h->destination_port = be16(p + 2); h->length = total; h->checksum = be16(p + 6); h->payload = p + 8;
    h->payload_length = n - 8; if (h->payload_length > (size_t)total - 8) h->payload_length = (size_t)total - 8; return PARSE_OK;
}

bool transport_checksum_valid(const Ipv4Header *ip, const uint8_t *segment, size_t n) {
    uint8_t pseudo[4]; uint32_t sum;
    if (!ip) return false;
    if (n > UINT16_MAX) return false;
    if (!segment && n != 0) return false;
    sum = sum_bytes(0, ip->source, 4); sum = sum_bytes(sum, ip->destination, 4);
    pseudo[0] = 0; pseudo[1] = ip->protocol; pseudo[2] = (uint8_t)(n >> 8); pseudo[3] = (uint8_t)n;
    return sum_finish(sum_bytes(sum_bytes(sum, pseudo, 4), segment, n)) == 0;
}
void format_ipv4(char out[16], const uint8_t a[4]) { if (!out) return; if (!a) { out[0] = '\0'; return; } (void)snprintf(out, 16, "%u.%u.%u.%u", a[0], a[1], a[2], a[3]); }
void format_mac(char out[18], const uint8_t a[6]) { if (!out) return; if (!a) { out[0] = '\0'; return; } (void)snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x", a[0], a[1], a[2], a[3], a[4], a[5]); }
void format_tcp_flags(char out[9], uint8_t flags) {
    static const char letters[] = "FSRPUEW"; static const uint8_t masks[] = {1,2,4,8,32,64,128}; size_t i, used = 0;
    if (!out) return; for (i = 0; i < sizeof(masks); ++i) if (flags & masks[i]) out[used++] = letters[i]; if (flags & 16U) out[used++] = '.'; out[used] = '\0';
}

void flow_table_init(FlowTable *t) { if (t) memset(t, 0, sizeof(*t)); }
void flow_table_destroy(FlowTable *t) { if (t) { free(t->items); memset(t, 0, sizeof(*t)); } }
static bool flow_match(const Flow *f, uint8_t proto, const uint8_t *s, uint16_t sp, const uint8_t *d, uint16_t dp) {
    return f->protocol == proto && ((memcmp(f->address_a,s,4)==0 && f->port_a==sp && memcmp(f->address_b,d,4)==0 && f->port_b==dp) || (memcmp(f->address_a,d,4)==0 && f->port_a==dp && memcmp(f->address_b,s,4)==0 && f->port_b==sp));
}
static bool flow_add(FlowTable *t, uint8_t proto, const uint8_t *s, uint16_t sp, const uint8_t *d, uint16_t dp, uint32_t bytes) {
    size_t i; Flow *f; for (i=0;i<t->count;++i) if (flow_match(&t->items[i],proto,s,sp,d,dp)) { ++t->items[i].packets; t->items[i].bytes += bytes; return true; }
    if (t->count == t->capacity) {
        size_t cap = t->capacity ? t->capacity * 2 : 8;
        Flow *items = realloc(t->items, cap * sizeof(*items));
        if (!items) return false; /* GCOVR_EXCL_LINE: realloc failure */
        t->items = items;
        t->capacity = cap;
    }
    f=&t->items[t->count++]; f->protocol=proto;memcpy(f->address_a,s,4);memcpy(f->address_b,d,4);f->port_a=sp;f->port_b=dp;f->packets=1;f->bytes=bytes;return true;
}

static void ip_pair(FILE *out, const Ipv4Header *ip) {
    char s[16], d[16]; format_ipv4(s, ip->source); format_ipv4(d, ip->destination); fprintf(out, "%s > %s", s, d);
}

bool decode_frame(const uint8_t *data, size_t length, uint32_t original, FILE *out, FlowTable *flows) {
    EthernetHeader eth; ArpHeader arp; Ipv4Header ip; ParseStatus status;
    if (!out || !flows) return false;
    status = parse_ethernet(data, length, &eth);
    if (status != PARSE_OK) { fputs("malformed Ethernet", out); return true; }
    if (eth.type == UINT16_C(0x0806)) {
        char sip[16], tip[16], mac[18]; status = parse_arp(eth.payload, eth.payload_length, &arp);
        if (status != PARSE_OK) { fputs("malformed ARP", out); return true; }
        format_ipv4(sip, arp.sender_ip); format_ipv4(tip, arp.target_ip); format_mac(mac, arp.sender_mac);
        if (arp.operation == 1) fprintf(out, "ARP request who-has %s tell %s", tip, sip);
        else if (arp.operation == 2) fprintf(out, "ARP reply %s is-at %s", sip, mac);
        else fprintf(out, "ARP op=%u", arp.operation);
        return true;
    }
    if (eth.type != UINT16_C(0x0800)) { fprintf(out, "Ethernet type=0x%04x", eth.type); return true; }
    status = parse_ipv4(eth.payload, eth.payload_length, &ip);
    if (status != PARSE_OK || ((size_t)ip.total_length > eth.payload_length && length >= original)) { fputs("malformed IPv4", out); return true; }
    if (!ip.checksum_valid) { fputs("IPv4 ", out); ip_pair(out, &ip); fprintf(out, " proto=%u bad-header-cksum", ip.protocol); return true; }
    if (ip.fragment & UINT16_C(0x3fff)) { fputs("IPv4 ", out); ip_pair(out, &ip); fprintf(out, " proto=%u fragment", ip.protocol); return true; }
    if (ip.protocol == 6) {
        TcpHeader tcp; char s[16], d[16], flags[9]; const char *checksum; size_t expected = (size_t)ip.total_length - ip.header_length;
        status = parse_tcp(ip.payload, ip.payload_length, &tcp);
        if (status != PARSE_OK) { fputs("malformed TCP", out); return true; }
        checksum = ip.payload_length < expected ? "partial" : (transport_checksum_valid(&ip, ip.payload, expected) ? "ok" : "bad");
        format_ipv4(s, ip.source); format_ipv4(d, ip.destination); format_tcp_flags(flags, tcp.flags);
        fprintf(out, "TCP %s:%u > %s:%u [%s] seq=%" PRIu32 " ack=%" PRIu32 " win=%u len=%zu cksum=%s", s, tcp.source_port, d, tcp.destination_port, flags[0]?flags:"none", tcp.sequence, tcp.acknowledgement, tcp.window, expected-tcp.header_length, checksum);
        return flow_add(flows, 6, ip.source, tcp.source_port, ip.destination, tcp.destination_port, original);
    }
    if (ip.protocol == 17) {
        UdpHeader udp; char s[16], d[16]; const char *checksum = "none";
        status = parse_udp(ip.payload, ip.payload_length, &udp);
        if (status != PARSE_OK || udp.length > (size_t)ip.total_length-ip.header_length) {
            fputs("malformed UDP", out); return true;
        }
        if (udp.checksum) checksum = ip.payload_length < udp.length ? "partial" : (transport_checksum_valid(&ip,ip.payload,udp.length)?"ok":"bad");
        format_ipv4(s,ip.source);format_ipv4(d,ip.destination);
        fprintf(out,"UDP %s:%u > %s:%u len=%u cksum=%s",s,udp.source_port,d,udp.destination_port,(unsigned)(udp.length-8U),checksum);
        return flow_add(flows,17,ip.source,udp.source_port,ip.destination,udp.destination_port,original);
    }
    fputs("IPv4 ",out);ip_pair(out,&ip);fprintf(out," proto=%u",ip.protocol);return true;
}

bool write_flow_report(FILE *out, const FlowTable *flows) {
    size_t i; if (!out || !flows) return false;
    for (i=0;i<flows->count;++i) { const Flow *f=&flows->items[i]; char a[16],b[16];format_ipv4(a,f->address_a);format_ipv4(b,f->address_b);
        const char *protocol = f->protocol == 6 ? "TCP" : "UDP";
        int written = fprintf(out,"%s %s:%u <> %s:%u packets=%" PRIu64 " bytes=%" PRIu64 "\n",protocol,a,f->port_a,b,f->port_b,f->packets,f->bytes);
        if (written < 0) return false; /* GCOVR_EXCL_LINE: fprintf failure */
    }
    return true;
}

static void set_error(char *error,size_t n,const char *message,uint64_t frame) {
    if (!error || !n) return; if(frame)(void)snprintf(error,n,"%s at frame %" PRIu64,message,frame);else(void)snprintf(error,n,"%s",message);
}

int run_capture(const uint8_t *data,size_t length,FILE *out,bool summary,char *error,size_t error_length) {
    PcapReader reader;PcapRecord record;PcapStatus status;FlowTable flows;uint32_t first_s=0,first_us=0;FILE *sink=out;
    int result = 2;
    flow_table_init(&flows);if(!out){set_error(error,error_length,"invalid output stream",0);return 2;}
    status=pcap_reader_open(&reader,data,length);if(status!=PCAP_OK){set_error(error,error_length,pcap_status_message(status),0);return 2;}
    if (summary) {
        sink = tmpfile();
        if (!sink) { set_error(error,error_length,"cannot create temporary output",0); return 2; } /* GCOVR_EXCL_LINE: tmpfile failure */
    }
    while((status=pcap_reader_next(&reader,&record))==PCAP_OK){int64_t delta;
        if(reader.record_number==1){first_s=record.seconds;first_us=record.microseconds;}
        delta=((int64_t)record.seconds-first_s)*INT64_C(1000000)+(int64_t)record.microseconds-first_us;
        if(!summary)fprintf(out,"%" PRIu64 " %.6f ",reader.record_number,(double)delta/1000000.0);
        /* With valid output and flow table arguments, only realloc can fail here. */
        if (!decode_frame(record.data, record.captured_length, record.original_length, sink, &flows)) { /* GCOVR_EXCL_START */
            set_error(error, error_length, "out of memory", reader.record_number);
            goto cleanup;
        } /* GCOVR_EXCL_STOP */
        if(!summary)fputc('\n',out);
    }
    if(status!=PCAP_DONE){set_error(error,error_length,pcap_status_message(status),reader.record_number);goto cleanup;}
    if(!summary)fputc('\n',out);
    if (!write_flow_report(out, &flows)) { set_error(error,error_length,"error writing report",0); goto cleanup; } /* GCOVR_EXCL_LINE: fprintf failure */
    if (error && error_length) error[0] = '\0';
    result = 0;
cleanup:
    if (summary) fclose(sink);
    flow_table_destroy(&flows);
    return result;
}

```

### lab.h

```c

#ifndef LAB_H
#define LAB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef enum { PCAP_OK, PCAP_DONE, PCAP_TRUNCATED_HEADER, PCAP_NG_FORMAT,
    PCAP_BAD_MAGIC, PCAP_BAD_VERSION, PCAP_BAD_LINKTYPE,
    PCAP_TRUNCATED_RECORD_HEADER, PCAP_BAD_RECORD_LENGTH,
    PCAP_TRUNCATED_RECORD_DATA } PcapStatus;
typedef struct { const uint8_t *data; size_t length, offset; bool little_endian; uint64_t record_number; } PcapReader;
typedef struct { uint32_t seconds, microseconds, captured_length, original_length; const uint8_t *data; } PcapRecord;
PcapStatus pcap_reader_open(PcapReader *, const uint8_t *, size_t);
PcapStatus pcap_reader_next(PcapReader *, PcapRecord *);
const char *pcap_status_message(PcapStatus);

typedef enum { PARSE_OK, PARSE_TRUNCATED, PARSE_ILLEGAL } ParseStatus;
typedef struct { uint8_t destination[6], source[6]; uint16_t type; const uint8_t *payload; size_t payload_length; } EthernetHeader;
typedef struct { uint16_t operation; uint8_t sender_mac[6], sender_ip[4], target_mac[6], target_ip[4]; } ArpHeader;
typedef struct { size_t header_length; uint16_t total_length, fragment; uint8_t protocol, source[4], destination[4]; bool checksum_valid; const uint8_t *payload; size_t payload_length; } Ipv4Header;
typedef struct { uint16_t source_port, destination_port; uint32_t sequence, acknowledgement; size_t header_length; uint8_t flags; uint16_t window, checksum; const uint8_t *payload; size_t payload_length; } TcpHeader;
typedef struct { uint16_t source_port, destination_port, length, checksum; const uint8_t *payload; size_t payload_length; } UdpHeader;
ParseStatus parse_ethernet(const uint8_t *, size_t, EthernetHeader *);
ParseStatus parse_arp(const uint8_t *, size_t, ArpHeader *);
ParseStatus parse_ipv4(const uint8_t *, size_t, Ipv4Header *);
ParseStatus parse_tcp(const uint8_t *, size_t, TcpHeader *);
ParseStatus parse_udp(const uint8_t *, size_t, UdpHeader *);
uint16_t internet_checksum(const uint8_t *, size_t);
bool internet_checksum_valid(const uint8_t *, size_t);
bool transport_checksum_valid(const Ipv4Header *, const uint8_t *, size_t);
void format_ipv4(char [16], const uint8_t [4]);
void format_mac(char [18], const uint8_t [6]);
void format_tcp_flags(char [9], uint8_t);

typedef struct { uint8_t protocol, address_a[4], address_b[4]; uint16_t port_a, port_b; uint64_t packets, bytes; } Flow;
typedef struct { Flow *items; size_t count, capacity; } FlowTable;
void flow_table_init(FlowTable *);
void flow_table_destroy(FlowTable *);
bool decode_frame(const uint8_t *, size_t, uint32_t, FILE *, FlowTable *);
bool write_flow_report(FILE *, const FlowTable *);
int run_capture(const uint8_t *, size_t, FILE *, bool, char *, size_t);

#endif

```

### main.c

```c

#include "lab.h"
#include <errno.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef TEST
#define main main_exclude
#endif

static void usage(void) { printf("Usage: myapp [-s] <capture>\n\n  -s         print only the flow summary\n  <capture>  a pcap file of Ethernet frames\n"); }

static bool read_file(const char *path, uint8_t **bytes, size_t *length) {
    FILE *file = fopen(path, "rb"); long size;
    *bytes = NULL; *length = 0;
    if (!file) return false;
    if (fseek(file, 0, SEEK_END) || (size = ftell(file)) < 0 || fseek(file, 0, SEEK_SET)) { fclose(file); return false; }
    if ((unsigned long)size > SIZE_MAX) { fclose(file); errno = EFBIG; return false; }
    *length = (size_t)size; *bytes = *length ? malloc(*length) : NULL;
    if (*length && (!*bytes || fread(*bytes, 1, *length, file) != *length)) {
        int saved = errno; free(*bytes); *bytes = NULL; fclose(file); errno = saved ? saved : EIO; return false;
    }
    if (fclose(file)) { free(*bytes); *bytes = NULL; return false; }
    return true;
}

int main(int argc, char **argv) {
    bool summary = false; uint8_t *bytes; size_t length; char error[160]; int opt, result;
    if (argc == 1) { usage(); return 0; }
    opterr = 0;
    while ((opt = getopt(argc, argv, "s")) != -1) { if (opt == 's') summary = true; else { usage(); return 1; } }
    if (optind != argc - 1) { usage(); return 1; }
    if (!read_file(argv[optind], &bytes, &length)) { fprintf(stderr, "%s: %s\n", argv[optind], strerror(errno)); return 2; }
    result = run_capture(bytes, length, stdout, summary, error, sizeof(error));
    free(bytes); if (result) fprintf(stderr, "%s\n", error); return result;
}

```

## Tests Files
### lab-test.c

```c

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "harness/unity.h"
#include "../src/lab.h"
#include "malformed-frames.h"

void setUp(void) {}
void tearDown(void) {}

void test_pcap_reader_rejects_seven_byte_header(void) {
    const uint8_t bytes[7] = {0xd4,0xc3,0xb2,0xa1,2,0,4}; PcapReader reader;
    TEST_ASSERT_EQUAL(PCAP_TRUNCATED_HEADER, pcap_reader_open(&reader, bytes, sizeof(bytes)));
}
void test_pcap_reader_hands_out_record_without_copying(void) {
    const uint8_t capture[] = {0xd4,0xc3,0xb2,0xa1,2,0,4,0,0,0,0,0,0,0,0,0,0xff,0xff,0,0,1,0,0,0,
        1,0,0,0,2,0,0,0,3,0,0,0,3,0,0,0,9,8,7};
    PcapReader reader; PcapRecord record;
    TEST_ASSERT_EQUAL(PCAP_OK, pcap_reader_open(&reader,capture,sizeof(capture)));
    TEST_ASSERT_EQUAL(PCAP_OK, pcap_reader_next(&reader,&record));
    TEST_ASSERT_EQUAL(3,record.captured_length); TEST_ASSERT_EQUAL(9,record.data[0]);
    TEST_ASSERT_EQUAL(PCAP_DONE,pcap_reader_next(&reader,&record));
}
void test_each_header_parser_is_bounded(void) {
    uint8_t b[64]={0}; EthernetHeader e;ArpHeader a;Ipv4Header i;TcpHeader t;UdpHeader u;
    TEST_ASSERT_EQUAL(PARSE_TRUNCATED,parse_ethernet(b,13,&e));
    TEST_ASSERT_EQUAL(PARSE_TRUNCATED,parse_arp(b,7,&a));
    TEST_ASSERT_EQUAL(PARSE_TRUNCATED,parse_ipv4(b,19,&i));
    TEST_ASSERT_EQUAL(PARSE_TRUNCATED,parse_tcp(b,19,&t));
    TEST_ASSERT_EQUAL(PARSE_TRUNCATED,parse_udp(b,7,&u));
}
void test_parsers_reject_illegal_lengths(void) {
    uint8_t i[20]={0x44},t[20]={0},u[8]={0};Ipv4Header ih;TcpHeader th;UdpHeader uh;
    t[12]=0x40;u[5]=7;
    TEST_ASSERT_EQUAL(PARSE_ILLEGAL,parse_ipv4(i,sizeof(i),&ih));
    TEST_ASSERT_EQUAL(PARSE_ILLEGAL,parse_tcp(t,sizeof(t),&th));
    TEST_ASSERT_EQUAL(PARSE_ILLEGAL,parse_udp(u,sizeof(u),&uh));
}
void test_formatters_and_checksum(void) {
    const uint8_t ip[4]={192,168,1,2},mac[6]={0,1,2,0xaa,0xbb,0xff},words[4]={0,1,0xff,0xfe};
    char is[16],ms[18],flags[9];format_ipv4(is,ip);format_mac(ms,mac);format_tcp_flags(flags,0x13);
    TEST_ASSERT_EQUAL_STRING("192.168.1.2",is);TEST_ASSERT_EQUAL_STRING("00:01:02:aa:bb:ff",ms);
    TEST_ASSERT_EQUAL_STRING("FS.",flags);TEST_ASSERT_TRUE(internet_checksum_valid(words,sizeof(words)));
}
void test_report_can_be_read_from_tmpfile(void) {
    const uint8_t capture[]={0xd4,0xc3,0xb2,0xa1,2,0,4,0,0,0,0,0,0,0,0,0,0xff,0xff,0,0,1,0,0,0};
    FILE *file=tmpfile();char error[80],byte=0;TEST_ASSERT_NOT_NULL(file);
    TEST_ASSERT_EQUAL(0,run_capture(capture,sizeof(capture),file,false,error,sizeof(error)));
    rewind(file);TEST_ASSERT_EQUAL(1,fread(&byte,1,1,file));TEST_ASSERT_EQUAL('\n',byte);fclose(file);
}
static const uint8_t big_endian_capture[] = {
    0xa1,0xb2,0xc3,0xd4, 0,2,0,4, 0,0,0,0, 0,0,0,0,
    0,0,0xff,0xff, 0,0,0,1,
    0,0,0,1, 0,0,0,2, 0,0,0,3, 0,0,0,4, 9,8,7
};

void test_big_endian_record(void) {
    PcapReader reader;
    PcapRecord record;
    TEST_ASSERT_EQUAL(PCAP_OK, pcap_reader_open(&reader, big_endian_capture,
                                               sizeof(big_endian_capture)));
    TEST_ASSERT_FALSE(reader.little_endian);
    TEST_ASSERT_EQUAL(PCAP_OK, pcap_reader_next(&reader, &record));
    TEST_ASSERT_EQUAL_UINT32(1, record.seconds);
    TEST_ASSERT_EQUAL_UINT32(2, record.microseconds);
    TEST_ASSERT_EQUAL_UINT32(3, record.captured_length);
    TEST_ASSERT_EQUAL_UINT32(4, record.original_length);
    TEST_ASSERT_TRUE(record.data == big_endian_capture + 40);
    TEST_ASSERT_EQUAL(PCAP_DONE, pcap_reader_next(&reader, &record));
}

void test_truncated_pcap_records(void) {
    PcapReader reader;
    PcapRecord record;
    TEST_ASSERT_EQUAL(PCAP_OK, pcap_reader_open(&reader, big_endian_capture, 39));
    TEST_ASSERT_EQUAL(PCAP_TRUNCATED_RECORD_HEADER, pcap_reader_next(&reader, &record));
    TEST_ASSERT_EQUAL(PCAP_OK, pcap_reader_open(&reader, big_endian_capture, 42));
    TEST_ASSERT_EQUAL(PCAP_TRUNCATED_RECORD_DATA, pcap_reader_next(&reader, &record));
    TEST_ASSERT_EQUAL_STRING("record header is truncated",
                             pcap_status_message(PCAP_TRUNCATED_RECORD_HEADER));
    TEST_ASSERT_EQUAL_STRING("record data is truncated",
                             pcap_status_message(PCAP_TRUNCATED_RECORD_DATA));
}

void test_malformed_frames_from_task_one(void) {
    for (size_t i = 0; i < sizeof(malformed_frames) / sizeof(malformed_frames[0]); ++i) {
        FILE *file = tmpfile();
        FlowTable flows;
        char line[128] = {0};
        TEST_ASSERT_NOT_NULL(file);
        flow_table_init(&flows);
        TEST_ASSERT_TRUE(decode_frame(malformed_frames[i].bytes, malformed_frames[i].length,
                                     (uint32_t)malformed_frames[i].length, file, &flows));
        rewind(file);
        size_t length = fread(line, 1, sizeof(line) - 1, file);
        fclose(file);
        TEST_ASSERT_TRUE(length > 0);
        TEST_ASSERT_EQUAL_STRING(malformed_frames[i].line, line);
        TEST_ASSERT_EQUAL_UINT(0, flows.count);
        flow_table_destroy(&flows);
    }
}

void test_checksum_odd_length_and_double_carry(void) {
    const uint8_t odd[] = {0x01, 0x02, 0x03};
    const uint8_t double_carry[] = {0xff, 0xff, 0xff, 0xff, 0x00, 0x01};
    TEST_ASSERT_EQUAL_HEX16(0xfbfd, internet_checksum(odd, sizeof(odd)));
    TEST_ASSERT_EQUAL_HEX16(0xfffe, internet_checksum(double_carry, sizeof(double_carry)));
}

/* IPv4 has four option bytes, UDP has three payload bytes, and Ethernet is padded. */
static const uint8_t padded_udp[60] = {
    0,0,0,0,0,0, 0,0,0,0,0,0, 0x08,0x00,
    0x46,0,0,35, 0,0,0,0, 64,17,0x64,0xc7, 10,0,0,1, 10,0,0,2,
    1,1,0,0,
    0x13,0x88,0x17,0x70, 0,11,0xbc,0xdb, 1,2,3,
    0xaa,0xbb,0xcc,0xdd,0xee,0xff,0xaa,0xbb,0xcc,0xdd,0xee
};

void test_options_padding_and_transport_checksum(void) {
    EthernetHeader eth;
    Ipv4Header ip;
    UdpHeader udp;
    TEST_ASSERT_EQUAL(PARSE_OK, parse_ethernet(padded_udp, sizeof(padded_udp), &eth));
    TEST_ASSERT_EQUAL_UINT(46, eth.payload_length);
    TEST_ASSERT_EQUAL(PARSE_OK, parse_ipv4(eth.payload, eth.payload_length, &ip));
    TEST_ASSERT_EQUAL_UINT(24, ip.header_length);
    TEST_ASSERT_TRUE(ip.payload == padded_udp + 38);
    TEST_ASSERT_TRUE(ip.checksum_valid);
    TEST_ASSERT_EQUAL_UINT(11, ip.payload_length);
    TEST_ASSERT_EQUAL(PARSE_OK, parse_udp(ip.payload, ip.payload_length, &udp));
    TEST_ASSERT_EQUAL_UINT(5000, udp.source_port);
    TEST_ASSERT_EQUAL_UINT(3, udp.payload_length);
    TEST_ASSERT_TRUE(transport_checksum_valid(&ip, ip.payload, ip.payload_length));
    TEST_ASSERT_FALSE(transport_checksum_valid(&ip, ip.payload, ip.payload_length - 1));
}

void test_valid_arp_and_tcp_headers(void) {
    const uint8_t arp_bytes[28] = {
        0,1,8,0,6,4,0,1, 0,1,2,3,4,5, 10,0,0,1,
        0,0,0,0,0,0, 10,0,0,2
    };
    const uint8_t tcp_bytes[21] = {
        0x13,0x88,0,80, 0,0,0,42, 0,0,0,43, 0x50,0x12,
        4,0,0,0,0,0,0xab
    };
    ArpHeader arp;
    TcpHeader tcp;
    TEST_ASSERT_EQUAL(PARSE_OK, parse_arp(arp_bytes, sizeof(arp_bytes), &arp));
    TEST_ASSERT_EQUAL_UINT(1, arp.operation);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(arp_bytes + 24, arp.target_ip, 4);
    TEST_ASSERT_EQUAL(PARSE_OK, parse_tcp(tcp_bytes, sizeof(tcp_bytes), &tcp));
    TEST_ASSERT_EQUAL_UINT(80, tcp.destination_port);
    TEST_ASSERT_EQUAL_UINT32(42, tcp.sequence);
    TEST_ASSERT_EQUAL_UINT32(43, tcp.acknowledgement);
    TEST_ASSERT_EQUAL_HEX8(0x12, tcp.flags);
    TEST_ASSERT_EQUAL_UINT(1, tcp.payload_length);
}

void test_snaplen_and_bidirectional_flow_report(void) {
    const uint8_t reply[49] = {
        0,0,0,0,0,0, 0,0,0,0,0,0, 0x08,0x00,
        0x46,0,0,35, 0,0,0,0, 64,17,0x64,0xc7, 10,0,0,2, 10,0,0,1,
        1,1,0,0,
        0x17,0x70,0x13,0x88, 0,11,0xbc,0xdb, 1,2,3
    };
    FlowTable flows;
    FILE *file = tmpfile();
    char report[256] = {0};
    TEST_ASSERT_NOT_NULL(file);
    flow_table_init(&flows);
    TEST_ASSERT_NULL(flows.items);
    TEST_ASSERT_EQUAL_UINT(0, flows.capacity);
    TEST_ASSERT_TRUE(decode_frame(padded_udp, 46, sizeof(padded_udp), file, &flows));
    fputc('\n', file);
    TEST_ASSERT_TRUE(decode_frame(reply, sizeof(reply), sizeof(reply), file, &flows));
    fputc('\n', file);
    TEST_ASSERT_EQUAL_UINT(1, flows.count);
    TEST_ASSERT_EQUAL_UINT64(2, flows.items[0].packets);
    TEST_ASSERT_EQUAL_UINT64(109, flows.items[0].bytes);
    TEST_ASSERT_TRUE(write_flow_report(file, &flows));
    rewind(file);
    TEST_ASSERT_TRUE(fread(report, 1, sizeof(report) - 1, file) > 0);
    fclose(file);
    TEST_ASSERT_EQUAL_STRING(
        "UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=3 cksum=partial\n"
        "UDP 10.0.0.2:6000 > 10.0.0.1:5000 len=3 cksum=ok\n"
        "UDP 10.0.0.1:5000 <> 10.0.0.2:6000 packets=2 bytes=109\n", report);
    flow_table_destroy(&flows);
    TEST_ASSERT_NULL(flows.items);
    TEST_ASSERT_EQUAL_UINT(0, flows.count);
    TEST_ASSERT_EQUAL_UINT(0, flows.capacity);
}

void test_reader_rejects_invalid_arguments_and_fields(void) {
    uint8_t bytes[sizeof(big_endian_capture)];
    const uint8_t pcapng[] = {0x0a, 0x0d, 0x0d, 0x0a};
    const uint8_t little_nano[] = {0x4d, 0x3c, 0xb2, 0xa1};
    PcapReader reader;
    PcapRecord record;
    memcpy(bytes, big_endian_capture, sizeof(bytes));
    TEST_ASSERT_EQUAL(PCAP_TRUNCATED_HEADER, pcap_reader_open(NULL, bytes, sizeof(bytes)));
    TEST_ASSERT_EQUAL(PCAP_TRUNCATED_HEADER, pcap_reader_open(&reader, NULL, 1));
    TEST_ASSERT_EQUAL(PCAP_TRUNCATED_HEADER, pcap_reader_open(&reader, NULL, 0));
    TEST_ASSERT_EQUAL(PCAP_TRUNCATED_RECORD_HEADER, pcap_reader_next(NULL, &record));
    TEST_ASSERT_EQUAL(PCAP_TRUNCATED_RECORD_HEADER, pcap_reader_next(&reader, NULL));
    reader.offset = 1;
    TEST_ASSERT_EQUAL(PCAP_TRUNCATED_RECORD_HEADER, pcap_reader_next(&reader, &record));
    bytes[3] = 0x4d;
    bytes[2] = 0x3c;
    TEST_ASSERT_EQUAL(PCAP_BAD_MAGIC, pcap_reader_open(&reader, bytes, sizeof(bytes)));
    memcpy(bytes, little_nano, 4);
    bytes[4] = 2; bytes[5] = 0; bytes[20] = 1; bytes[23] = 0;
    TEST_ASSERT_EQUAL(PCAP_BAD_MAGIC, pcap_reader_open(&reader, bytes, sizeof(bytes)));
    memcpy(bytes, pcapng, 4);
    TEST_ASSERT_EQUAL(PCAP_NG_FORMAT, pcap_reader_open(&reader, bytes, sizeof(bytes)));
    for (size_t i = 0; i < sizeof(pcapng); ++i) {
        memcpy(bytes, pcapng, sizeof(pcapng));
        bytes[i] ^= 1;
        TEST_ASSERT_EQUAL(PCAP_BAD_MAGIC, pcap_reader_open(&reader, bytes, sizeof(bytes)));
    }
    memcpy(bytes, big_endian_capture, sizeof(bytes));
    bytes[5] = 3;
    TEST_ASSERT_EQUAL(PCAP_BAD_VERSION, pcap_reader_open(&reader, bytes, sizeof(bytes)));
    bytes[5] = 2; bytes[23] = 2;
    TEST_ASSERT_EQUAL(PCAP_BAD_LINKTYPE, pcap_reader_open(&reader, bytes, sizeof(bytes)));
    bytes[23] = 1; bytes[39] = 2;
    TEST_ASSERT_EQUAL(PCAP_OK, pcap_reader_open(&reader, bytes, sizeof(bytes)));
    TEST_ASSERT_EQUAL(PCAP_BAD_RECORD_LENGTH, pcap_reader_next(&reader, &record));
    TEST_ASSERT_EQUAL_STRING("file is pcapng, not pcap", pcap_status_message(PCAP_NG_FORMAT));
    TEST_ASSERT_EQUAL_STRING("bad pcap magic number", pcap_status_message(PCAP_BAD_MAGIC));
    TEST_ASSERT_EQUAL_STRING("unsupported pcap major version", pcap_status_message(PCAP_BAD_VERSION));
    TEST_ASSERT_EQUAL_STRING("pcap link type is not Ethernet", pcap_status_message(PCAP_BAD_LINKTYPE));
    TEST_ASSERT_EQUAL_STRING("captured length exceeds original length", pcap_status_message(PCAP_BAD_RECORD_LENGTH));
    TEST_ASSERT_EQUAL_STRING("ok", pcap_status_message(PCAP_OK));
}

#define ASSERT_PARSER_ARGUMENTS(parser, type) do { \
    type header; \
    TEST_ASSERT_EQUAL(PARSE_ILLEGAL, parser(padded_udp, sizeof(padded_udp), NULL)); \
    TEST_ASSERT_EQUAL(PARSE_ILLEGAL, parser(NULL, 1, &header)); \
    TEST_ASSERT_EQUAL(PARSE_TRUNCATED, parser(NULL, 0, &header)); \
} while (0)

void test_invalid_helper_arguments(void) {
    Ipv4Header ip = {0};
    char address[18];
    ASSERT_PARSER_ARGUMENTS(parse_ethernet, EthernetHeader);
    ASSERT_PARSER_ARGUMENTS(parse_arp, ArpHeader);
    ASSERT_PARSER_ARGUMENTS(parse_ipv4, Ipv4Header);
    ASSERT_PARSER_ARGUMENTS(parse_tcp, TcpHeader);
    ASSERT_PARSER_ARGUMENTS(parse_udp, UdpHeader);
    TEST_ASSERT_EQUAL_HEX16(0, internet_checksum(NULL, 2));
    TEST_ASSERT_EQUAL_HEX16(0xffff, internet_checksum(NULL, 0));
    TEST_ASSERT_FALSE(internet_checksum_valid(NULL, 2));
    TEST_ASSERT_FALSE(internet_checksum_valid(NULL, 0));
    TEST_ASSERT_FALSE(transport_checksum_valid(NULL, padded_udp, 1));
    TEST_ASSERT_FALSE(transport_checksum_valid(&ip, NULL, 1));
    TEST_ASSERT_FALSE(transport_checksum_valid(&ip, NULL, 0));
    TEST_ASSERT_FALSE(transport_checksum_valid(&ip, padded_udp, (size_t)UINT16_MAX + 1));
    format_ipv4(NULL, ip.source);
    format_mac(NULL, padded_udp);
    format_tcp_flags(NULL, 0);
    format_ipv4(address, NULL);
    TEST_ASSERT_EQUAL_STRING("", address);
    format_mac(address, NULL);
    TEST_ASSERT_EQUAL_STRING("", address);
    format_tcp_flags(address, 0);
    TEST_ASSERT_EQUAL_STRING("", address);
    flow_table_init(NULL);
    flow_table_destroy(NULL);
    TEST_ASSERT_FALSE(decode_frame(padded_udp, sizeof(padded_udp), sizeof(padded_udp), NULL, NULL));
    TEST_ASSERT_FALSE(write_flow_report(NULL, NULL));
}

void test_arp_address_layouts(void) {
    uint8_t arp[28] = {0,1,8,0,6,4};
    ArpHeader header;
    const size_t fields[] = {1, 3, 4, 5};
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
        arp[fields[i]] ^= 1;
        TEST_ASSERT_EQUAL(PARSE_ILLEGAL, parse_arp(arp, sizeof(arp), &header));
        arp[fields[i]] ^= 1;
    }
    TEST_ASSERT_EQUAL(PARSE_TRUNCATED, parse_arp(arp, 27, &header));
}

static void check_capture(const char *path, bool summary, int expected, const char *message) {
    uint8_t bytes[16384];
    char error[128];
    FILE *capture = fopen(path, "rb");
    FILE *report = tmpfile();
    TEST_ASSERT_NOT_NULL(capture);
    TEST_ASSERT_NOT_NULL(report);
    size_t length = fread(bytes, 1, sizeof(bytes), capture);
    TEST_ASSERT_TRUE(feof(capture));
    fclose(capture);
    TEST_ASSERT_EQUAL(expected, run_capture(bytes, length, report, summary, error, sizeof(error)));
    TEST_ASSERT_EQUAL_STRING(message, error);
    fclose(report);
}

void test_capture_reports(void) {
    FILE *report = tmpfile();
    char error[128];
    TEST_ASSERT_NOT_NULL(report);
    TEST_ASSERT_FALSE(decode_frame(NULL, 0, 0, report, NULL));
    TEST_ASSERT_FALSE(write_flow_report(report, NULL));
    TEST_ASSERT_EQUAL(2, run_capture(NULL, 0, NULL, false, NULL, 0));
    TEST_ASSERT_EQUAL(2, run_capture(NULL, 0, report, false, error, 0));
    TEST_ASSERT_EQUAL(2, run_capture(NULL, 0, report, false, error, sizeof(error)));
    TEST_ASSERT_EQUAL_STRING("pcap header is truncated", error);
    TEST_ASSERT_EQUAL(0, run_capture(big_endian_capture, 24, report, false, NULL, 0));
    TEST_ASSERT_EQUAL(0, run_capture(big_endian_capture, 24, report, false, error, 0));
    fclose(report);
    check_capture("day-in-the-life.pcap", true, 0, "");
    check_capture("snaplen.pcap", false, 0, "");
    check_capture("malformed.pcap", false, 0, "");
    check_capture("truncated.pcap", false, 2, "record data is truncated at frame 13");
}

static void update_ipv4_checksum(uint8_t *frame) {
    uint8_t *ip = frame + 14;
    ip[10] = ip[11] = 0;
    uint16_t checksum = internet_checksum(ip, (size_t)(ip[0] & 15) * 4);
    ip[10] = (uint8_t)(checksum >> 8);
    ip[11] = (uint8_t)checksum;
}

void test_flow_table_grows_and_distinguishes_endpoints(void) {
    FILE *report = tmpfile();
    FlowTable flows;
    /* Forward and reverse packets that differ from the first flow at each endpoint field. */
    const uint8_t changes[] = {29, 39, 33, 41};
    uint8_t frame[sizeof(padded_udp)];
    TEST_ASSERT_NOT_NULL(report);
    flow_table_init(&flows);
    TEST_ASSERT_TRUE(decode_frame(padded_udp, sizeof(frame), sizeof(frame), report, &flows));
    for (unsigned reverse = 0; reverse < 2; ++reverse) {
        for (size_t i = 0; i < sizeof(changes); ++i) {
            memcpy(frame, padded_udp, sizeof(frame));
            if (reverse) {
                frame[29] = 2;
                frame[33] = 1;
                memcpy(frame + 38, padded_udp + 40, 2);
                memcpy(frame + 40, padded_udp + 38, 2);
            }
            frame[changes[i]] ^= reverse ? 8 : 4;
            update_ipv4_checksum(frame);
            TEST_ASSERT_TRUE(decode_frame(frame, sizeof(frame), sizeof(frame), report, &flows));
        }
    }
    TEST_ASSERT_EQUAL_UINT(9, flows.count);
    TEST_ASSERT_TRUE(flows.capacity >= flows.count);
    flow_table_destroy(&flows);
    fclose(report);
}

void test_udp_padding_and_tcp_without_flags(void) {
    uint8_t frame[60];
    uint8_t udp_with_padding[12] = {0,1,0,2,0,11,0,0,1,2,3,0xff};
    UdpHeader udp;
    FILE *report = tmpfile();
    FlowTable flows;
    char line[128] = {0};
    TEST_ASSERT_EQUAL(PARSE_OK, parse_udp(udp_with_padding, sizeof(udp_with_padding), &udp));
    TEST_ASSERT_EQUAL_UINT(3, udp.payload_length);
    TEST_ASSERT_NOT_NULL(report);
    memcpy(frame, padded_udp, 38);
    memset(frame + 38, 0, sizeof(frame) - 38);
    frame[17] = 44;
    frame[23] = 6;
    frame[50] = 0x50;
    update_ipv4_checksum(frame);
    flow_table_init(&flows);
    TEST_ASSERT_TRUE(decode_frame(frame, sizeof(frame), sizeof(frame), report, &flows));
    rewind(report);
    TEST_ASSERT_NOT_NULL(fgets(line, sizeof(line), report));
    TEST_ASSERT_EQUAL_STRING("TCP 10.0.0.1:0 > 10.0.0.2:0 [none] seq=0 ack=0 win=0 len=0 cksum=bad", line);
    flow_table_destroy(&flows);
    fclose(report);
}

int main(void) {
    UNITY_BEGIN();RUN_TEST(test_pcap_reader_rejects_seven_byte_header);
    RUN_TEST(test_pcap_reader_hands_out_record_without_copying);RUN_TEST(test_each_header_parser_is_bounded);
    RUN_TEST(test_parsers_reject_illegal_lengths);RUN_TEST(test_formatters_and_checksum);
    RUN_TEST(test_report_can_be_read_from_tmpfile);
    RUN_TEST(test_big_endian_record);
    RUN_TEST(test_truncated_pcap_records);
    RUN_TEST(test_malformed_frames_from_task_one);
    RUN_TEST(test_checksum_odd_length_and_double_carry);
    RUN_TEST(test_options_padding_and_transport_checksum);
    RUN_TEST(test_valid_arp_and_tcp_headers);
    RUN_TEST(test_snaplen_and_bidirectional_flow_report);
    RUN_TEST(test_reader_rejects_invalid_arguments_and_fields);
    RUN_TEST(test_invalid_helper_arguments);
    RUN_TEST(test_arp_address_layouts);
    RUN_TEST(test_capture_reports);
    RUN_TEST(test_flow_table_grows_and_distinguishes_endpoints);
    RUN_TEST(test_udp_padding_and_tcp_without_flags);
    return UNITY_END();
}

```

### malformed-frames.h

```c

/* Individual frames from malformed.pcap, with pcap record headers removed. */
static const uint8_t frame_1[] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};
static const uint8_t frame_2[] = {
    0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 0x08, 0x06,
    0x00, 0x01, 0x08, 0x00, 0x08, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
};
static const uint8_t frame_3[] = {
    0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 0x08, 0x06,
    0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x03, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
    0x0a, 0x00, 0x00, 0x01, 0x00, 0x00,
};
static const uint8_t frame_5[] = {
    0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 0x08, 0x00,
    0x65, 0x00, 0x00, 0x21, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11, 0x46, 0xc3, 0x0a, 0x00,
    0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x13, 0x88, 0x17, 0x70, 0x00, 0x0d, 0x7d, 0x07,
    0x68, 0x65, 0x6c, 0x6c, 0x6f,
};
static const uint8_t frame_6[] = {
    0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 0x08, 0x00,
    0x44, 0x00, 0x00, 0x21, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11, 0x67, 0xc3, 0x0a, 0x00,
    0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x13, 0x88, 0x17, 0x70, 0x00, 0x0d, 0x7d, 0x07,
    0x68, 0x65, 0x6c, 0x6c, 0x6f,
};
static const uint8_t frame_7[] = {
    0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 0x08, 0x00,
    0x4f, 0x00, 0x00, 0x14, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11, 0x5c, 0xd0, 0x0a, 0x00,
    0x00, 0x01, 0x0a, 0x00, 0x00, 0x02,
};
static const uint8_t frame_8[] = {
    0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 0x08, 0x00,
    0x45, 0x00, 0x00, 0x10, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11, 0x66, 0xd4, 0x0a, 0x00,
    0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x13, 0x88, 0x17, 0x70, 0x00, 0x0d, 0x7d, 0x07,
    0x68, 0x65, 0x6c, 0x6c, 0x6f,
};
static const uint8_t frame_9[] = {
    0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 0x08, 0x00,
    0x45, 0x00, 0x03, 0xe8, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11, 0x62, 0xfc, 0x0a, 0x00,
    0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x13, 0x88, 0x17, 0x70, 0x00, 0x0d, 0x7d, 0x07,
    0x68, 0x65, 0x6c, 0x6c, 0x6f,
};
static const uint8_t frame_10[] = {
    0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 0x08, 0x00,
    0x45, 0x00, 0x00, 0x21, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11, 0x66, 0x3c, 0x0a, 0x00,
    0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x13, 0x88, 0x17, 0x70, 0x00, 0x0d, 0x7d, 0x07,
    0x68, 0x65, 0x6c, 0x6c, 0x6f,
};
static const uint8_t frame_11[] = {
    0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 0x08, 0x00,
    0x45, 0x00, 0x00, 0x21, 0x00, 0x07, 0x20, 0x00, 0x40, 0x11, 0x46, 0xc3, 0x0a, 0x00,
    0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x13, 0x88, 0x17, 0x70, 0x00, 0x0d, 0x7d, 0x07,
    0x68, 0x65, 0x6c, 0x6c, 0x6f,
};
static const uint8_t frame_12[] = {
    0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 0x08, 0x00,
    0x45, 0x00, 0x00, 0x21, 0x00, 0x07, 0x00, 0xb9, 0x40, 0x11, 0x66, 0x0a, 0x0a, 0x00,
    0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x13, 0x88, 0x17, 0x70, 0x00, 0x0d, 0x7d, 0x07,
    0x68, 0x65, 0x6c, 0x6c, 0x6f,
};
static const uint8_t frame_13[] = {
    0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 0x08, 0x00,
    0x45, 0x00, 0x00, 0x28, 0x00, 0x07, 0x00, 0x00, 0x40, 0x06, 0x66, 0xc7, 0x0a, 0x00,
    0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x13, 0x88, 0x00, 0x50, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x40, 0x02, 0x04, 0x00, 0x84, 0x07, 0x00, 0x00,
};
static const uint8_t frame_14[] = {
    0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 0x08, 0x00,
    0x45, 0x00, 0x00, 0x28, 0x00, 0x07, 0x00, 0x00, 0x40, 0x06, 0x66, 0xc7, 0x0a, 0x00,
    0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x13, 0x88, 0x00, 0x50, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0xf0, 0x02, 0x04, 0x00, 0x84, 0x07, 0x00, 0x00,
};
static const uint8_t frame_15[] = {
    0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 0x08, 0x00,
    0x45, 0x00, 0x00, 0x1e, 0x00, 0x07, 0x00, 0x00, 0x40, 0x06, 0x66, 0xd1, 0x0a, 0x00,
    0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00,
};
static const uint8_t frame_16[] = {
    0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 0x08, 0x00,
    0x45, 0x00, 0x00, 0x21, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11, 0x66, 0xc3, 0x0a, 0x00,
    0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x13, 0x88, 0x17, 0x70, 0x00, 0x04, 0x7d, 0x07,
    0x68, 0x65, 0x6c, 0x6c, 0x6f,
};
static const uint8_t frame_17[] = {
    0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 0x08, 0x00,
    0x45, 0x00, 0x00, 0x21, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11, 0x66, 0xc3, 0x0a, 0x00,
    0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x13, 0x88, 0x17, 0x70, 0x00, 0xc8, 0x7d, 0x07,
    0x68, 0x65, 0x6c, 0x6c, 0x6f,
};
static const uint8_t frame_18[] = {
    0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 0x08, 0x00,
    0x45, 0x00, 0x00, 0x19, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11, 0x66, 0xcb, 0x0a, 0x00,
    0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
};
static const uint8_t frame_23[] = {
    0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 0x08, 0x00,
    0x45, 0x00,
};

static const struct {
    const uint8_t *bytes;
    size_t length;
    const char *line;
} malformed_frames[] = {
    {frame_1, sizeof(frame_1), "malformed Ethernet"},
    {frame_2, sizeof(frame_2), "malformed ARP"},
    {frame_3, sizeof(frame_3), "malformed ARP"},
    {frame_5, sizeof(frame_5), "malformed IPv4"},
    {frame_6, sizeof(frame_6), "malformed IPv4"},
    {frame_7, sizeof(frame_7), "malformed IPv4"},
    {frame_8, sizeof(frame_8), "malformed IPv4"},
    {frame_9, sizeof(frame_9), "malformed IPv4"},
    {frame_10, sizeof(frame_10), "IPv4 10.0.0.1 > 10.0.0.2 proto=17 bad-header-cksum"},
    {frame_11, sizeof(frame_11), "IPv4 10.0.0.1 > 10.0.0.2 proto=17 fragment"},
    {frame_12, sizeof(frame_12), "IPv4 10.0.0.1 > 10.0.0.2 proto=17 fragment"},
    {frame_13, sizeof(frame_13), "malformed TCP"},
    {frame_14, sizeof(frame_14), "malformed TCP"},
    {frame_15, sizeof(frame_15), "malformed TCP"},
    {frame_16, sizeof(frame_16), "malformed UDP"},
    {frame_17, sizeof(frame_17), "malformed UDP"},
    {frame_18, sizeof(frame_18), "malformed UDP"},
    {frame_23, sizeof(frame_23), "malformed IPv4"},
};

```

## Scripts Files
Report generated on 12/05/2026 at 02:10:47


---

## End of Report

SHA-256 Hash of the report: a11d41b403289abf738d17f01179aee9d876d618876e52d43f0028943f005622

Do not edit the generated report. Any changes will be reported as academic dishonesty

---
## GitHub Info
- GitHub repo name: kobbysika/CS525-p4
- The repository visibility is public.
- The workflow was triggered by kobbysika

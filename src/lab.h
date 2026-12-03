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

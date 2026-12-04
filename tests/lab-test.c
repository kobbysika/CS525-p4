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

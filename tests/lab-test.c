#include <stdio.h>
#include "harness/unity.h"
#include "../src/lab.h"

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
int main(void) {
    UNITY_BEGIN();RUN_TEST(test_pcap_reader_rejects_seven_byte_header);
    RUN_TEST(test_pcap_reader_hands_out_record_without_copying);RUN_TEST(test_each_header_parser_is_bounded);
    RUN_TEST(test_parsers_reject_illegal_lengths);RUN_TEST(test_formatters_and_checksum);
    RUN_TEST(test_report_can_be_read_from_tmpfile);return UNITY_END();
}

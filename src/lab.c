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
    if (i < n) {
        sum += (uint32_t)p[i] << 8;
    }
    return sum;
}
static uint16_t sum_finish(uint32_t sum) { while (sum >> 16) sum = (sum & UINT32_C(0xffff)) + (sum >> 16); return (uint16_t)~sum; }
uint16_t internet_checksum(const uint8_t *p, size_t n) { return (!p && n) ? 0 : sum_finish(sum_bytes(0, p, n)); }
bool internet_checksum_valid(const uint8_t *p, size_t n) { return (!p && n) ? false : internet_checksum(p, n) == 0; }

ParseStatus parse_ethernet(const uint8_t *p, size_t n, EthernetHeader *h) {
    if (!h || (!p && n)) return PARSE_ILLEGAL;
    if (n < 14) return PARSE_TRUNCATED;
    memcpy(h->destination, p, 6); memcpy(h->source, p + 6, 6); h->type = be16(p + 12); h->payload = p + 14; h->payload_length = n - 14; return PARSE_OK;
}
ParseStatus parse_arp(const uint8_t *p, size_t n, ArpHeader *h) {
    if (!h || (!p && n)) return PARSE_ILLEGAL;
    if (n < 8) return PARSE_TRUNCATED;
    if (be16(p) != 1 || be16(p + 2) != UINT16_C(0x0800) || p[4] != 6 || p[5] != 4) return PARSE_ILLEGAL;
    if (n < 28) return PARSE_TRUNCATED;
    h->operation = be16(p + 6);
    memcpy(h->sender_mac, p + 8, 6); memcpy(h->sender_ip, p + 14, 4); memcpy(h->target_mac, p + 18, 6); memcpy(h->target_ip, p + 24, 4); return PARSE_OK;
}
ParseStatus parse_ipv4(const uint8_t *p, size_t n, Ipv4Header *h) {
    size_t hl; uint16_t total;
    if (!h || (!p && n)) return PARSE_ILLEGAL;
    if (n < 20) return PARSE_TRUNCATED;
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
    if (!out) return;
    for (i = 0; i < sizeof(masks); ++i) {
        if (flags & masks[i]) out[used++] = letters[i];
    }
    if (flags & 16U) out[used++] = '.';
    out[used] = '\0';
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
    if (!error || !n) return;
    if (frame) {
        (void)snprintf(error, n, "%s at frame %" PRIu64, message, frame);
    } else {
        (void)snprintf(error, n, "%s", message);
    }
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

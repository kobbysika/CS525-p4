#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef TEST
#define main main_exclude
#endif

typedef struct { uint8_t proto, aip[4], bip[4]; uint16_t aport, bport; uint64_t packets, bytes; } Flow;
typedef struct { Flow *v; size_t n, cap; } Flows;

static uint16_t b16(const uint8_t *p) { return (uint16_t)(((uint16_t)p[0] << 8) | p[1]); }
static uint32_t b32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static uint16_t f16(const uint8_t *p, bool le) { return le ? (uint16_t)(p[0] | ((uint16_t)p[1] << 8)) : b16(p); }
static uint32_t f32(const uint8_t *p, bool le) { return le ? (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24) : b32(p); }

static uint32_t sum_bytes(uint32_t sum, const uint8_t *p, size_t n) {
    size_t i;
    for (i = 0; i + 1 < n; i += 2) sum += b16(p + i);
    if (i < n) sum += (uint32_t)p[i] << 8;
    return sum;
}
static bool sum_ok(uint32_t sum) {
    while (sum >> 16) sum = (sum & 0xffffU) + (sum >> 16);
    return (uint16_t)sum == UINT16_C(0xffff);
}
static void ipout(const uint8_t *p) { printf("%u.%u.%u.%u", p[0], p[1], p[2], p[3]); }
static void macout(const uint8_t *p) { printf("%02x:%02x:%02x:%02x:%02x:%02x", p[0], p[1], p[2], p[3], p[4], p[5]); }

static bool same_flow(const Flow *f, uint8_t proto, const uint8_t *s, uint16_t sp, const uint8_t *d, uint16_t dp) {
    return f->proto == proto &&
        ((memcmp(f->aip, s, 4) == 0 && f->aport == sp && memcmp(f->bip, d, 4) == 0 && f->bport == dp) ||
         (memcmp(f->aip, d, 4) == 0 && f->aport == dp && memcmp(f->bip, s, 4) == 0 && f->bport == sp));
}
static bool flow_add(Flows *fs, uint8_t proto, const uint8_t *s, uint16_t sp, const uint8_t *d, uint16_t dp, uint32_t bytes) {
    size_t i;
    for (i = 0; i < fs->n; ++i) if (same_flow(&fs->v[i], proto, s, sp, d, dp)) { fs->v[i].packets++; fs->v[i].bytes += bytes; return true; }
    if (fs->n == fs->cap) {
        size_t cap = fs->cap ? fs->cap * 2 : 8;
        Flow *v = realloc(fs->v, cap * sizeof(*v));
        if (!v) return false;
        fs->v = v; fs->cap = cap;
    }
    Flow *f = &fs->v[fs->n++];
    f->proto = proto; memcpy(f->aip, s, 4); memcpy(f->bip, d, 4);
    f->aport = sp; f->bport = dp; f->packets = 1; f->bytes = bytes;
    return true;
}
static void flows_out(const Flows *fs) {
    size_t i;
    for (i = 0; i < fs->n; ++i) {
        const Flow *f = &fs->v[i];
        printf("%s ", f->proto == 6 ? "TCP" : "UDP"); ipout(f->aip);
        printf(":%u <> ", f->aport); ipout(f->bip);
        printf(":%u packets=%" PRIu64 " bytes=%" PRIu64 "\n", f->bport, f->packets, f->bytes);
    }
}
static const char *transport_sum(const uint8_t *ip, const uint8_t *seg, size_t n, bool complete) {
    uint8_t pseudo[4]; uint32_t sum = 0;
    if (!complete) return "partial";
    sum = sum_bytes(sum, ip + 12, 8);
    pseudo[0] = 0; pseudo[1] = ip[9]; pseudo[2] = (uint8_t)(n >> 8); pseudo[3] = (uint8_t)n;
    sum = sum_bytes(sum, pseudo, 4); sum = sum_bytes(sum, seg, n);
    return sum_ok(sum) ? "ok" : "bad";
}

static bool tcp_decode(const uint8_t *ip, size_t ihl, size_t total, size_t captured, uint32_t original, Flows *fs) {
    const uint8_t *tcp = ip + ihl; size_t plen = total - ihl, have = captured > ihl ? captured - ihl : 0;
    if (plen < 20 || have < 20) { printf("malformed TCP"); return true; }
    size_t thl = (size_t)(tcp[12] >> 4) * 4;
    if (thl < 20 || thl > plen || thl > have) { printf("malformed TCP"); return true; }
    uint16_t sp = b16(tcp), dp = b16(tcp + 2); uint8_t fl = tcp[13];
    const char letters[] = "FSRPUEW"; const uint8_t masks[] = {1,2,4,8,32,64,128}; char flags[9]; size_t nf = 0, i;
    for (i = 0; i < 7; ++i) if (fl & masks[i]) flags[nf++] = letters[i];
    if (fl & 16U) flags[nf++] = '.'; flags[nf] = '\0';
    printf("TCP "); ipout(ip + 12); printf(":%u > ", sp); ipout(ip + 16);
    printf(":%u [%s] seq=%" PRIu32 " ack=%" PRIu32 " win=%u len=%zu cksum=%s", dp, nf ? flags : "none", b32(tcp + 4), b32(tcp + 8), b16(tcp + 14), plen - thl, transport_sum(ip, tcp, plen, have >= plen));
    return flow_add(fs, 6, ip + 12, sp, ip + 16, dp, original);
}
static bool udp_decode(const uint8_t *ip, size_t ihl, size_t total, size_t captured, uint32_t original, Flows *fs) {
    const uint8_t *udp = ip + ihl; size_t plen = total - ihl, have = captured > ihl ? captured - ihl : 0;
    if (plen < 8 || have < 8) { printf("malformed UDP"); return true; }
    uint16_t n = b16(udp + 4);
    if (n < 8 || n > plen) { printf("malformed UDP"); return true; }
    uint16_t sp = b16(udp), dp = b16(udp + 2); const char *status = "none";
    if (b16(udp + 6)) status = transport_sum(ip, udp, n, have >= n);
    printf("UDP "); ipout(ip + 12); printf(":%u > ", sp); ipout(ip + 16);
    printf(":%u len=%u cksum=%s", dp, (unsigned)(n - 8), status);
    return flow_add(fs, 17, ip + 12, sp, ip + 16, dp, original);
}
static bool ip_decode(const uint8_t *ip, size_t have, bool snapcut, uint32_t original, Flows *fs) {
    if (have < 20 || (ip[0] >> 4) != 4 || (ip[0] & 15U) < 5) { printf("malformed IPv4"); return true; }
    size_t ihl = (size_t)(ip[0] & 15U) * 4;
    if (ihl > have) { printf("malformed IPv4"); return true; }
    size_t total = b16(ip + 2);
    if (total < ihl || (total > have && !snapcut)) { printf("malformed IPv4"); return true; }
    if (!sum_ok(sum_bytes(0, ip, ihl))) { printf("IPv4 "); ipout(ip+12); printf(" > "); ipout(ip+16); printf(" proto=%u bad-header-cksum", ip[9]); return true; }
    if (b16(ip + 6) & UINT16_C(0x3fff)) { printf("IPv4 "); ipout(ip+12); printf(" > "); ipout(ip+16); printf(" proto=%u fragment", ip[9]); return true; }
    size_t captured = have < total ? have : total;
    if (ip[9] == 6) return tcp_decode(ip, ihl, total, captured, original, fs);
    if (ip[9] == 17) return udp_decode(ip, ihl, total, captured, original, fs);
    printf("IPv4 "); ipout(ip+12); printf(" > "); ipout(ip+16); printf(" proto=%u", ip[9]); return true;
}
static bool frame_decode(const uint8_t *f, size_t n, uint32_t original, Flows *fs) {
    if (n < 14) { printf("malformed Ethernet"); return true; }
    uint16_t type = b16(f + 12); const uint8_t *p = f + 14; size_t pn = n - 14;
    if (type == UINT16_C(0x0806)) {
        if (pn < 28 || b16(p) != 1 || b16(p+2) != UINT16_C(0x0800) || p[4] != 6 || p[5] != 4) { printf("malformed ARP"); return true; }
        uint16_t op = b16(p+6);
        if (op == 1) { printf("ARP request who-has "); ipout(p+24); printf(" tell "); ipout(p+14); }
        else if (op == 2) { printf("ARP reply "); ipout(p+14); printf(" is-at "); macout(p+8); }
        else printf("ARP op=%u", op);
        return true;
    }
    if (type == UINT16_C(0x0800)) return ip_decode(p, pn, n < original, original, fs);
    printf("Ethernet type=0x%04x", type); return true;
}
static void usage(void) { printf("Usage: myapp [-s] <capture>\n\n  -s         print only the flow summary\n  <capture>  a pcap file of Ethernet frames\n"); }
static int fail(FILE *fp, Flows *fs, const char *msg, uint64_t frame) {
    if (frame) fprintf(stderr, "%s at frame %" PRIu64 "\n", msg, frame); else fprintf(stderr, "%s\n", msg);
    free(fs->v); fclose(fp); return 2;
}

int main(int argc, char **argv) {
    bool summaries = false; int opt;
    if (argc == 1) { usage(); return 0; }
    opterr = 0; while ((opt = getopt(argc, argv, "s")) != -1) { if (opt == 's') summaries = true; else { usage(); return 1; } }
    if (optind != argc - 1) { usage(); return 1; }
    FILE *fp = fopen(argv[optind], "rb"); Flows fs = {0};
    if (!fp) { fprintf(stderr, "%s: %s\n", argv[optind], strerror(errno)); return 2; }
    uint8_t h[24];
    if (fread(h, 1, 24, fp) != 24) return fail(fp, &fs, "pcap header is truncated", 0);
    if (h[0]==0x0a && h[1]==0x0d && h[2]==0x0d && h[3]==0x0a) return fail(fp,&fs,"file is pcapng, not pcap",0);
    bool le;
    if (f32(h, true) == UINT32_C(0xa1b2c3d4)) le = true; else if (f32(h, false) == UINT32_C(0xa1b2c3d4)) le = false; else return fail(fp,&fs,"bad pcap magic number",0);
    if (f16(h+4,le) != 2) return fail(fp,&fs,"unsupported pcap major version",0);
    if (f32(h+20,le) != 1) return fail(fp,&fs,"pcap link type is not Ethernet",0);
    uint64_t frame = 0; uint32_t first_s = 0, first_us = 0;
    for (;;) {
        uint8_t rh[16]; size_t got = fread(rh,1,16,fp);
        if (got == 0 && feof(fp)) break;
        ++frame; if (got != 16) return fail(fp,&fs,"record header is truncated",frame);
        uint32_t sec=f32(rh,le), usec=f32(rh+4,le), cap=f32(rh+8,le), orig=f32(rh+12,le);
        if (cap > orig) return fail(fp,&fs,"captured length exceeds original length",frame);
        uint8_t *bytes = cap ? malloc(cap) : NULL;
        if (cap && !bytes) return fail(fp,&fs,"out of memory",frame);
        if (cap && fread(bytes,1,cap,fp) != cap) { free(bytes); return fail(fp,&fs,"record data is truncated",frame); }
        if (frame == 1) { first_s=sec; first_us=usec; }
        int64_t delta=((int64_t)sec-first_s)*INT64_C(1000000)+(int64_t)usec-first_us;
        if (!summaries) printf("%" PRIu64 " %.6f ",frame,(double)delta/1000000.0);
        bool ok=frame_decode(bytes,cap,orig,&fs); free(bytes);
        if (!ok) return fail(fp,&fs,"out of memory",frame);
        if (!summaries) putchar('\n');
    }
    if (ferror(fp)) return fail(fp,&fs,"error reading pcap file",frame+1);
    if (!summaries) putchar('\n'); flows_out(&fs); free(fs.v); fclose(fp); return 0;
}

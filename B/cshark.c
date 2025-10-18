#include <sys/types.h>
#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <pthread.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <ctype.h>
#include <sys/select.h>
#include <sys/time.h>

// Networking headers for decoding
#include <arpa/inet.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <net/if_arp.h>
#include <netinet/in.h>


// UI strings
#define APP_TITLE "[C-Shark] The Command-Line Packet Predator"

// Globals for signal handling and control
static volatile sig_atomic_t g_stop_capture = 0;     // set when Ctrl+C pressed during sniff
static volatile sig_atomic_t g_exit_program = 0;     // set when Ctrl+D encountered
static pcap_t *g_pcap_handle = NULL;                 // active pcap handle during sniff

// Phase 4: Session storage config
#define MAX_PACKETS 10000

typedef struct StoredPacket {
    struct timeval ts;
    bpf_u_int32 caplen;
    bpf_u_int32 len;
    u_char *data; // malloc'd buffer of size caplen
} StoredPacket;

static StoredPacket g_packets[MAX_PACKETS];
static size_t g_packet_count_stored = 0;   // number of stored packets
static int g_last_session_dlt = DLT_EN10MB; // datalink for last session
static int g_storage_warned_full = 0;       // one-time warning when full

// Forward declarations
static void list_interfaces(pcap_if_t **alldevs_out, int *count_out);
static int prompt_for_index(int min, int max, const char *prompt);
static void show_main_menu(const char *ifname);
static void start_sniff_all(const char *ifname);
static void start_sniff_filtered(const char *ifname);
static void inspect_last_session(void);

// Session storage helpers
static void reset_session_storage(void) {
    for (size_t i = 0; i < g_packet_count_stored; i++) {
        free(g_packets[i].data);
        g_packets[i].data = NULL;
    }
    g_packet_count_stored = 0;
    g_storage_warned_full = 0;
}

static void store_packet(const struct pcap_pkthdr *h, const u_char *bytes) {
    if (g_packet_count_stored >= MAX_PACKETS) {
        if (!g_storage_warned_full) {
            fprintf(stderr, "[C-Shark] Storage full: only first %d packets of session are saved.\n", MAX_PACKETS);
            g_storage_warned_full = 1;
        }
        return;
    }
    StoredPacket *sp = &g_packets[g_packet_count_stored];
    sp->ts = h->ts;
    sp->caplen = h->caplen;
    sp->len = h->len;
    sp->data = NULL;
    if (h->caplen > 0) {
        sp->data = (u_char *)malloc(h->caplen);
        if (sp->data) {
            memcpy(sp->data, bytes, h->caplen);
        } else {
            sp->caplen = 0;
        }
    }
    g_packet_count_stored++;
}

// Safe getline wrapper for prompts. Returns malloc'd line without trailing newline.
static char *read_line(const char *prompt) {
    if (prompt && *prompt) {
        printf("%s", prompt);
        fflush(stdout);
    }
    char *line = NULL;
    size_t cap = 0;
    ssize_t n = getline(&line, &cap, stdin);
    if (n < 0) {
        free(line);
        if (feof(stdin)) {
            // Ctrl+D
            g_exit_program = 1;
        }
        return NULL;
    }
    // strip trailing newline
    if (n > 0 && line[n - 1] == '\n') {
        line[n - 1] = '\0';
    }
    return line;
}

// SIGINT handler to stop capture gracefully
static void on_sigint(int signo) {
    (void)signo;
    g_stop_capture = 1;
    if (g_pcap_handle) {
        pcap_breakloop(g_pcap_handle);
    }
}

static volatile int g_monitor_stop = 0; // signal stdin monitor thread to stop

// Monitor thread to detect Ctrl+D during sniffing
static void *stdin_monitor_thread(void *arg) {
    (void)arg;
    // Use select() to periodically check for input or stop signal
    while (!g_monitor_stop) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(STDIN_FILENO, &rfds);
        struct timeval tv = { .tv_sec = 0, .tv_usec = 200000 }; // 200ms
        int rv = select(STDIN_FILENO + 1, &rfds, NULL, NULL, &tv);
        if (rv < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (rv == 0) {
            continue; // timeout
        }
        if (FD_ISSET(STDIN_FILENO, &rfds)) {
            char ch;
            ssize_t n = read(STDIN_FILENO, &ch, 1);
            if (n == 0) {
                // EOF (Ctrl+D)
                g_exit_program = 1;
                if (g_pcap_handle) {
                    pcap_breakloop(g_pcap_handle);
                }
                break;
            }
            // ignore other keys
        }
    }
    return NULL;
}

// Packet counter for the current sniffing session
static unsigned long long g_packet_id = 0ULL;

static void mac_to_str(const u_char *mac, char *out, size_t outsz) {
    snprintf(out, outsz, "%02X:%02X:%02X:%02X:%02X:%02X",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static const char* proto_name_from_ip(uint8_t p) {
    switch (p) {
        case 6: return "TCP";
        case 17: return "UDP";
        case 1: return "ICMP";
        case 58: return "ICMPv6"; // IPv6
        default: return "Unknown";
    }
}

static const char* service_name_from_port(uint16_t port) {
    switch (port) {
        case 80: return "HTTP";
        case 443: return "HTTPS";
        case 53: return "DNS";
        default: return NULL;
    }
}

static void hexdump_ascii(const u_char *data, size_t len, size_t max_bytes) {
    size_t n = len < max_bytes ? len : max_bytes;
    const size_t per = 16;
    for (size_t i = 0; i < n; i += per) {
        size_t line_len = (n - i < per) ? (n - i) : per;
        // hex part
        for (size_t j = 0; j < line_len; j++) {
            printf("%02X%s", data[i + j], (j + 1 == line_len ? "" : " "));
        }
        // padding for incomplete line
        if (line_len < per) {
            for (size_t k = line_len; k < per; k++) printf("   ");
        }
        printf("  ");
        // ascii part
        for (size_t j = 0; j < line_len; j++) {
            unsigned char c = data[i + j];
            printf("%c", (c >= 32 && c <= 126) ? c : '.');
        }
        printf("\n");
    }
}

// Full hex dump with offsets and ASCII for detailed views
static void hexdump_full(const u_char *data, size_t len) {
    const size_t per = 16;
    for (size_t i = 0; i < len; i += per) {
        size_t line_len = (len - i < per) ? (len - i) : per;
        printf("%08zx  ", i);
        for (size_t j = 0; j < line_len; j++) {
            printf("%02X%s", data[i + j], (j + 1 == line_len ? "" : " "));
        }
        if (line_len < per) {
            for (size_t k = line_len; k < per; k++) printf("   ");
        }
        printf("  ");
        for (size_t j = 0; j < line_len; j++) {
            unsigned char c = data[i + j];
            printf("%c", (c >= 32 && c <= 126) ? c : '.');
        }
        printf("\n");
    }
}

// Table-style hex dump similar to common packet analyzers
static void hexdump_table(const u_char *data, size_t len) {
    printf("    0 1 2 3 4 5 6 7 8 9 A B C D E F   ASCII\n");
    const size_t per = 16;
    for (size_t i = 0; i < len; i += per) {
        size_t line_len = (len - i < per) ? (len - i) : per;
        printf("%04zx  ", i);
        for (size_t j = 0; j < line_len; j++) {
            printf("%02X%s", data[i + j], (j + 1 == line_len ? "" : " "));
        }
        if (line_len < per) {
            for (size_t k = line_len; k < per; k++) printf("   ");
        }
        printf("  ");
        for (size_t j = 0; j < line_len; j++) {
            unsigned char c = data[i + j];
            printf("%c", (c >= 32 && c <= 126) ? c : '.');
        }
        printf("\n");
    }
}

// Core decode/print routine reused by live and inspection paths
static void decode_and_print(const struct pcap_pkthdr *h, const u_char *bytes, int dlt) {
    g_packet_id++;
    // Timestamp as seconds.microseconds
    printf("-----------------------------------------\n");
    printf("Packet #%llu | Timestamp: %ld.%06ld | Length: %u bytes\n",
           (unsigned long long)g_packet_id,
           (long)h->ts.tv_sec, (long)h->ts.tv_usec,
           h->caplen);

    // Determine datalink
    if (dlt != DLT_EN10MB) {
        printf("L2: Non-Ethernet link type (DLT=%d). Skipping deep decode.\n", dlt);
        // Still show a small peek to be helpful
        size_t n = h->caplen < 16 ? h->caplen : 16;
        printf("Data (first %zu bytes): ", n);
        for (size_t i = 0; i < n; i++) {
            printf("%02X%s", bytes[i], (i + 1 == n ? "" : " "));
        }
        printf("\n");
        fflush(stdout);
        return;
    }

    const u_char *p = bytes;
    bpf_u_int32 caplen = h->caplen;
    if (caplen < sizeof(struct ether_header)) {
        printf("[C-Shark] Truncated Ethernet frame.\n");
        return;
    }
    const struct ether_header *eth = (const struct ether_header *)p;
    char srcmac[32], dstmac[32];
    mac_to_str(eth->ether_shost, srcmac, sizeof(srcmac));
    mac_to_str(eth->ether_dhost, dstmac, sizeof(dstmac));

    uint16_t eth_type = ntohs(eth->ether_type);
    size_t l2_len = sizeof(struct ether_header);
    // Handle single VLAN tag (0x8100)
    if (eth_type == 0x8100 && caplen >= l2_len + 4) {
        // Next 2 bytes after VLAN tag: actual EtherType
        eth_type = ntohs(*(uint16_t *)(p + l2_len + 2));
        l2_len += 4;
    }

    const char *etype_name = "Unknown";
    if (eth_type == ETHERTYPE_IP) etype_name = "IPv4";
    else if (eth_type == ETHERTYPE_IPV6) etype_name = "IPv6";
    else if (eth_type == ETHERTYPE_ARP) etype_name = "ARP";

    printf("L2 (Ethernet): Dst MAC: %s | Src MAC: %s |\n", dstmac, srcmac);
    printf("EtherType: %s (0x%04X)\n", etype_name, eth_type);

    const u_char *l3 = p + l2_len;
    size_t l3_len = (caplen > l2_len) ? (caplen - l2_len) : 0;

    // L3 decode
    const u_char *l4 = NULL;
    size_t l4_len = 0;
    uint8_t l4_proto = 0;

    if (eth_type == ETHERTYPE_IP && l3_len >= sizeof(struct ip)) {
        const struct ip *iph = (const struct ip *)l3;
        int ihl = iph->ip_hl * 4;
        if ((int)l3_len < ihl || ihl < (int)sizeof(struct ip)) {
            printf("[C-Shark] Truncated IPv4 header.\n");
            return;
        }
        char srcip[INET_ADDRSTRLEN], dstip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &iph->ip_src, srcip, sizeof(srcip));
        inet_ntop(AF_INET, &iph->ip_dst, dstip, sizeof(dstip));

        uint16_t totlen = ntohs(iph->ip_len);
        uint16_t id = ntohs(iph->ip_id);
        uint16_t off = ntohs(iph->ip_off);
        int df = (off & IP_DF) ? 1 : 0;
        int mf = (off & IP_MF) ? 1 : 0;
        uint16_t frag_off = (off & IP_OFFMASK) * 8; // in bytes
        l4_proto = iph->ip_p;

        printf("L3 (IPv4): Src IP: %s | Dst IP: %s | Protocol: %s (%u) |\n",
               srcip, dstip, proto_name_from_ip(l4_proto), (unsigned)l4_proto);
        printf("TTL: %u\n", (unsigned)iph->ip_ttl);
        printf("ID: 0x%04X | Total Length: %u | Header Length: %d bytes\n",
               id, totlen, ihl);
        printf("Flags: [%s%s%s] | Frag Offset: %u bytes\n",
               df ? "DF" : "",
               (df && mf) ? "," : "",
               mf ? "MF" : "",
               (unsigned)frag_off);

        l4 = l3 + ihl;
        l4_len = (l3_len > (size_t)ihl) ? (l3_len - (size_t)ihl) : 0;
    } else if (eth_type == ETHERTYPE_IPV6 && l3_len >= sizeof(struct ip6_hdr)) {
        const struct ip6_hdr *ip6 = (const struct ip6_hdr *)l3;
        char srcip[INET6_ADDRSTRLEN], dstip[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &ip6->ip6_src, srcip, sizeof(srcip));
        inet_ntop(AF_INET6, &ip6->ip6_dst, dstip, sizeof(dstip));

        uint32_t vtf = ntohl(ip6->ip6_flow);
        unsigned version = (vtf >> 28) & 0xF; (void)version;
        unsigned tclass = (vtf >> 20) & 0xFF;
        unsigned flow = vtf & 0xFFFFF;
        uint16_t payload_len = ntohs(ip6->ip6_plen);
        l4_proto = ip6->ip6_nxt;

        printf("L3 (IPv6): Src IP: %s | Dst IP: %s | Next Header: %s (%u) | Hop Limit: %u\n",
               srcip, dstip, proto_name_from_ip(l4_proto), (unsigned)l4_proto, (unsigned)ip6->ip6_hlim);
        printf("Traffic Class: %u | Flow Label: 0x%05X | Payload Length: %u\n",
               tclass, flow, payload_len);

        l4 = l3 + sizeof(struct ip6_hdr);
        l4_len = (l3_len > sizeof(struct ip6_hdr)) ? (l3_len - sizeof(struct ip6_hdr)) : 0;
    } else if (eth_type == ETHERTYPE_ARP && l3_len >= 8) {
        // Minimal ARP decode based on RFC 826 layout
        const u_char *arp = l3;
        uint16_t hrd = ntohs(*(const uint16_t *)(arp + 0));
        uint16_t pro = ntohs(*(const uint16_t *)(arp + 2));
        uint8_t  hln = *(const uint8_t *)(arp + 4);
        uint8_t  pln = *(const uint8_t *)(arp + 5);
        uint16_t op  = ntohs(*(const uint16_t *)(arp + 6));

        const char *opname = (op == 1) ? "Request" : (op == 2) ? "Reply" : "Other";
        printf("\nL3 (ARP): Operation: %s (%u)", opname, (unsigned)op);

        size_t needed = 8 + hln + pln + hln + pln;
        if (l3_len >= needed && hln <= 20 && pln <= 16) {
            const u_char *sha = arp + 8;
            const u_char *spa = sha + hln;
            const u_char *tha = spa + pln;
            const u_char *tpa = tha + hln;
            char smac[32], tmac[32], sip[64], tip[64];
            if (hln == 6) mac_to_str(sha, smac, sizeof(smac)); else snprintf(smac, sizeof(smac), "<len=%u>", hln);
            if (hln == 6) mac_to_str(tha, tmac, sizeof(tmac)); else snprintf(tmac, sizeof(tmac), "<len=%u>", hln);
            if (pln == 4) inet_ntop(AF_INET, spa, sip, sizeof(sip)); else snprintf(sip, sizeof(sip), "<len=%u>", pln);
            if (pln == 4) inet_ntop(AF_INET, tpa, tip, sizeof(tip)); else snprintf(tip, sizeof(tip), "<len=%u>", pln);
            printf(" | Sender IP: %s | Target IP: %s\n", sip, tip);
            printf("Sender MAC: %s | Target MAC: %s\n", smac, tmac);
        } else {
            printf("\n");
        }
        printf("HW Type: %u | Proto Type: 0x%04X | HW Len: %u | Proto Len: %u\n",
               (unsigned)hrd, pro, (unsigned)hln, (unsigned)pln);
        // No L4 for ARP
        fflush(stdout);
        return;
    } else {
        // Unknown L3
        fflush(stdout);
        return;
    }

    // L4 decoding (TCP/UDP)
    if (l4 && l4_len >= 8 && (l4_proto == 6 || l4_proto == 17)) {
        if (l4_proto == 6 && l4_len >= 20) {
            // Parse TCP fields portably from bytes
            uint16_t sport = ntohs(*(const uint16_t *)(l4 + 0));
            uint16_t dport = ntohs(*(const uint16_t *)(l4 + 2));
            uint32_t seq = ntohl(*(const uint32_t *)(l4 + 4));
            uint32_t ack = ntohl(*(const uint32_t *)(l4 + 8));
            uint8_t off_flags = *(const uint8_t *)(l4 + 12);
            unsigned doff = ((off_flags >> 4) & 0xF) * 4;
            uint8_t flags = *(const uint8_t *)(l4 + 13);
            uint16_t window = ntohs(*(const uint16_t *)(l4 + 14));
            uint16_t check = ntohs(*(const uint16_t *)(l4 + 16));

            const char *sname = service_name_from_port(sport);
            const char *dname = service_name_from_port(dport);
            printf("L4 (TCP): Src Port: %u%s%s%s | Dst Port: %u%s%s%s | Seq: %u | Ack: %u | Flags: [",
                   sport, sname?" (":"", sname?sname:"", sname?")":"",
                   dport, dname?" (":"", dname?dname:"", dname?")":"",
                   seq, ack);

            int first = 1;
            struct { uint8_t bit; const char *name; } f[] = {
                {0x02, "SYN"}, {0x10, "ACK"}, {0x01, "FIN"}, {0x04, "RST"},
                {0x08, "PSH"}, {0x20, "URG"}, {0x40, "ECE"}, {0x80, "CWR"}
            };
            for (size_t i = 0; i < sizeof(f)/sizeof(f[0]); i++) {
                if (flags & f[i].bit) {
                    printf("%s%s", first?"":" ,", f[i].name);
                    first = 0;
                }
            }
            printf("]\n");
            printf("Window: %u | Checksum: 0x%04X | Header Length: %u bytes\n",
                   (unsigned)window, (unsigned)check, doff);

            const u_char *l7 = l4 + doff;
            size_t l7_len = (l4_len > doff) ? (l4_len - doff) : 0;

            // L7 identification and dump (first 64 bytes)
            const char *app = dname ? dname : sname;
            unsigned app_port = dname ? dport : sport;
            printf("L7 (Payload): Identified as %s%s%u - %zu bytes\n",
                   app?app:"Unknown", app?" on port ":"", app?app_port:0, l7_len);
            if (l7_len > 0) {
                printf("Data (first %zu bytes):\n", l7_len < 64 ? l7_len : (size_t)64);
                hexdump_ascii(l7, l7_len, 64);
            }
        } else if (l4_proto == 17 && l4_len >= sizeof(struct udphdr)) {
            const struct udphdr *uh = (const struct udphdr *)l4;
            uint16_t sport = ntohs(uh->source);
            uint16_t dport = ntohs(uh->dest);
            uint16_t ulen = ntohs(uh->len);
            const char *sname = service_name_from_port(sport);
            const char *dname = service_name_from_port(dport);
            printf("L4 (UDP): Src Port: %u%s%s%s | Dst Port: %u%s%s%s | Length: %u | Checksum: 0x%04X\n",
                   sport, sname?" (":"", sname?sname:"", sname?")":"",
                   dport, dname?" (":"", dname?dname:"", dname?")":"",
                   (unsigned)ulen, (unsigned)ntohs(uh->check));

            const u_char *l7 = l4 + sizeof(struct udphdr);
            size_t l7_len = (l4_len > sizeof(struct udphdr)) ? (l4_len - sizeof(struct udphdr)) : 0;

         const char *app = dname ? dname : sname;
         unsigned app_port = dname ? dport : sport;
         printf("L7 (Payload): Identified as %s%s%u - %zu bytes\n",
             app?app:"Unknown", app?" on port ":"", app?app_port:0, l7_len);
            if (l7_len > 0) {
                printf("Data (first %zu bytes):\n", l7_len < 64 ? l7_len : (size_t)64);
                hexdump_ascii(l7, l7_len, 64);
            }
        }
    }
    fflush(stdout);
}

static void packet_handler(u_char *user, const struct pcap_pkthdr *h, const u_char *bytes) {
    int dlt = *(int *)user; // provided by the caller
    decode_and_print(h, bytes, dlt);
    // Save packet for inspection
    store_packet(h, bytes);
}

// Detailed inspection of a single stored packet by index
static void inspect_packet_detail(size_t idx) {
    if (idx >= g_packet_count_stored) return;
    const StoredPacket *sp = &g_packets[idx];
    const u_char *bytes = sp->data;
    bpf_u_int32 caplen = sp->caplen;
    int dlt = g_last_session_dlt;

    // Header banner
    printf("\n============================================================\n");
    printf("C-SHARK DETAILED PACKET ANALYSIS\n");
    printf("============================================================\n");

    // Packet summary
    char tmbuf[64];
    struct tm tm; memset(&tm, 0, sizeof(tm));
    localtime_r(&sp->ts.tv_sec, &tm);
    strftime(tmbuf, sizeof(tmbuf), "%H:%M:%S", &tm);
    printf("\n[ Packet Summary ]\n");
    printf("Packet ID:     #%zu\n", idx + 1);
    printf("Timestamp:     %s.%06ld\n", tmbuf, (long)sp->ts.tv_usec);
    printf("Frame Length:  %u bytes\n", (unsigned)sp->len);
    printf("Captured:      %u bytes\n", (unsigned)caplen);

    if (caplen == 0 || !bytes) {
        printf("[C-Shark] Empty or failed capture for this packet.\n");
        return;
    }

    if (dlt != DLT_EN10MB) {
        printf("\n[ Complete Frame Hex Dump ]\n");
        hexdump_table(bytes, caplen);
        printf("\n[ Layer-by-Layer Analysis ]\n");
        printf("L2: Non-Ethernet link type (DLT=%d). No further decode.\n", dlt);
        return;
    }

    const u_char *p = bytes;
    size_t remain = caplen;
    if (remain < sizeof(struct ether_header)) {
        printf("[C-Shark] Truncated Ethernet header. Full frame hex dump:\n");
        hexdump_full(bytes, caplen);
        return;
    }
    // L2 Ethernet (handle single VLAN)
    const struct ether_header *eth = (const struct ether_header *)p;
    uint16_t eth_type = ntohs(eth->ether_type);
    size_t l2_len = sizeof(struct ether_header);
    printf("\n[ Complete Frame Hex Dump ]\n");
    hexdump_table(bytes, caplen);

    printf("\n[ Layer-by-Layer Analysis ]\n");
    printf("\n• ETHERNET II FRAME (Layer 2)\n");
    char smac[32], dmac[32];
    mac_to_str(eth->ether_shost, smac, sizeof(smac));
    mac_to_str(eth->ether_dhost, dmac, sizeof(dmac));
    printf("Destination MAC: %s  (Bytes 0-5)\n", dmac);
    printf("Source MAC:      %s  (Bytes 6-11)\n", smac);
    printf("EtherType:       0x%04X  (Bytes 12-13)\n", eth_type);

    if (eth_type == 0x8100 && remain >= l2_len + 4) {
        // VLAN tag present
        const u_char *vlan = p + l2_len;
        uint16_t tci = ntohs(*(const uint16_t *)(vlan + 0));
        uint16_t real_type = ntohs(*(const uint16_t *)(vlan + 2));
        printf("\n↳ 802.1Q VLAN tag (Bytes %zu-%zu)\n", l2_len, l2_len + 3);
        printf("VLAN TCI: 0x%04X (PRI=%u, CFI=%u, VID=%u) | Encapsulated EtherType: 0x%04X\n",
               tci, (tci >> 13) & 0x7, (tci >> 12) & 0x1, tci & 0x0FFF, real_type);
        eth_type = real_type;
        l2_len += 4;
    }

    // Move to L3
    const u_char *l3 = p + l2_len;
    size_t l3_len = (remain > l2_len) ? (remain - l2_len) : 0;

    // L3 and L4 variables
    const u_char *l4 = NULL;
    size_t l4_len = 0;
    uint8_t l4_proto = 0;

    if (eth_type == ETHERTYPE_IP && l3_len >= sizeof(struct ip)) {
        const struct ip *iph = (const struct ip *)l3;
        int ihl = iph->ip_hl * 4;
        if ((int)l3_len < ihl || ihl < (int)sizeof(struct ip)) {
            printf("\n• IPv4 HEADER (Layer 3 - truncated)\n");
            printf("[C-Shark] Truncated IPv4 header.\n");
            return;
        }
            printf("\n• IPv4 HEADER (Layer 3)\n");
        char srcip[INET_ADDRSTRLEN], dstip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &iph->ip_src, srcip, sizeof(srcip));
        inet_ntop(AF_INET, &iph->ip_dst, dstip, sizeof(dstip));
        uint16_t totlen = ntohs(iph->ip_len);
        uint16_t id = ntohs(iph->ip_id);
        uint16_t off = ntohs(iph->ip_off);
        int df = (off & IP_DF) ? 1 : 0;
        int mf = (off & IP_MF) ? 1 : 0;
        uint16_t frag_off = (off & IP_OFFMASK) * 8;
        l4_proto = iph->ip_p;
        unsigned dscp = (iph->ip_tos >> 2) & 0x3F;
        unsigned ecn = iph->ip_tos & 0x3;
     printf("Version:        %u  (upper 4 bits of byte %zu)\n", (unsigned)iph->ip_v, l2_len + 0UL);
     printf("Header Length:  %u bytes (lower 4 bits of byte %zu)\n", (unsigned)iph->ip_hl * 4, l2_len + 0UL);
     printf("ToS/DS Field:   0x%02X  (byte %zu)  |  DSCP: %u, ECN: %u\n", (unsigned)iph->ip_tos, l2_len + 1UL, dscp, ecn);
     printf("Total Length:   %u  (bytes %zu-%zu)\n", (unsigned)totlen, l2_len + 2UL, l2_len + 3UL);
     printf("Identification: 0x%04X  (bytes %zu-%zu)\n", id, l2_len + 4UL, l2_len + 5UL);
     printf("Flags/FragOff:  0x%04X  (bytes %zu-%zu)  | Flags: [DF:%d MF:%d] | Frag Offset: %u\n",
         off, l2_len + 6UL, l2_len + 7UL, df, mf, (unsigned)frag_off);
     printf("TTL:            %u  (byte %zu)\n", (unsigned)iph->ip_ttl, l2_len + 8UL);
     printf("Protocol:       %s (%u)  (byte %zu)\n", proto_name_from_ip(l4_proto), (unsigned)l4_proto, l2_len + 9UL);
     printf("Header Cksum:   0x%04X  (bytes %zu-%zu)\n", (unsigned)ntohs(iph->ip_sum), l2_len + 10UL, l2_len + 11UL);
     printf("Source IP:      %s  (bytes %zu-%zu)\n", srcip, l2_len + 12UL, l2_len + 15UL);
     printf("Destination IP: %s  (bytes %zu-%zu)\n", dstip, l2_len + 16UL, l2_len + 19UL);

        l4 = l3 + ihl;
        l4_len = (l3_len > (size_t)ihl) ? (l3_len - (size_t)ihl) : 0;
    } else if (eth_type == ETHERTYPE_IPV6 && l3_len >= sizeof(struct ip6_hdr)) {
        const struct ip6_hdr *ip6 = (const struct ip6_hdr *)l3;
    printf("\n• IPv6 HEADER (Layer 3)\n");
        char srcip[INET6_ADDRSTRLEN], dstip[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &ip6->ip6_src, srcip, sizeof(srcip));
        inet_ntop(AF_INET6, &ip6->ip6_dst, dstip, sizeof(dstip));
        uint32_t vtf = ntohl(ip6->ip6_flow);
        unsigned version = (vtf >> 28) & 0xF;
        unsigned tclass = (vtf >> 20) & 0xFF;
        unsigned flow = vtf & 0xFFFFF;
        uint16_t payload_len = ntohs(ip6->ip6_plen);
        l4_proto = ip6->ip6_nxt;
     size_t base = l2_len;
     printf("Version:        %u  (upper 4 bits of byte %zu)\n", version, base + 0UL);
     printf("Traffic Class:  %u  | Flow Label: 0x%05X  (bytes %zu-%zu)\n", tclass, flow, base + 0UL, base + 3UL);
     printf("Payload Length: %u  (bytes %zu-%zu)\n", (unsigned)payload_len, base + 4UL, base + 5UL);
     printf("Next Header:    %s (%u)  (byte %zu)\n", proto_name_from_ip(l4_proto), (unsigned)l4_proto, base + 6UL);
     printf("Hop Limit:      %u  (byte %zu)\n", (unsigned)ip6->ip6_hlim, base + 7UL);
     printf("Source IP:      %s  (bytes %zu-%zu)\n", srcip, base + 8UL, base + 23UL);
     printf("Destination IP: %s  (bytes %zu-%zu)\n", dstip, base + 24UL, base + 39UL);

        l4 = l3 + sizeof(struct ip6_hdr);
        l4_len = (l3_len > sizeof(struct ip6_hdr)) ? (l3_len - sizeof(struct ip6_hdr)) : 0;
    } else if (eth_type == ETHERTYPE_ARP && l3_len >= 8) {
        const u_char *arp = l3;
        uint16_t hrd = ntohs(*(const uint16_t *)(arp + 0));
        uint16_t pro = ntohs(*(const uint16_t *)(arp + 2));
        uint8_t  hln = *(const uint8_t *)(arp + 4);
        uint8_t  pln = *(const uint8_t *)(arp + 5);
        uint16_t op  = ntohs(*(const uint16_t *)(arp + 6));
        size_t needed = 8 + hln + pln + hln + pln;
        size_t hdr_len = (l3_len >= needed) ? needed : l3_len;
        printf("\n• ARP (Layer 3)\n");
        if (hdr_len > 0) {
            printf("ARP header: %zu bytes\n", hdr_len);
            hexdump_table(l3, hdr_len);
        }
        const char *opname = (op == 1) ? "Request" : (op == 2) ? "Reply" : "Other";
        printf("Operation: %s (%u) | HW Type: %u | Proto Type: 0x%04X | HW Len: %u | Proto Len: %u\n",
               opname, (unsigned)op, (unsigned)hrd, (unsigned)pro, (unsigned)hln, (unsigned)pln);
        if (l3_len >= needed && hln <= 20 && pln <= 16) {
            const u_char *sha = arp + 8;
            const u_char *spa = sha + hln;
            const u_char *tha = spa + pln;
            const u_char *tpa = tha + hln;
            char smac[32], tmac[32], sip[64], tip[64];
            if (hln == 6) mac_to_str(sha, smac, sizeof(smac)); else snprintf(smac, sizeof(smac), "<len=%u>", hln);
            if (hln == 6) mac_to_str(tha, tmac, sizeof(tmac)); else snprintf(tmac, sizeof(tmac), "<len=%u>", hln);
            if (pln == 4) inet_ntop(AF_INET, spa, sip, sizeof(sip)); else snprintf(sip, sizeof(sip), "<len=%u>", pln);
            if (pln == 4) inet_ntop(AF_INET, tpa, tip, sizeof(tip)); else snprintf(tip, sizeof(tip), "<len=%u>", pln);
            printf("Sender IP: %s | Target IP: %s | Sender MAC: %s | Target MAC: %s\n", sip, tip, smac, tmac);
        }
        // No L4 for ARP; payload is none.
        printf("\n• COMPLETE FRAME HEX DUMP (%u bytes)\n", (unsigned)caplen);
        hexdump_table(bytes, caplen);
        return;
    } else {
        printf("\n• Layer 3: Unknown or unsupported EtherType 0x%04X\n", eth_type);
        printf("\n• COMPLETE FRAME HEX DUMP (%u bytes)\n", (unsigned)caplen);
        hexdump_table(bytes, caplen);
        return;
    }

    // L4 Parsing
    if (l4 && l4_len >= 8 && (l4_proto == 6 || l4_proto == 17)) {
        if (l4_proto == 6 && l4_len >= 20) {
            uint8_t off_flags = *(const uint8_t *)(l4 + 12);
            unsigned doff = ((off_flags >> 4) & 0xF) * 4;
            if (l4_len < doff) doff = l4_len; // safety
            printf("\n• TCP HEADER (Layer 4)\n");
            uint16_t sport = ntohs(*(const uint16_t *)(l4 + 0));
            uint16_t dport = ntohs(*(const uint16_t *)(l4 + 2));
            uint32_t seq = ntohl(*(const uint32_t *)(l4 + 4));
            uint32_t ack = ntohl(*(const uint32_t *)(l4 + 8));
            uint8_t flags = *(const uint8_t *)(l4 + 13);
            uint16_t window = ntohs(*(const uint16_t *)(l4 + 14));
            uint16_t check = ntohs(*(const uint16_t *)(l4 + 16));
            uint16_t urgp = (l4_len >= 18) ? ntohs(*(const uint16_t *)(l4 + 18)) : 0;
            const char *sname = service_name_from_port(sport);
            const char *dname = service_name_from_port(dport);
            size_t abs_l4 = (size_t)(l3 - bytes) + (size_t)(l4 - l3);
            printf("Source Port:      %u%s%s%s  (bytes %zu-%zu)\n",
                   sport, sname?" (":"", sname?sname:"", sname?")":"", abs_l4 + 0, abs_l4 + 1);
            printf("Destination Port: %u%s%s%s  (bytes %zu-%zu)\n",
                   dport, dname?" (":"", dname?dname:"", dname?")":"", abs_l4 + 2, abs_l4 + 3);
            printf("Sequence Number:  %u  (bytes %zu-%zu)\n", seq, abs_l4 + 4, abs_l4 + 7);
            printf("Acknowledgment:   %u  (bytes %zu-%zu)\n", ack, abs_l4 + 8, abs_l4 + 11);
            printf("Header Length:    %u bytes  (upper 4 bits of byte %zu)\n", doff, abs_l4 + 12);
            printf("Flags:            [SYN:%d ACK:%d FIN:%d RST:%d PSH:%d URG:%d ECE:%d CWR:%d]  (byte %zu)\n",
                   !!(flags & 0x02), !!(flags & 0x10), !!(flags & 0x01), !!(flags & 0x04), !!(flags & 0x08), !!(flags & 0x20), !!(flags & 0x40), !!(flags & 0x80), abs_l4 + 13);
            printf("Window Size:      %u  (bytes %zu-%zu)\n", (unsigned)window, abs_l4 + 14, abs_l4 + 15);
            printf("Checksum:         0x%04X  (bytes %zu-%zu)\n", (unsigned)check, abs_l4 + 16, abs_l4 + 17);
            printf("Urgent Pointer:   %u  (bytes %zu-%zu)\n", (unsigned)urgp, abs_l4 + 18, abs_l4 + 19);

            const u_char *l7 = l4 + doff;
            size_t l7_len = (l4_len > doff) ? (l4_len - doff) : 0;
            size_t opt_len = (doff >= 20) ? (doff - 20) : 0;
            if (opt_len > 0) {
                printf("TCP Options:      %zu bytes (bytes %zu-%zu)\n", opt_len, abs_l4 + 20, abs_l4 + doff - 1);
            }
            printf("\n• APPLICATION DATA (Layer 5-7)\n");
            const char *app = dname ? dname : sname;
            unsigned app_port = dname ? dport : sport;
            printf("Payload Length:  %zu bytes (bytes %zu-%zu)\n", l7_len, abs_l4 + doff, abs_l4 + doff + (l7_len ? l7_len - 1 : 0));
            printf("Protocol:        %s%s%u\n", app?app:"Unknown/Custom", app?" (Port ":" (Port ", app?app_port:0);
            if (l7_len > 0) {
                size_t first = l7_len < 64 ? l7_len : 64;
                printf("\nFirst %zu bytes of payload:\n", first);
                hexdump_table(l7, first);
                if (l7_len > first) printf("\n... and %zu more bytes\n", l7_len - first);
            }
        } else if (l4_proto == 17 && l4_len >= sizeof(struct udphdr)) {
            printf("\n• UDP HEADER (Layer 4)\n");
            const struct udphdr *uh = (const struct udphdr *)l4;
            uint16_t sport = ntohs(uh->source);
            uint16_t dport = ntohs(uh->dest);
            uint16_t ulen = ntohs(uh->len);
            const char *sname = service_name_from_port(sport);
            const char *dname = service_name_from_port(dport);
            size_t abs_l4 = (size_t)(l3 - bytes) + (size_t)(l4 - l3);
            printf("Source Port:      %u%s%s%s  (bytes %zu-%zu)\n",
                   sport, sname?" (":"", sname?sname:"", sname?")":"", abs_l4 + 0, abs_l4 + 1);
            printf("Destination Port: %u%s%s%s  (bytes %zu-%zu)\n",
                   dport, dname?" (":"", dname?dname:"", dname?")":"", abs_l4 + 2, abs_l4 + 3);
            printf("Length:           %u  (bytes %zu-%zu)\n", (unsigned)ulen, abs_l4 + 4, abs_l4 + 5);
            printf("Checksum:         0x%04X  (bytes %zu-%zu)\n", (unsigned)ntohs(uh->check), abs_l4 + 6, abs_l4 + 7);
            const u_char *l7 = l4 + sizeof(struct udphdr);
            size_t l7_len = (l4_len > sizeof(struct udphdr)) ? (l4_len - sizeof(struct udphdr)) : 0;
            printf("\n• APPLICATION DATA (Layer 5-7)\n");
            const char *app = dname ? dname : sname;
            unsigned app_port = dname ? dport : sport;
            printf("Payload Length:  %zu bytes (bytes %zu-%zu)\n", l7_len, abs_l4 + sizeof(struct udphdr), abs_l4 + sizeof(struct udphdr) + (l7_len ? l7_len - 1 : 0));
            printf("Protocol:        %s%s%u\n", app?app:"Unknown/Custom", app?" (Port ":" (Port ", app?app_port:0);
            if (l7_len > 0) {
                size_t first = l7_len < 64 ? l7_len : 64;
                printf("\nFirst %zu bytes of payload:\n", first);
                hexdump_table(l7, first);
                if (l7_len > first) printf("\n... and %zu more bytes\n", l7_len - first);
            }
        }
    }

    printf("\nEND OF PACKET ANALYSIS\n");
}

static void start_sniff_all(const char *ifname) {
    char errbuf[PCAP_ERRBUF_SIZE];
    errbuf[0] = '\0';

    // Before starting, clear previous session storage
    reset_session_storage();

    // Open device for sniffing
    g_pcap_handle = pcap_open_live(ifname, BUFSIZ, 1 /*promisc*/, 1000 /*ms*/, errbuf);
    if (!g_pcap_handle) {
        fprintf(stderr, "[C-Shark] Error: cannot open interface '%s': %s\n", ifname, errbuf);
        fprintf(stderr, "[C-Shark] Try running with sudo and ensure libpcap permissions are sufficient.\n");
        return;
    }

    // Install SIGINT handler
    struct sigaction sa_int; memset(&sa_int, 0, sizeof(sa_int));
    sa_int.sa_handler = on_sigint;
    sigemptyset(&sa_int.sa_mask);
    sa_int.sa_flags = 0;
    struct sigaction old_sa_int; memset(&old_sa_int, 0, sizeof(old_sa_int));
    sigaction(SIGINT, &sa_int, &old_sa_int);

    // Spawn stdin monitor to catch Ctrl+D during sniffing
    pthread_t mon_thread;
    int mon_started = 0;
    g_monitor_stop = 0;
    if (pthread_create(&mon_thread, NULL, stdin_monitor_thread, NULL) == 0) {
        mon_started = 1;
    }

    // Remember datalink for this session
    g_last_session_dlt = pcap_datalink(g_pcap_handle);

    g_stop_capture = 0;
    g_packet_id = 0;

    printf("\n[C-Shark] Sniffing on '%s' (all packets).\n", ifname);
    printf("[C-Shark] Controls: Press Ctrl+C to stop and return to menu. Press Ctrl+D to exit program.\n\n");
    fflush(stdout);

    int rc = pcap_loop(g_pcap_handle, -1, packet_handler, (u_char *)&g_last_session_dlt);

    // Cleanup monitor thread
    if (mon_started) {
        g_monitor_stop = 1;
        pthread_join(mon_thread, NULL);
    }

    if (rc == -1) {
        fprintf(stderr, "[C-Shark] Error during capture: %s\n", pcap_geterr(g_pcap_handle));
    } else if (rc == -2) {
        // Break loop called; either Ctrl+C or Ctrl+D
        if (g_exit_program) {
            printf("\n[C-Shark] Ctrl+D detected. Exiting...\n");
        } else {
            printf("\n[C-Shark] Capture stopped. Returning to menu.\n");
        }
    }

    // Restore SIGINT handler
    sigaction(SIGINT, &old_sa_int, NULL);

    pcap_close(g_pcap_handle);
    g_pcap_handle = NULL;
}

static void list_interfaces(pcap_if_t **alldevs_out, int *count_out) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_if_t *alldevs = NULL;
    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        fprintf(stderr, "[C-Shark] Error finding devices: %s\n", errbuf);
        *alldevs_out = NULL;
        *count_out = 0;
        return;
    }
    int count = 0;
    for (pcap_if_t *d = alldevs; d != NULL; d = d->next) count++;

    printf("%s\n", APP_TITLE);
    printf("==============================================\n");
    printf("[C-Shark] Searching for available interfaces... Found!\n\n");

    int idx = 1;
    for (pcap_if_t *d = alldevs; d != NULL; d = d->next, idx++) {
        const char *name = d->name ? d->name : "<unknown>";
        const char *desc = d->description ? d->description : "";
        if (desc && desc[0] != '\0')
            printf("%d. %s (%s)\n", idx, name, desc);
        else
            printf("%d. %s\n", idx, name);
    }
    printf("\n");

    *alldevs_out = alldevs;
    *count_out = count;
}

static int prompt_for_index(int min, int max, const char *prompt) {
    while (!g_exit_program) {
        char msg[128];
        snprintf(msg, sizeof(msg), "%s (%d-%d): ", prompt, min, max);
        char *line = read_line(msg);
        if (!line) {
            // Ctrl+D
            return -1;
        }
        // Allow simple 'q' to exit as well
        if (strcmp(line, "q") == 0 || strcmp(line, "Q") == 0) {
            free(line);
            return -1;
        }
        // Trim leading spaces
        char *p = line;
        while (*p && isspace((unsigned char)*p)) p++;
        if (*p == '\0') {
            free(line);
            printf("[C-Shark] Invalid selection. Please try again.\n");
            continue;
        }
        char *end = NULL;
        long val = strtol(p, &end, 10);
        free(line);
        // Accept if we parsed at least one digit and value is in range,
        // regardless of trailing junk (be forgiving for inputs like "1." or "1)\n").
        if (end != p && val >= min && val <= max) {
            return (int)val;
        }
        printf("[C-Shark] Invalid selection. Please try again.\n");
    }
    return -1;
}

static void start_sniff_filtered(const char *ifname);

static void show_main_menu(const char *ifname) {
    while (!g_exit_program) {
        printf("\n[C-Shark] Interface '%s' selected. What's next?\n\n", ifname);
        printf("1. Start Sniffing (All Packets)\n");
        printf("2. Start Sniffing (With Filters)\n");
        printf("3. Inspect Last Session\n");
        printf("4. Exit C-Shark\n\n");

        int choice = prompt_for_index(1, 4, "Select an option");
        if (choice < 0 || g_exit_program) {
            return; // Ctrl+D or exit requested
        }
        switch (choice) {
            case 1:
                start_sniff_all(ifname);
                if (g_exit_program) return;
                break;
            case 2:
                start_sniff_filtered(ifname);
                if (g_exit_program) return;
                break;
            case 3:
                inspect_last_session();
                break;
            case 4:
                return;
            default:
                break;
        }
    }
}
// Map protocol choice to pcap filter string
static const char *filter_expr_for_choice(int choice) {
    switch (choice) {
        case 1: return "tcp port 80";      // HTTP
        case 2: return "tcp port 443";     // HTTPS
        case 3: return "udp port 53 or tcp port 53"; // DNS
        case 4: return "arp";              // ARP
        case 5: return "tcp";              // TCP
        case 6: return "udp";              // UDP
        default: return NULL;
    }
}

static void start_sniff_filtered(const char *ifname) {
    printf("\n[C-Shark] Filtered Sniffing\n");
    printf("Select a protocol to filter:\n");
    printf("  1. HTTP\n");
    printf("  2. HTTPS\n");
    printf("  3. DNS\n");
    printf("  4. ARP\n");
    printf("  5. TCP\n");
    printf("  6. UDP\n");
    printf("  7. Cancel\n");

    int fchoice = prompt_for_index(1, 7, "Protocol");
    if (fchoice < 1 || fchoice > 7 || g_exit_program || fchoice == 7) {
        printf("[C-Shark] Filtered sniff cancelled.\n");
        return;
    }
    const char *filter_expr = filter_expr_for_choice(fchoice);
    if (!filter_expr) {
        printf("[C-Shark] Invalid filter selection.\n");
        return;
    }

    char errbuf[PCAP_ERRBUF_SIZE];
    errbuf[0] = '\0';
    // Before starting, clear previous session storage
    reset_session_storage();

    g_pcap_handle = pcap_open_live(ifname, BUFSIZ, 1, 1000, errbuf);
    if (!g_pcap_handle) {
        fprintf(stderr, "[C-Shark] Error: cannot open interface '%s': %s\n", ifname, errbuf);
        fprintf(stderr, "[C-Shark] Try running with sudo and ensure libpcap permissions are sufficient.\n");
        return;
    }

    // Compile and set filter
    struct bpf_program fp;
    if (pcap_compile(g_pcap_handle, &fp, filter_expr, 1, PCAP_NETMASK_UNKNOWN) < 0) {
        fprintf(stderr, "[C-Shark] Error compiling filter '%s': %s\n", filter_expr, pcap_geterr(g_pcap_handle));
        pcap_close(g_pcap_handle);
        g_pcap_handle = NULL;
        return;
    }
    if (pcap_setfilter(g_pcap_handle, &fp) < 0) {
        fprintf(stderr, "[C-Shark] Error setting filter: %s\n", pcap_geterr(g_pcap_handle));
        pcap_freecode(&fp);
        pcap_close(g_pcap_handle);
        g_pcap_handle = NULL;
        return;
    }
    pcap_freecode(&fp);

    // Install SIGINT handler
    struct sigaction sa_int; memset(&sa_int, 0, sizeof(sa_int));
    sa_int.sa_handler = on_sigint;
    sigemptyset(&sa_int.sa_mask);
    sa_int.sa_flags = 0;
    struct sigaction old_sa_int; memset(&old_sa_int, 0, sizeof(old_sa_int));
    sigaction(SIGINT, &sa_int, &old_sa_int);

    // Remember datalink for this session
    g_last_session_dlt = pcap_datalink(g_pcap_handle);

    pthread_t mon_thread;
    int mon_started = 0;
    g_monitor_stop = 0;
    if (pthread_create(&mon_thread, NULL, stdin_monitor_thread, NULL) == 0) {
        mon_started = 1;
    }

    g_stop_capture = 0;
    g_packet_id = 0;

    printf("\n[C-Shark] Sniffing on '%s' with filter '%s'.\n", ifname, filter_expr);
    printf("[C-Shark] Controls: Press Ctrl+C to stop and return to menu. Press Ctrl+D to exit program.\n\n");
    fflush(stdout);

    int rc = pcap_loop(g_pcap_handle, -1, packet_handler, (u_char *)&g_last_session_dlt);

    if (mon_started) {
        g_monitor_stop = 1;
        pthread_join(mon_thread, NULL);
    }

    if (rc == -1) {
        fprintf(stderr, "[C-Shark] Error during capture: %s\n", pcap_geterr(g_pcap_handle));
    } else if (rc == -2) {
        if (g_exit_program) {
            printf("\n[C-Shark] Ctrl+D detected. Exiting...\n");
        } else {
            printf("\n[C-Shark] Capture stopped. Returning to menu.\n");
        }
    }

    sigaction(SIGINT, &old_sa_int, NULL);
    pcap_close(g_pcap_handle);
    g_pcap_handle = NULL;
}

static void inspect_last_session(void) {
    printf("\n[C-Shark] Inspect Last Session\n");
    if (g_packet_count_stored == 0) {
        printf("[C-Shark] No session to inspect yet. Start a capture first.\n");
        fflush(stdout);
        char *tmp = read_line("Press Enter to return to menu...");
        if (tmp) free(tmp);
        return;
    }

    // Show a summary list
    printf("[C-Shark] %zu packet(s) captured in last session.\n", g_packet_count_stored);
    printf("ID   Timestamp           Len   L3/L4 summary\n");
    printf("-----------------------------------------------\n");
    for (size_t i = 0; i < g_packet_count_stored; i++) {
        const StoredPacket *sp = &g_packets[i];
        char l3l4[256];
        l3l4[0] = '\0';
        const u_char *bytes = sp->data;
        size_t caplen = sp->caplen;
        int dlt = g_last_session_dlt;
        if (bytes && caplen > 0) {
            if (dlt == DLT_EN10MB && caplen >= sizeof(struct ether_header)) {
                const struct ether_header *eth = (const struct ether_header *)bytes;
                uint16_t et = ntohs(eth->ether_type);
                size_t l2_len = sizeof(struct ether_header);
                if (et == 0x8100 && caplen >= l2_len + 4) {
                    et = ntohs(*(const uint16_t *)(bytes + l2_len + 2));
                    l2_len += 4;
                }
                const u_char *l3 = bytes + l2_len;
                size_t l3_len = (caplen > l2_len) ? (caplen - l2_len) : 0;
                if (et == ETHERTYPE_IP && l3_len >= sizeof(struct ip)) {
                    const struct ip *iph = (const struct ip *)l3;
                    int ihl = iph->ip_hl * 4;
                    if ((int)l3_len >= ihl && ihl >= (int)sizeof(struct ip)) {
                        char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN];
                        inet_ntop(AF_INET, &iph->ip_src, src, sizeof(src));
                        inet_ntop(AF_INET, &iph->ip_dst, dst, sizeof(dst));
                        const u_char *l4 = l3 + ihl;
                        size_t l4_len = (l3_len > (size_t)ihl) ? (l3_len - (size_t)ihl) : 0;
                        if (iph->ip_p == 6 && l4_len >= 4) {
                            uint16_t spn = ntohs(*(const uint16_t *)(l4 + 0));
                            uint16_t dpn = ntohs(*(const uint16_t *)(l4 + 2));
                            snprintf(l3l4, sizeof(l3l4), "IPv4 TCP %s:%u -> %s:%u", src, spn, dst, dpn);
                        } else if (iph->ip_p == 17 && l4_len >= 4) {
                            uint16_t spn = ntohs(*(const uint16_t *)(l4 + 0));
                            uint16_t dpn = ntohs(*(const uint16_t *)(l4 + 2));
                            snprintf(l3l4, sizeof(l3l4), "IPv4 UDP %s:%u -> %s:%u", src, spn, dst, dpn);
                        } else {
                            snprintf(l3l4, sizeof(l3l4), "IPv4 %s (%u) %s -> %s", proto_name_from_ip(iph->ip_p), (unsigned)iph->ip_p, src, dst);
                        }
                    }
                } else if (et == ETHERTYPE_IPV6 && l3_len >= sizeof(struct ip6_hdr)) {
                    const struct ip6_hdr *ip6 = (const struct ip6_hdr *)l3;
                    char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN];
                    inet_ntop(AF_INET6, &ip6->ip6_src, src, sizeof(src));
                    inet_ntop(AF_INET6, &ip6->ip6_dst, dst, sizeof(dst));
                    const u_char *l4 = l3 + sizeof(struct ip6_hdr);
                    size_t l4_len = (l3_len > sizeof(struct ip6_hdr)) ? (l3_len - sizeof(struct ip6_hdr)) : 0;
                    if (ip6->ip6_nxt == 6 && l4_len >= 4) {
                        uint16_t spn = ntohs(*(const uint16_t *)(l4 + 0));
                        uint16_t dpn = ntohs(*(const uint16_t *)(l4 + 2));
                        snprintf(l3l4, sizeof(l3l4), "IPv6 TCP [%s]:%u -> [%s]:%u", src, spn, dst, dpn);
                    } else if (ip6->ip6_nxt == 17 && l4_len >= 4) {
                        uint16_t spn = ntohs(*(const uint16_t *)(l4 + 0));
                        uint16_t dpn = ntohs(*(const uint16_t *)(l4 + 2));
                        snprintf(l3l4, sizeof(l3l4), "IPv6 UDP [%s]:%u -> [%s]:%u", src, spn, dst, dpn);
                    } else {
                        snprintf(l3l4, sizeof(l3l4), "IPv6 %s (%u) [%s] -> [%s]", proto_name_from_ip(ip6->ip6_nxt), (unsigned)ip6->ip6_nxt, src, dst);
                    }
                } else if (et == ETHERTYPE_ARP) {
                    snprintf(l3l4, sizeof(l3l4), "ARP");
                } else {
                    snprintf(l3l4, sizeof(l3l4), "EthType 0x%04X", et);
                }
            } else {
                snprintf(l3l4, sizeof(l3l4), "DLT %d (%zu bytes)", dlt, caplen);
            }
        }
        printf("%-4zu %ld.%06ld  %-5u %s\n", i + 1, (long)sp->ts.tv_sec, (long)sp->ts.tv_usec, (unsigned)caplen, l3l4);
    }

    // Selection loop
    while (!g_exit_program) {
        int choice = prompt_for_index(0, (int)g_packet_count_stored, "Enter Packet ID to inspect (0 to return)");
        if (choice <= 0 || g_exit_program) break;
        size_t idx = (size_t)(choice - 1);
        if (idx >= g_packet_count_stored) continue;
        inspect_packet_detail(idx);
        fflush(stdout);
        char *tmp = read_line("\nPress Enter to return to list (or Ctrl+D to exit)...");
        if (tmp) free(tmp);
        // Reprint header line and list to aid navigation
        printf("\nID   Timestamp           Len   L3/L4 summary\n");
        printf("-----------------------------------------------\n");
        for (size_t i = 0; i < g_packet_count_stored; i++) {
            const StoredPacket *sp = &g_packets[i];
            char l3l4[256]; l3l4[0] = '\0';
            const u_char *bytes = sp->data; size_t caplen = sp->caplen; int dlt = g_last_session_dlt;
            if (bytes && caplen > 0) {
                if (dlt == DLT_EN10MB && caplen >= sizeof(struct ether_header)) {
                    const struct ether_header *eth = (const struct ether_header *)bytes;
                    uint16_t et = ntohs(eth->ether_type);
                    size_t l2_len = sizeof(struct ether_header);
                    if (et == 0x8100 && caplen >= l2_len + 4) { et = ntohs(*(const uint16_t *)(bytes + l2_len + 2)); l2_len += 4; }
                    const u_char *l3 = bytes + l2_len; size_t l3_len = (caplen > l2_len) ? (caplen - l2_len) : 0;
                    if (et == ETHERTYPE_IP && l3_len >= sizeof(struct ip)) {
                        const struct ip *iph = (const struct ip *)l3; int ihl = iph->ip_hl * 4;
                        if ((int)l3_len >= ihl && ihl >= (int)sizeof(struct ip)) {
                            char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN]; inet_ntop(AF_INET, &iph->ip_src, src, sizeof(src)); inet_ntop(AF_INET, &iph->ip_dst, dst, sizeof(dst));
                            const u_char *l4 = l3 + ihl; size_t l4_len = (l3_len > (size_t)ihl) ? (l3_len - (size_t)ihl) : 0;
                            if (iph->ip_p == 6 && l4_len >= 4) { uint16_t spn = ntohs(*(const uint16_t *)(l4 + 0)); uint16_t dpn = ntohs(*(const uint16_t *)(l4 + 2)); snprintf(l3l4, sizeof(l3l4), "IPv4 TCP %s:%u -> %s:%u", src, spn, dst, dpn); }
                            else if (iph->ip_p == 17 && l4_len >= 4) { uint16_t spn = ntohs(*(const uint16_t *)(l4 + 0)); uint16_t dpn = ntohs(*(const uint16_t *)(l4 + 2)); snprintf(l3l4, sizeof(l3l4), "IPv4 UDP %s:%u -> %s:%u", src, spn, dst, dpn); }
                            else { snprintf(l3l4, sizeof(l3l4), "IPv4 %s (%u) %s -> %s", proto_name_from_ip(iph->ip_p), (unsigned)iph->ip_p, src, dst); }
                        }
                    } else if (et == ETHERTYPE_IPV6 && l3_len >= sizeof(struct ip6_hdr)) {
                        const struct ip6_hdr *ip6 = (const struct ip6_hdr *)l3; char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN]; inet_ntop(AF_INET6, &ip6->ip6_src, src, sizeof(src)); inet_ntop(AF_INET6, &ip6->ip6_dst, dst, sizeof(dst));
                        const u_char *l4 = l3 + sizeof(struct ip6_hdr); size_t l4_len = (l3_len > sizeof(struct ip6_hdr)) ? (l3_len - sizeof(struct ip6_hdr)) : 0;
                        if (ip6->ip6_nxt == 6 && l4_len >= 4) { uint16_t spn = ntohs(*(const uint16_t *)(l4 + 0)); uint16_t dpn = ntohs(*(const uint16_t *)(l4 + 2)); snprintf(l3l4, sizeof(l3l4), "IPv6 TCP [%s]:%u -> [%s]:%u", src, spn, dst, dpn); }
                        else if (ip6->ip6_nxt == 17 && l4_len >= 4) { uint16_t spn = ntohs(*(const uint16_t *)(l4 + 0)); uint16_t dpn = ntohs(*(const uint16_t *)(l4 + 2)); snprintf(l3l4, sizeof(l3l4), "IPv6 UDP [%s]:%u -> [%s]:%u", src, spn, dst, dpn); }
                        else { snprintf(l3l4, sizeof(l3l4), "IPv6 %s (%u) [%s] -> [%s]", proto_name_from_ip(ip6->ip6_nxt), (unsigned)ip6->ip6_nxt, src, dst); }
                    } else if (et == ETHERTYPE_ARP) { snprintf(l3l4, sizeof(l3l4), "ARP"); }
                    else { snprintf(l3l4, sizeof(l3l4), "EthType 0x%04X", et); }
                } else { snprintf(l3l4, sizeof(l3l4), "DLT %d (%zu bytes)", dlt, caplen); }
            }
            printf("%-4zu %ld.%06ld  %-5u %s\n", i + 1, (long)sp->ts.tv_sec, (long)sp->ts.tv_usec, (unsigned)caplen, l3l4);
        }
    }
}

int main(void) {
    // Ignore SIGPIPE just in case
    signal(SIGPIPE, SIG_IGN);

    pcap_if_t *alldevs = NULL;
    int count = 0;
    list_interfaces(&alldevs, &count);
    if (count <= 0 || !alldevs) {
        fprintf(stderr, "[C-Shark] No interfaces found. Exiting.\n");
        return 1;
    }

    int selection = prompt_for_index(1, count, "Select an interface to sniff");
    if (selection < 0 || g_exit_program) {
        pcap_freealldevs(alldevs);
        printf("[C-Shark] Exiting.\n");
        return 0;
    }

    // Find selected device
    const char *ifname = NULL;
    int idx = 1;
    for (pcap_if_t *d = alldevs; d != NULL; d = d->next, idx++) {
        if (idx == selection) {
            ifname = d->name;
            break;
        }
    }

    if (!ifname) {
        pcap_freealldevs(alldevs);
        fprintf(stderr, "[C-Shark] Invalid interface selection.\n");
        return 1;
    }

    // Copy interface name to avoid use-after-free after pcap_freealldevs
    char ifname_buf[256];
    snprintf(ifname_buf, sizeof(ifname_buf), "%s", ifname);

    pcap_freealldevs(alldevs);

    show_main_menu(ifname_buf);

    // Clean up any stored session before exit
    reset_session_storage();
    printf("[C-Shark] Goodbye.\n");
    return 0;
}

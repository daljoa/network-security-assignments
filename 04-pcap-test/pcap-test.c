#include <pcap.h>
#include <stdio.h>
#include <stdint.h>
#include <arpa/inet.h>

struct eth_hdr {
    uint8_t dmac[6];
    uint8_t smac[6];
    uint16_t type;
};

struct ip_hdr {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    uint8_t hl:4;
    uint8_t v:4;
#else
    uint8_t v:4;
    uint8_t hl:4;
#endif
    uint8_t tos;
    uint16_t len;
    uint16_t id;
    uint16_t frag;
    uint8_t ttl;
    uint8_t p;
    uint16_t sum;
    struct in_addr sip;
    struct in_addr dip;
};

struct tcp_hdr {
    uint16_t sport;
    uint16_t dport;
    uint32_t seq;
    uint32_t ack;
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    uint8_t x:4;
    uint8_t off:4;
#else
    uint8_t off:4;
    uint8_t x:4;
#endif
    uint8_t flags;
    uint16_t win;
    uint16_t sum;
    uint16_t urp;
};

void usage(char *prog) {
    printf("syntax: %s <interface>\n", prog);
    printf("sample: %s wlan0\n", prog);
}

void print_mac(const uint8_t *m) {
    printf("%02x:%02x:%02x:%02x:%02x:%02x",
           m[0], m[1], m[2], m[3], m[4], m[5]);
}

void print_hex(const u_char *data, int len) {
    int n = len > 20 ? 20 : len;
    for (int i = 0; i < n; i++) {
        printf("%02x ", data[i]);
    }
    printf("\n");
}

void check_packet(struct pcap_pkthdr *h, const u_char *packet) {
    if (h->caplen < sizeof(struct eth_hdr)) return;

    struct eth_hdr *eth = (struct eth_hdr *)packet;
    if (ntohs(eth->type) != 0x0800) return;

    const u_char *ip_pkt = packet + sizeof(struct eth_hdr);
    int remain = h->caplen - sizeof(struct eth_hdr);

    if (remain < (int)sizeof(struct ip_hdr)) return;

    struct ip_hdr *ip = (struct ip_hdr *)ip_pkt;
    int ip_len = ip->hl * 4;

    if (ip_len < 20) return;
    if (remain < ip_len) return;
    if (ip->p != 6) return;

    const u_char *tcp_pkt = ip_pkt + ip_len;
    remain -= ip_len;

    if (remain < (int)sizeof(struct tcp_hdr)) return;

    struct tcp_hdr *tcp = (struct tcp_hdr *)tcp_pkt;
    int tcp_len = tcp->off * 4;

    if (tcp_len < 20) return;
    if (remain < tcp_len) return;

    int total_len = ntohs(ip->len);
    if (total_len < ip_len + tcp_len) return;

    int data_len = total_len - ip_len - tcp_len;
    if (data_len < 0) return;

    int cap_data_len = remain - tcp_len;
    if (data_len > cap_data_len) data_len = cap_data_len;

    const u_char *data = tcp_pkt + tcp_len;

    char sip[INET_ADDRSTRLEN];
    char dip[INET_ADDRSTRLEN];

    inet_ntop(AF_INET, &ip->sip, sip, sizeof(sip));
    inet_ntop(AF_INET, &ip->dip, dip, sizeof(dip));

    printf("===========================================\n");
    printf("Ethernet Header\n");
    printf("src mac: ");
    print_mac(eth->smac);
    printf("\n");
    printf("dst mac: ");
    print_mac(eth->dmac);
    printf("\n");

    printf("IP Header\n");
    printf("src ip: %s\n", sip);
    printf("dst ip: %s\n", dip);

    printf("TCP Header\n");
    printf("src port: %u\n", ntohs(tcp->sport));
    printf("dst port: %u\n", ntohs(tcp->dport));

    printf("Payload\n");
    print_hex(data, data_len);
    printf("\n");
}

int main(int argc, char *argv[]) {
    if (argc != 2) {
        usage(argv[0]);
        return -1;
    }

    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *pcap = pcap_open_live(argv[1], BUFSIZ, 1, 1000, errbuf);

    if (pcap == NULL) {
        fprintf(stderr, "pcap_open_live(%s) return null - %s\n", argv[1], errbuf);
        return -1;
    }

    while (1) {
        struct pcap_pkthdr *header;
        const u_char *packet;
        int res = pcap_next_ex(pcap, &header, &packet);

        if (res == 0) continue;
        if (res == PCAP_ERROR || res == PCAP_ERROR_BREAK) break;

        check_packet(header, packet);
    }

    pcap_close(pcap);
    return 0;
}
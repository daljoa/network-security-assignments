#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <string>
#include <unordered_map>

#include <pcap.h>
#include <unistd.h>

#include "mac.h"
#include "packet.h"
#include "tls_sni.h"

void usage() {
	printf("syntax: tls-block <interface> <server name>\n");
	printf("sample: tls-block wlan0 naver.com\n");
}

int main(int argc, char* argv[]) {
	if (argc != 3) {
		usage();
		return EXIT_FAILURE;
	}

	char* dev = argv[1];
	std::string targetSni = toLowerAscii(argv[2]);

	srand(static_cast<unsigned int>(time(nullptr)));

	char errbuf[PCAP_ERRBUF_SIZE];
	pcap_t* pcap = pcap_open_live(dev, BUFSIZ, 1, 1, errbuf);
	if (pcap == nullptr) {
		fprintf(stderr, "couldn't open device %s(%s)\n", dev, errbuf);
		return EXIT_FAILURE;
	}

	struct bpf_program fp;
	if (pcap_compile(pcap, &fp, "tcp port 443", 1, PCAP_NETMASK_UNKNOWN) == 0) {
		if (pcap_setfilter(pcap, &fp) != 0) {
			fprintf(stderr, "pcap_setfilter failed: %s\n", pcap_geterr(pcap));
		}
		pcap_freecode(&fp);
	}

	Mac myMac;
	if (!getInterfaceMac(dev, myMac)) {
		pcap_close(pcap);
		return EXIT_FAILURE;
	}

	int rawSock = -1;
	if (!openRawSocket(rawSock)) {
		pcap_close(pcap);
		return EXIT_FAILURE;
	}

	printf("interface: %s\n", dev);
	printf("mac      : %s\n", std::string(myMac).c_str());
	printf("sni      : %s\n", targetSni.c_str());

	FlowTable flows;

	while (true) {
		struct pcap_pkthdr* header;
		const u_char* packet;
		int res = pcap_next_ex(pcap, &header, &packet);

		if (res == 0) continue;
		if (res == PCAP_ERROR || res == PCAP_ERROR_BREAK) {
			fprintf(stderr, "pcap_next_ex error: %s\n", pcap_geterr(pcap));
			break;
		}

		ParsedPacket parsed;
		if (!parsePacket(packet, header->caplen, parsed)) continue;

		std::string matchedSni;
		if (!matchesTargetSni(flows, parsed, targetSni, matchedSni)) continue;

		printf(
			"blocked %s:%u -> %s:%u sni=%s data=%u\n",
			std::string(parsed.ip->sip()).c_str(),
			parsed.tcp->sport(),
			std::string(parsed.ip->dip()).c_str(),
			parsed.tcp->dport(),
			matchedSni.c_str(),
			parsed.tcpDataSize
		);

		sendForwardRst(pcap, myMac, parsed);
		sendBackwardRst(rawSock, parsed);
	}

	close(rawSock);
	pcap_close(pcap);
	return EXIT_SUCCESS;
}

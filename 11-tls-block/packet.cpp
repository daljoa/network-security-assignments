#include "packet.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef __linux__
#error "tls-block must be built on Linux"
#endif

#include <sys/ioctl.h>

uint16_t checksum(const void* data, size_t len) {
	const uint8_t* bytes = reinterpret_cast<const uint8_t*>(data);
	uint32_t sum = 0;

	while (len > 1) {
		uint16_t word;
		memcpy(&word, bytes, sizeof(word));
		sum += ntohs(word);
		bytes += 2;
		len -= 2;
	}

	if (len == 1) {
		sum += static_cast<uint16_t>(*bytes) << 8;
	}

	while (sum >> 16) {
		sum = (sum & 0xFFFF) + (sum >> 16);
	}

	return htons(static_cast<uint16_t>(~sum));
}

uint16_t tcpChecksum(const IpHdr* ip, const TcpHdr* tcp, const uint8_t* payload, size_t payloadLen) {
	struct PseudoHdr final {
		uint32_t sip;
		uint32_t dip;
		uint8_t zero;
		uint8_t protocol;
		uint16_t tcpLen;
	} pseudo;

	pseudo.sip = ip->sip_;
	pseudo.dip = ip->dip_;
	pseudo.zero = 0;
	pseudo.protocol = IpHdr::Tcp;
	pseudo.tcpLen = htons(sizeof(TcpHdr) + payloadLen);

	std::vector<uint8_t> buf(sizeof(PseudoHdr) + sizeof(TcpHdr) + payloadLen);
	memcpy(buf.data(), &pseudo, sizeof(PseudoHdr));
	memcpy(buf.data() + sizeof(PseudoHdr), tcp, sizeof(TcpHdr));
	if (payloadLen > 0) {
		memcpy(buf.data() + sizeof(PseudoHdr) + sizeof(TcpHdr), payload, payloadLen);
	}

	return checksum(buf.data(), buf.size());
}

bool getInterfaceMac(const char* dev, Mac& mac) {
	int sock = socket(AF_INET, SOCK_DGRAM, 0);
	if (sock < 0) {
		perror("socket");
		return false;
	}

	struct ifreq ifr;
	memset(&ifr, 0, sizeof(ifr));
	strncpy(ifr.ifr_name, dev, IFNAMSIZ - 1);
	if (ioctl(sock, SIOCGIFHWADDR, &ifr) < 0) {
		perror("ioctl(SIOCGIFHWADDR)");
		close(sock);
		return false;
	}

	mac = Mac(reinterpret_cast<uint8_t*>(ifr.ifr_hwaddr.sa_data));
	close(sock);
	return true;
}

bool openRawSocket(int& sock) {
	sock = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
	if (sock < 0) {
		perror("socket(AF_INET, SOCK_RAW, IPPROTO_RAW)");
		return false;
	}

	int one = 1;
	if (setsockopt(sock, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) < 0) {
		perror("setsockopt(IP_HDRINCL)");
		close(sock);
		return false;
	}

	return true;
}

bool parsePacket(const uint8_t* packet, uint32_t caplen, ParsedPacket& parsed) {
	if (caplen < sizeof(EthHdr) + sizeof(IpHdr)) return false;

	parsed.eth = reinterpret_cast<const EthHdr*>(packet);
	if (parsed.eth->type() != EthHdr::Ip4) return false;

	parsed.ip = reinterpret_cast<const IpHdr*>(packet + sizeof(EthHdr));
	if (parsed.ip->version() != 4 || parsed.ip->p_ != IpHdr::Tcp) return false;

	uint8_t ipHlen = parsed.ip->hlen();
	if (ipHlen < sizeof(IpHdr)) return false;

	uint16_t ipLen = parsed.ip->len();
	if (ipLen < ipHlen + sizeof(TcpHdr)) return false;
	if (caplen < sizeof(EthHdr) + ipLen) return false;

	parsed.tcp = reinterpret_cast<const TcpHdr*>(packet + sizeof(EthHdr) + ipHlen);
	uint8_t tcpHlen = parsed.tcp->hlen();
	if (tcpHlen < sizeof(TcpHdr)) return false;
	if (ipLen < ipHlen + tcpHlen) return false;

	parsed.tcpData = packet + sizeof(EthHdr) + ipHlen + tcpHlen;
	parsed.tcpDataSize = ipLen - ipHlen - tcpHlen;
	parsed.seqAdvance = parsed.tcpDataSize;
	if (parsed.tcp->flags_ & TcpHdr::Syn) parsed.seqAdvance++;
	if (parsed.tcp->flags_ & TcpHdr::Fin) parsed.seqAdvance++;

	return true;
}

void fillIpHdr(IpHdr* ip, uint16_t ipLen, uint8_t ttl, uint32_t sip, uint32_t dip) {
	ip->v_hl_ = 0x45;
	ip->tos_ = 0;
	ip->len_ = htons(ipLen);
	ip->id_ = htons(static_cast<uint16_t>(rand()));
	ip->off_ = htons(0);
	ip->ttl_ = ttl;
	ip->p_ = IpHdr::Tcp;
	ip->sum_ = 0;
	ip->sip_ = sip;
	ip->dip_ = dip;
	ip->sum_ = checksum(ip, sizeof(IpHdr));
}

void fillTcpHdr(TcpHdr* tcp, const ParsedPacket& org, bool backward, uint8_t flags) {
	if (backward) {
		tcp->sport_ = org.tcp->dport_;
		tcp->dport_ = org.tcp->sport_;
		tcp->seq_ = htonl(org.tcp->ack());
		tcp->ack_ = htonl(org.tcp->seq() + org.seqAdvance);
	} else {
		tcp->sport_ = org.tcp->sport_;
		tcp->dport_ = org.tcp->dport_;
		tcp->seq_ = htonl(org.tcp->seq() + org.seqAdvance);
		tcp->ack_ = org.tcp->ack_;
	}

	tcp->off_ = sizeof(TcpHdr) / 4 << 4;
	tcp->flags_ = flags;
	tcp->win_ = org.tcp->win_;
	tcp->sum_ = 0;
	tcp->urp_ = 0;
}

bool sendForwardRst(pcap_t* pcap, const Mac& myMac, const ParsedPacket& org) {
	struct ForwardPacket final {
		EthHdr eth;
		IpHdr ip;
		TcpHdr tcp;
	} packet{};

	packet.eth.dmac_ = org.eth->dmac_;
	packet.eth.smac_ = myMac;
	packet.eth.type_ = htons(EthHdr::Ip4);

	fillIpHdr(&packet.ip, sizeof(IpHdr) + sizeof(TcpHdr), org.ip->ttl_, org.ip->sip_, org.ip->dip_);
	fillTcpHdr(&packet.tcp, org, false, TcpHdr::Rst | TcpHdr::Ack);
	packet.tcp.sum_ = tcpChecksum(&packet.ip, &packet.tcp, nullptr, 0);

	if (pcap_sendpacket(pcap, reinterpret_cast<const u_char*>(&packet), sizeof(packet)) != 0) {
		fprintf(stderr, "pcap_sendpacket forward rst failed: %s\n", pcap_geterr(pcap));
		return false;
	}

	return true;
}

bool sendBackwardRst(int rawSock, const ParsedPacket& org) {
	const uint16_t ipLen = sizeof(IpHdr) + sizeof(TcpHdr);
	std::vector<uint8_t> packet(ipLen);

	IpHdr* ip = reinterpret_cast<IpHdr*>(packet.data());
	TcpHdr* tcp = reinterpret_cast<TcpHdr*>(packet.data() + sizeof(IpHdr));

	fillIpHdr(ip, ipLen, 128, org.ip->dip_, org.ip->sip_);
	fillTcpHdr(tcp, org, true, TcpHdr::Rst | TcpHdr::Ack);
	tcp->sum_ = tcpChecksum(ip, tcp, nullptr, 0);

	struct sockaddr_in addr;
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = ip->dip_;

	ssize_t sent = sendto(rawSock, packet.data(), packet.size(), 0,
		reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr));
	if (sent != static_cast<ssize_t>(packet.size())) {
		perror("sendto backward rst");
		return false;
	}

	return true;
}

#pragma once

#include <cstdint>

#include <pcap.h>

#include "ethhdr.h"
#include "iphdr.h"
#include "mac.h"
#include "tcphdr.h"

struct ParsedPacket final {
	const EthHdr* eth;
	const IpHdr* ip;
	const TcpHdr* tcp;
	const uint8_t* tcpData;
	uint32_t tcpDataSize;
	uint32_t seqAdvance;
};

uint16_t checksum(const void* data, size_t len);
uint16_t tcpChecksum(const IpHdr* ip, const TcpHdr* tcp, const uint8_t* payload, size_t payloadLen);
bool getInterfaceMac(const char* dev, Mac& mac);
bool openRawSocket(int& sock);
bool parsePacket(const uint8_t* packet, uint32_t caplen, ParsedPacket& parsed);
void fillIpHdr(IpHdr* ip, uint16_t ipLen, uint8_t ttl, uint32_t sip, uint32_t dip);
void fillTcpHdr(TcpHdr* tcp, const ParsedPacket& org, bool backward, uint8_t flags);
bool sendForwardRst(pcap_t* pcap, const Mac& myMac, const ParsedPacket& org);
bool sendBackwardRst(int rawSock, const ParsedPacket& org);

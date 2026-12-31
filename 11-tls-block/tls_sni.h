#pragma once

#include <cstdint>
#include <ctime>
#include <string>
#include <unordered_map>
#include <vector>

#include "packet.h"

struct FlowKey final {
	uint32_t sip;
	uint32_t dip;
	uint16_t sport;
	uint16_t dport;

	bool operator == (const FlowKey& r) const {
		return sip == r.sip && dip == r.dip && sport == r.sport && dport == r.dport;
	}
};

struct FlowKeyHash final {
	size_t operator()(const FlowKey& key) const;
};

struct StreamState final {
	uint32_t nextSeq;
	std::vector<uint8_t> data;
	time_t updatedAt;
};

struct TlsParseResult final {
	bool complete;
	bool valid;
	std::string sni;
};

typedef std::unordered_map<FlowKey, StreamState, FlowKeyHash> FlowTable;

std::string toLowerAscii(const std::string& s);
bool looksLikeTlsHandshakeRecord(const uint8_t* data, uint32_t size);
TlsParseResult tryExtractSni(const std::vector<uint8_t>& tcpData);
void expireFlows(FlowTable& flows);
bool matchesTargetSni(FlowTable& flows, const ParsedPacket& parsed, const std::string& targetSni, std::string& matchedSni);

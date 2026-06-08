#include "tls_sni.h"

#include <algorithm>
#include <cctype>

namespace {

static constexpr size_t kTlsMaxClientHelloSize = 32768;
static constexpr time_t kFlowTimeoutSec = 10;

uint16_t readBe16(const uint8_t* data) {
	return static_cast<uint16_t>((data[0] << 8) | data[1]);
}

}  // namespace

size_t FlowKeyHash::operator()(const FlowKey& key) const {
	size_t h = 1469598103934665603ull;
	auto mix = [&](uint64_t value) {
		h ^= value;
		h *= 1099511628211ull;
	};
	mix(key.sip);
	mix(key.dip);
	mix(key.sport);
	mix(key.dport);
	return h;
}

std::string toLowerAscii(const std::string& s) {
	std::string res = s;
	std::transform(res.begin(), res.end(), res.begin(), [](unsigned char ch) {
		return static_cast<char>(std::tolower(ch));
	});
	return res;
}

bool looksLikeTlsHandshakeRecord(const uint8_t* data, uint32_t size) {
	if (size < 5) return false;
	if (data[0] != 0x16) return false;
	if (data[1] != 0x03) return false;
	return true;
}

TlsParseResult tryExtractSni(const std::vector<uint8_t>& tcpData) {
	TlsParseResult result { false, false, "" };
	std::vector<uint8_t> handshake;
	size_t pos = 0;

	while (pos + 5 <= tcpData.size()) {
		if (tcpData[pos] != 0x16) return result;

		uint16_t recordLen = readBe16(&tcpData[pos + 3]);
		if (pos + 5 + recordLen > tcpData.size()) return result;

		handshake.insert(
			handshake.end(),
			tcpData.begin() + static_cast<long>(pos + 5),
			tcpData.begin() + static_cast<long>(pos + 5 + recordLen)
		);
		pos += 5 + recordLen;

		if (handshake.size() < 4) continue;
		if (handshake[0] != 0x01) {
			result.complete = true;
			return result;
		}

		uint32_t helloLen =
			(static_cast<uint32_t>(handshake[1]) << 16) |
			(static_cast<uint32_t>(handshake[2]) << 8) |
			static_cast<uint32_t>(handshake[3]);
		if (handshake.size() < 4 + helloLen) continue;

		const uint8_t* hello = handshake.data() + 4;
		size_t helloSize = helloLen;
		size_t off = 0;

		if (helloSize < 34) {
			result.complete = true;
			return result;
		}

		off += 2;
		off += 32;

		if (off + 1 > helloSize) {
			result.complete = true;
			return result;
		}
		uint8_t sessionIdLen = hello[off++];
		if (off + sessionIdLen > helloSize) {
			result.complete = true;
			return result;
		}
		off += sessionIdLen;

		if (off + 2 > helloSize) {
			result.complete = true;
			return result;
		}
		uint16_t cipherLen = readBe16(hello + off);
		off += 2;
		if (off + cipherLen > helloSize) {
			result.complete = true;
			return result;
		}
		off += cipherLen;

		if (off + 1 > helloSize) {
			result.complete = true;
			return result;
		}
		uint8_t compLen = hello[off++];
		if (off + compLen > helloSize) {
			result.complete = true;
			return result;
		}
		off += compLen;

		if (off + 2 > helloSize) {
			result.complete = true;
			return result;
		}
		uint16_t extLen = readBe16(hello + off);
		off += 2;
		if (off + extLen > helloSize) {
			result.complete = true;
			return result;
		}

		size_t extEnd = off + extLen;
		while (off + 4 <= extEnd) {
			uint16_t extType = readBe16(hello + off);
			uint16_t extSize = readBe16(hello + off + 2);
			off += 4;
			if (off + extSize > extEnd) {
				result.complete = true;
				return result;
			}

			if (extType == 0x0000) {
				if (extSize < 2) {
					result.complete = true;
					return result;
				}

				size_t nameOff = off;
				uint16_t listLen = readBe16(hello + nameOff);
				nameOff += 2;
				if (nameOff + listLen > off + extSize) {
					result.complete = true;
					return result;
				}

				while (nameOff + 3 <= off + extSize) {
					uint8_t nameType = hello[nameOff];
					uint16_t nameLen = readBe16(hello + nameOff + 1);
					nameOff += 3;
					if (nameOff + nameLen > off + extSize) {
						result.complete = true;
						return result;
					}

					if (nameType == 0x00) {
						result.complete = true;
						result.valid = true;
						result.sni.assign(reinterpret_cast<const char*>(hello + nameOff), nameLen);
						return result;
					}

					nameOff += nameLen;
				}

				result.complete = true;
				return result;
			}

			off += extSize;
		}

		result.complete = true;
		return result;
	}

	return result;
}

void expireFlows(FlowTable& flows) {
	time_t now = time(nullptr);
	for (auto it = flows.begin(); it != flows.end();) {
		if (now - it->second.updatedAt > kFlowTimeoutSec) {
			it = flows.erase(it);
		} else {
			++it;
		}
	}
}

bool matchesTargetSni(FlowTable& flows, const ParsedPacket& parsed, const std::string& targetSni, std::string& matchedSni) {
	if (parsed.tcp->dport() != 443) return false;
	if (parsed.tcpDataSize == 0) return false;

	FlowKey key { parsed.ip->sip_, parsed.ip->dip_, parsed.tcp->sport_, parsed.tcp->dport_ };
	expireFlows(flows);

	auto it = flows.find(key);
	if (it == flows.end()) {
		if (!looksLikeTlsHandshakeRecord(parsed.tcpData, parsed.tcpDataSize)) return false;

		StreamState state {};
		state.nextSeq = parsed.tcp->seq() + parsed.tcpDataSize;
		state.data.assign(parsed.tcpData, parsed.tcpData + parsed.tcpDataSize);
		state.updatedAt = time(nullptr);
		it = flows.emplace(key, std::move(state)).first;
	} else {
		if (parsed.tcp->seq() < it->second.nextSeq) return false;
		if (parsed.tcp->seq() != it->second.nextSeq) {
			flows.erase(it);
			return false;
		}

		it->second.data.insert(it->second.data.end(), parsed.tcpData, parsed.tcpData + parsed.tcpDataSize);
		it->second.nextSeq += parsed.tcpDataSize;
		it->second.updatedAt = time(nullptr);
	}

	if (it->second.data.size() > kTlsMaxClientHelloSize) {
		flows.erase(it);
		return false;
	}

	TlsParseResult tls = tryExtractSni(it->second.data);
	if (!tls.complete) return false;

	flows.erase(it);
	if (!tls.valid) return false;

	matchedSni = tls.sni;
	return toLowerAscii(tls.sni) == targetSni;
}

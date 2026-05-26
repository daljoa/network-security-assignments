#pragma once

#include <arpa/inet.h>
#include <cstdint>

#pragma pack(push, 1)
struct TcpHdr final {
	uint16_t sport_;
	uint16_t dport_;
	uint32_t seq_;
	uint32_t ack_;
	uint8_t off_;
	uint8_t flags_;
	uint16_t win_;
	uint16_t sum_;
	uint16_t urp_;

	uint16_t sport() const { return ntohs(sport_); }
	uint16_t dport() const { return ntohs(dport_); }
	uint32_t seq() const { return ntohl(seq_); }
	uint32_t ack() const { return ntohl(ack_); }
	uint8_t hlen() const { return (off_ >> 4) * 4; }

	enum: uint8_t {
		Fin = 0x01,
		Syn = 0x02,
		Rst = 0x04,
		Psh = 0x08,
		Ack = 0x10
	};
};
#pragma pack(pop)

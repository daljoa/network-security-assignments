#pragma once

#include <arpa/inet.h>
#include <cstdint>

#include "ip.h"

#pragma pack(push, 1)
struct IpHdr final {
	uint8_t v_hl_;
	uint8_t tos_;
	uint16_t len_;
	uint16_t id_;
	uint16_t off_;
	uint8_t ttl_;
	uint8_t p_;
	uint16_t sum_;
	uint32_t sip_;
	uint32_t dip_;

	uint8_t version() const { return v_hl_ >> 4; }
	uint8_t hlen() const { return (v_hl_ & 0x0F) * 4; }
	uint16_t len() const { return ntohs(len_); }
	Ip sip() const { return Ip(ntohl(sip_)); }
	Ip dip() const { return Ip(ntohl(dip_)); }

	enum: uint8_t {
		Tcp = 6
	};
};
#pragma pack(pop)

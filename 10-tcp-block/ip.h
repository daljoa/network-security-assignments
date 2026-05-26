#pragma once

#include <cstdint>
#include <string>

struct Ip final {
	static const int Size = 4;

	Ip() : ip_(0) {}
	Ip(const uint32_t r) : ip_(r) {}
	Ip(const std::string r);

	operator uint32_t() const { return ip_; }
	explicit operator std::string() const;

	bool operator == (const Ip& r) const { return ip_ == r.ip_; }
	bool operator != (const Ip& r) const { return ip_ != r.ip_; }

private:
	uint32_t ip_;
};

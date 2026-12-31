#pragma once

#include <cstdint>
#include <cstring>
#include <string>

struct Mac final {
	static constexpr int Size = 6;

	Mac() { memset(mac_, 0, Size); }
	Mac(const Mac& r) { memcpy(mac_, r.mac_, Size); }
	Mac(const uint8_t* r) { memcpy(mac_, r, Size); }
	Mac(const std::string& r);

	Mac& operator = (const Mac& r) { memcpy(mac_, r.mac_, Size); return *this; }

	explicit operator uint8_t*() const { return const_cast<uint8_t*>(mac_); }
	explicit operator std::string() const;

	bool operator == (const Mac& r) const { return memcmp(mac_, r.mac_, Size) == 0; }
	bool operator != (const Mac& r) const { return memcmp(mac_, r.mac_, Size) != 0; }

	static Mac& nullMac();

private:
	uint8_t mac_[Size];
};

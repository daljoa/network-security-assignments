#include "mac.h"

#include <cstdio>

Mac::Mac(const std::string& r) {
	std::string s;
	for (char ch: r) {
		if ((ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'F') || (ch >= 'a' && ch <= 'f'))
			s += ch;
	}

	int res = sscanf(s.c_str(), "%02hhx%02hhx%02hhx%02hhx%02hhx%02hhx",
		&mac_[0], &mac_[1], &mac_[2], &mac_[3], &mac_[4], &mac_[5]);
	if (res != Size) {
		fprintf(stderr, "Mac::Mac sscanf return %d r=%s\n", res, r.c_str());
		memset(mac_, 0, Size);
	}
}

Mac::operator std::string() const {
	char buf[20];
	snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
		mac_[0], mac_[1], mac_[2], mac_[3], mac_[4], mac_[5]);
	return std::string(buf);
}

Mac& Mac::nullMac() {
	static uint8_t value[] = {0, 0, 0, 0, 0, 0};
	static Mac res(value);
	return res;
}

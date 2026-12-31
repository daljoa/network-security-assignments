# pcap-test

libpcap으로 패킷을 잡아 TCP 패킷의 MAC, IP, 포트와 페이로드 앞 20바이트를 출력합니다.

[실행 영상 보기](https://daljoa.github.io/network-security-assignments/04-pcap-test/)

## 실행

Linux에서 `libpcap-dev`가 필요합니다.

```bash
make
sudo ./pcap-test wlan0
```

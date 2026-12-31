# arp-spoof

양쪽의 ARP 테이블을 모두 변조하고 가로챈 IP 패킷을 원래 목적지로 중계합니다. ARP가 복구되려 하면 다시 감염시킵니다.

[실행 영상 보기](https://daljoa.github.io/network-security-assignments/06-arp-spoof/)

## 실행

Linux에서 `libpcap-dev`가 필요합니다.

```bash
make
sudo ./arp-spoof wlan0 192.168.10.2 192.168.10.1
```

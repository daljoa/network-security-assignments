# send-arp

대상의 MAC 주소를 ARP로 알아낸 뒤, 위조한 ARP 응답을 보내 ARP 테이블을 변조합니다. 여러 쌍을 한 번에 처리합니다.

[실행 영상 보기](https://daljoa.github.io/network-security-assignments/05-send-arp/)

## 실행

Linux에서 `libpcap-dev`가 필요합니다.

```bash
make
sudo ./send-arp wlan0 192.168.10.2 192.168.10.1
```

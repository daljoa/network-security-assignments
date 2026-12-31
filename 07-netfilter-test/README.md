# netfilter-test

NFQUEUE로 넘어온 HTTP 요청의 Host 헤더를 읽어 지정한 사이트로 가는 패킷을 버립니다.

[실행 영상 보기](https://daljoa.github.io/network-security-assignments/07-netfilter-test/)

## 실행

Linux에서 `libnetfilter-queue-dev`가 필요합니다.

```bash
make
sudo iptables -A OUTPUT -j NFQUEUE --queue-num 0
sudo ./netfilter-test test.gilgil.net
```

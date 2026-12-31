# tls-block

TLS ClientHello의 SNI를 읽어 지정한 사이트면 양쪽에 RST를 보내 HTTPS 연결을 끊습니다.

<img src="poster.jpg" alt="tls-block 실행 화면" width="720">

[실행 영상 보기](https://daljoa.github.io/network-security-assignments/11-tls-block/)

## 실행

Linux에서 `libpcap-dev`가 필요합니다.

```bash
make
sudo ./tls-block wlan0 naver.com
```

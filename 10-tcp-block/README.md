# tcp-block

패킷에서 지정한 문자열을 찾으면 서버 쪽에는 RST, 클라이언트 쪽에는 경고 페이지로 보내는 302 응답과 FIN을 보내 연결을 끊습니다.

[실행 영상 보기](https://daljoa.github.io/network-security-assignments/10-tcp-block/)

## 실행

Linux에서 `libpcap-dev`가 필요합니다.

```bash
make
sudo ./tcp-block wlan0 "Host: test.gilgil.net"
```

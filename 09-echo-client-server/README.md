# echo-client-server

여러 클라이언트를 스레드로 처리하는 TCP 에코 서버와 클라이언트입니다. `-e`는 에코, `-b`는 전체 전송입니다.

[실행 영상 보기](https://daljoa.github.io/network-security-assignments/09-echo-client-server/)

## 실행

```bash
make
./echo-server 1234 -e -b
./echo-client 127.0.0.1 1234
```

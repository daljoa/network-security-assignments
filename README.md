# 네트워크 보안 과제 모음

2026년 3월부터 6월까지 네트워크 보안 수업에서 만든 과제입니다. 바이트 순서 변환에서 시작해 패킷 캡처, ARP 스푸핑, HTTP와 TLS 차단, Suricata 탐지 규칙까지 이어집니다.
과제마다 따로 있던 저장소를 하나로 합쳤고, 커밋 이력도 폴더별로 옮겼습니다.

| 과제 | 내용 | 언어 | 실행 영상 |
|---|---|---|---|
| [sum-test](./01-sum-test) | Makefile로 여러 소스 파일을 나눠 빌드하는 연습 | C++ |  |
| [sum-nbo](./02-sum-nbo) | 파일에 네트워크 바이트 순서로 저장된 4바이트 정수를 읽어 `ntohl`로 변환하고 모두 더합니다 | C++ | [영상](https://daljoa.github.io/network-security-assignments/02-sum-nbo/) |
| [osi-and-tcp](./03-osi-and-tcp) | OSI 7계층과 TCP/IP 계층을 비교해 정리한 그림과 발표 자료입니다 | 문서 |  |
| [pcap-test](./04-pcap-test) | libpcap으로 패킷을 잡아 TCP 패킷의 MAC, IP, 포트와 페이로드 앞 20바이트를 출력합니다 | C | [영상](https://daljoa.github.io/network-security-assignments/04-pcap-test/) |
| [send-arp](./05-send-arp) | 대상의 MAC 주소를 ARP로 알아낸 뒤, 위조한 ARP 응답을 보내 ARP 테이블을 변조합니다 | C++ | [영상](https://daljoa.github.io/network-security-assignments/05-send-arp/) |
| [arp-spoof](./06-arp-spoof) | 양쪽의 ARP 테이블을 모두 변조하고 가로챈 IP 패킷을 원래 목적지로 중계합니다 | C++ | [영상](https://daljoa.github.io/network-security-assignments/06-arp-spoof/) |
| [netfilter-test](./07-netfilter-test) | NFQUEUE로 넘어온 HTTP 요청의 Host 헤더를 읽어 지정한 사이트로 가는 패킷을 버립니다 | C++ | [영상](https://daljoa.github.io/network-security-assignments/07-netfilter-test/) |
| [1m-block](./08-1m-block) | 차단 목록을 해시 테이블에 올려 두고 HTTP Host를 조회해 차단합니다 | C++ | [영상](https://daljoa.github.io/network-security-assignments/08-1m-block/) |
| [echo-client-server](./09-echo-client-server) | 여러 클라이언트를 스레드로 처리하는 TCP 에코 서버와 클라이언트입니다 | C++ | [영상](https://daljoa.github.io/network-security-assignments/09-echo-client-server/) |
| [tcp-block](./10-tcp-block) | 패킷에서 지정한 문자열을 찾으면 서버 쪽에는 RST, 클라이언트 쪽에는 경고 페이지로 보내는 302 응답과 FIN을 보내 연결을 끊습니다 | C++ | [영상](https://daljoa.github.io/network-security-assignments/10-tcp-block/) |
| [tls-block](./11-tls-block) | TLS ClientHello의 SNI를 읽어 지정한 사이트면 양쪽에 RST를 보내 HTTPS 연결을 끊습니다 | C++ | [영상](https://daljoa.github.io/network-security-assignments/11-tls-block/) |
| [suricata-rule](./12-suricata-rule) | HTTP Host와 TLS SNI로 사이트 20곳의 접속을 탐지하는 규칙입니다 | Suricata |  |

## 빌드

Linux(Ubuntu) 기준입니다.

```bash
sudo apt install g++ make libpcap-dev libnetfilter-queue-dev
cd 06-arp-spoof
make
```

ARP 스푸핑과 차단 프로그램은 본인이 관리하거나 허락을 받은 네트워크에서만 실행해야 합니다.

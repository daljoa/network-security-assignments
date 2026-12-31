# suricata-rule

HTTP Host와 TLS SNI로 사이트 20곳의 접속을 탐지하는 규칙입니다. 확인용 트래픽 스크립트와 탐지 로그가 함께 있습니다.

## 실행

```bash
sudo suricata -S test.rules -i eth0
./generate-traffic.sh   # 다른 터미널에서
```

# 1m-block

차단 목록을 해시 테이블에 올려 두고 HTTP Host를 조회해 차단합니다. 100만 개 규모를 염두에 두고 적재 시간, 메모리, 조회 시간을 함께 출력합니다.

[실행 영상 보기](https://daljoa.github.io/network-security-assignments/08-1m-block/)

## 실행

Linux에서 `libnetfilter-queue-dev`가 필요합니다.

```bash
make
sudo iptables -A OUTPUT -j NFQUEUE --queue-num 0
sudo ./1m-block top-1m.csv
```

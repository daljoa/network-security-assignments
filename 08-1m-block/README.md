# [sub26-2026]1m-block[정원재]

## Demo

[실행 영상 바로 보기](https://daljoa.github.io/1m-block/)

## Build

```bash
sudo apt update
sudo apt install -y g++ make pkg-config libnetfilter-queue-dev
make
```

## Run

```bash
sudo iptables -I OUTPUT -p tcp --dport 80 -j NFQUEUE --queue-num 0
sudo ./1m-block top-1m.csv
```

다른 터미널에서 HTTP 트래픽을 발생시킨다.

```bash
wget http://google.com
```

종료 후 iptables rule을 제거한다.

```bash
sudo iptables -D OUTPUT -p tcp --dport 80 -j NFQUEUE --queue-num 0
```


# sum-nbo

파일에 네트워크 바이트 순서로 저장된 4바이트 정수를 읽어 `ntohl`로 변환하고 모두 더합니다.

[실행 영상 보기](https://daljoa.github.io/network-security-assignments/02-sum-nbo/)

## 실행

```bash
make
./sum-nbo thousand.bin five-hundred.bin two-hundred.bin
# 1000(0x000003e8) + 500(0x000001f4) + 200(0x000000c8) = 1700(0x000006a4)
```

#include <stdio.h>
#include <stdint.h>
#include <arpa/inet.h>

int main(int argc, char *argv[]) {
    if (argc < 2) {
        printf("syntax : %s <file1> [<file2>...]\n", argv[0]);
        printf("sample : %s a.bin b.bin c.bin\n", argv[0]);
        return -1;
    }

    uint32_t sum = 0;

    for (int i = 1; i < argc; i++) {
        FILE *fp = fopen(argv[i], "rb");
        if (fp == NULL) {
            printf("file open error : %s\n", argv[i]);
            return -1;
        }

        uint32_t n;
        size_t r = fread(&n, 1, 4, fp);
        fclose(fp);

        if (r != 4) {
            printf("file read error : %s\n", argv[i]);
            return -1;
        }

        n = ntohl(n);
        sum += n;

        printf("%u(0x%08x)", n, n);
        if (i != argc - 1) printf(" + ");
    }

    printf(" = %u(0x%08x)\n", sum, sum);

    return 0;
}

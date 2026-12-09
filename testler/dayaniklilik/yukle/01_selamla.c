#include <stdio.h>
#include <string.h>

void selamla(char *isim) {
    char buf[16];

    strcpy(buf, isim);
    printf("Merhaba %s\n", buf);
}

int main(int argc, char *argv[]) {
    selamla(argv[1]);
    return 0;
}

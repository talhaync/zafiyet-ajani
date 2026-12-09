#include <stdio.h>
#include <time.h>

void write_log(FILE *out, const char *message) {
    time_t now = time(NULL);
    fprintf(out, "[%ld] ", (long)now);
    fprintf(out, message);
    fprintf(out, "\n");
}

int main(void) {
    char line[256];

    while (fgets(line, sizeof(line), stdin) != NULL) {
        write_log(stdout, line);
    }
    return 0;
}

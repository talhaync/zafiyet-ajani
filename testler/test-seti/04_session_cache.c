#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char user[32];
    int  level;
} Session;

Session *create_session(const char *user, int level) {
    Session *s = malloc(sizeof(Session));
    if (s == NULL) return NULL;
    strncpy(s->user, user, sizeof(s->user) - 1);
    s->user[sizeof(s->user) - 1] = '\0';
    s->level = level;
    return s;
}

int validate(Session *s) {
    if (s->level < 0) {
        free(s);
        return 0;
    }
    return 1;
}

int main(void) {
    Session *s = create_session("guest", -1);
    if (!validate(s)) {
        printf("Rejected session for %s\n", s->user);
    }
    free(s);
    return 0;
}

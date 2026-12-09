#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

typedef struct {
    uint32_t id;
    double value;
    double timestamp;
} Reading;

Reading *load_readings(FILE *in, uint32_t *out_count) {
    uint32_t count;
    if (fread(&count, sizeof(count), 1, in) != 1) {
        return NULL;
    }

    uint32_t total_size = count * (uint32_t)sizeof(Reading);
    Reading *items = malloc(total_size);
    if (items == NULL) {
        return NULL;
    }

    for (uint32_t i = 0; i < count; i++) {
        if (fread(&items[i], sizeof(Reading), 1, in) != 1) {
            break;
        }
    }

    *out_count = count;
    return items;
}

# Memory buffer errors (buffer overflow and out-of-bounds access)

FAMILY: Memory buffer errors
LANGUAGES: C, C++
SEVERITY: High to critical (crashes, memory corruption, code execution, data leaks)

## Members (pick the most specific one that fits)
- CWE-119: Improper Restriction of Operations within the Bounds of a Memory Buffer
  General parent. Use only if none of the more specific entries fits.
- CWE-787: Out-of-bounds Write
  Data is WRITTEN past the end (or before the start) of a buffer.
- CWE-125: Out-of-bounds Read
  Data is READ past the end (or before the start) of a buffer.
- CWE-120: Buffer Copy without Checking Size of Input
  Also called the classic buffer overflow. A copy function (strcpy, strcat, gets, sprintf, unchecked memcpy) copies input
  into a buffer without comparing the input size to the buffer size.
- CWE-121: Stack-based Buffer Overflow
  The overflowed buffer is a local array on the stack (char buf[64] inside a function).
- CWE-122: Heap-based Buffer Overflow
  The overflowed buffer was allocated with malloc/calloc/realloc/new.
- CWE-131: Incorrect Calculation of Buffer Size
  The allocation itself is too small (forgot the '\0', used the wrong sizeof, etc.).
- CWE-193: Off-by-one Error
  A loop or length check is wrong by exactly one (<= instead of <, missing +1 for '\0').
- CWE-170: Improper Null Termination
  A string is not terminated with '\0' (common after strncpy), so later reads run past the end.

## Look for
- Unbounded copy functions: strcpy, strcat, gets, sprintf, vsprintf, scanf("%s").
- memcpy, memmove, strncpy, read, fread, recv where the LENGTH comes from input
  or is larger than the destination.
- Array indexes that come from input without a range check: table[idx].
- Loops that write into a buffer: check the exit condition (i <= len is a classic bug).
- Size calculations for allocations: strlen(s) without + 1, sizeof(pointer) instead of
  the size of the data, multiplication that can overflow (see the integer overflow family).
- Pointer arithmetic: p + offset where offset comes from input.

## Not a vulnerability when
- The copy length is limited by the destination size and the result is terminated:
  snprintf(buf, sizeof(buf), "%s", in) or strncpy(...) followed by buf[size-1] = '\0'.
- The input length is checked against the buffer size BEFORE the copy, and the check is correct.
- The index is checked with both a lower and an upper bound (0 <= idx && idx < count).
- The data is a compile-time constant that always fits.

## Choosing the right CWE
1. Is the problem a copy function without any size check? -> CWE-120
   (add CWE-121 or CWE-122 if you can tell where the buffer lives).
2. Is it a write past the end in another way (loop, index, pointer)? -> CWE-787
   (or CWE-121 / CWE-122 for stack / heap).
3. Is it a read past the end? -> CWE-125
4. Is the allocated size itself wrong? -> CWE-131
5. Is the error exactly one element? -> CWE-193

## Vulnerable example (C): length from a network packet, heap buffer
```c
struct packet { uint16_t len; char data[512]; };

char *copy_payload(const struct packet *pkt) {
    char *out = malloc(256);
    memcpy(out, pkt->data, pkt->len);   /* pkt->len can be up to 65535 */
    return out;
}
```

## Fixed example (C)
```c
char *copy_payload(const struct packet *pkt) {
    if (pkt->len > 256 || pkt->len > sizeof(pkt->data))
        return NULL;
    char *out = malloc(256);
    if (out == NULL) return NULL;
    memcpy(out, pkt->data, pkt->len);
    return out;
}
```

## Vulnerable example (C): off-by-one in a loop, stack buffer
```c
void read_name(FILE *in) {
    char name[32];
    int i;
    for (i = 0; i <= 32; i++) {          /* writes name[32], one past the end */
        int c = fgetc(in);
        if (c == EOF || c == '\n') break;
        name[i] = (char)c;
    }
}
```

## Vulnerable example (C): index from input, out-of-bounds read
```c
static const char *levels[4] = {"debug", "info", "warn", "error"};

const char *level_name(int level) {     /* level comes from a config file */
    return levels[level];               /* no check that 0 <= level < 4 */
}
```

## How to report
- LINE: the line where the out-of-bounds write/read or the unchecked copy happens.
- CWE: the most specific member above (for example CWE-120, CWE-121, CWE-122, CWE-125, CWE-193).
- FIX: check the length or index against the real buffer size before the operation,
  or use a bounded function with the destination size.

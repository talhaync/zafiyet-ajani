# Integer errors (overflow, underflow, sign and conversion problems, divide by zero)

FAMILY: Integer errors
LANGUAGES: C, C++ (also Java and others when the result is used as a size or index)
SEVERITY: Often high, because the wrong number later becomes a buffer size or index

## Members (pick the most specific one that fits)
- CWE-190: Integer Overflow or Wraparound
  A calculation becomes larger than the type can hold and wraps around to a small value.
- CWE-191: Integer Underflow (Wrap or Wraparound)
  A subtraction goes below the minimum (for unsigned types: below 0) and wraps to a huge value.
- CWE-680: Integer Overflow to Buffer Overflow
  The wrapped value is used as an allocation size, so the buffer is too small and is
  then overflowed. Use this when you can see BOTH the overflow and the later overflow of the buffer.
- CWE-195: Signed to Unsigned Conversion Error
  A negative signed value is converted to an unsigned type (for example passed to memcpy
  or malloc as size_t) and becomes a huge number.
- CWE-369: Divide By Zero
  A division or modulo (a / b, a % b) uses a divisor that can be zero, for example a count
  or size read from input, a length that can be 0, or the result of a function that can return 0.
  In C and C++ an integer division by zero crashes the program (denial of service).

## Look for
- Allocation sizes built with multiplication or addition of input values:
  malloc(count * size), malloc(width * height * 4), malloc(len + header).
- 32-bit types (int, unsigned int, uint32_t) used for sizes, even when malloc takes size_t:
  the multiplication happens in 32 bits BEFORE the conversion.
- Subtractions on lengths: len - HEADER_SIZE when len can be smaller than HEADER_SIZE.
- Signed lengths or indexes (int len) that come from input and are later used as a size.
- Loops whose counter comes from input and that write into a buffer sized by a
  separate (possibly overflowed) calculation.
- Divisions and modulo operations whose right side is a variable: where does it come from,
  and is it checked against 0 on every path before the division (average = total / count)?

## Not a vulnerability when
- The inputs are checked BEFORE the arithmetic, for example
  if (count > SIZE_MAX / sizeof(item)) return error;
- calloc(count, size) is used: calloc checks the multiplication itself.
- The values are small compile-time constants that cannot overflow.
- A wider type is used for the calculation and the result is checked against a limit.
- For CWE-369: the divisor is a non-zero constant, or it is checked (if (count == 0) return;)
  before the division on every path.

## Choosing the right CWE
1. Overflowed value later sizes a buffer that is then overflowed? -> CWE-680
   (CWE-190 is also acceptable)
2. Overflow or wraparound in general? -> CWE-190
3. Unsigned subtraction going below zero? -> CWE-191
4. Negative signed value becoming a huge unsigned size? -> CWE-195
5. Division or modulo by a value that can be zero? -> CWE-369

## Vulnerable example (C): image buffer size
```c
unsigned char *alloc_image(uint32_t width, uint32_t height) {
    uint32_t bytes = width * height * 4;   /* wraps for large width/height */
    unsigned char *pixels = malloc(bytes); /* too small */
    for (uint32_t y = 0; y < height; y++)
        memset(pixels + (size_t)y * width * 4, 0, (size_t)width * 4);  /* writes past the end */
    return pixels;
}
```

## Fixed example (C)
```c
unsigned char *alloc_image(uint32_t width, uint32_t height) {
    if (width == 0 || height == 0 || width > SIZE_MAX / 4 / height)
        return NULL;
    size_t bytes = (size_t)width * height * 4;
    return calloc(1, bytes);
}
```

## Vulnerable example (C): unsigned underflow
```c
void parse_record(const unsigned char *data, size_t len) {
    unsigned char body[1024];
    size_t body_len = len - 8;        /* if len < 8 this wraps to a huge value */
    memcpy(body, data + 8, body_len);
}
```

## Vulnerable example (C): divisor from input
```c
int main(void) {
    int total = 1000, parts;
    if (scanf("%d", &parts) != 1) return 1;
    printf("each part: %d\n", total / parts);   /* parts can be 0 (CWE-369) */
    return 0;
}
```
Fix: if (parts <= 0) { fprintf(stderr, "invalid\n"); return 1; } before the division.

## How to report
- LINE: the line with the arithmetic that can overflow or underflow (for CWE-369 the line
  with the division); mention in REASON the line where the wrong value is used
  (allocation, memcpy, index).
- CWE: CWE-190, CWE-191, CWE-680, CWE-195 or CWE-369 as above.
- FIX: check the operands before the calculation, do the math in a wider type,
  or use calloc / checked arithmetic helpers; check a divisor against 0 before dividing.

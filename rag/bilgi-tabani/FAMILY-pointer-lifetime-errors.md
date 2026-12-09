# Pointer lifetime errors (use after free, double free, invalid free, NULL pointer)

FAMILY: Pointer lifetime errors
LANGUAGES: C, C++
SEVERITY: High to critical (crashes, memory corruption, code execution)

## Members (pick the most specific one that fits)
- CWE-416: Use After Free
  Memory is used (read, written, or its fields accessed) after it was freed.
- CWE-415: Double Free
  free() is called twice on the same pointer.
- CWE-476: NULL Pointer Dereference
  A pointer that can be NULL (failed malloc, failed lookup) is used without a check.
- CWE-401: Missing Release of Memory after Effective Lifetime
  A memory leak: allocated memory is never freed. Usually low severity.
  Do NOT use CWE-401 for use-after-free or double free.
- CWE-761: Free of Pointer not at Start of Buffer
  free() gets a pointer that was moved (p++, p += n) after malloc, so it no longer
  points to the start of the allocated block. This corrupts the heap.
- CWE-590: Free of Memory not on the Heap
  free() is called on memory that did not come from malloc/calloc/realloc
  (a local array, a global, a string literal).

## Look for
- Every call to free(p) (or delete p in C++). After it, follow p: is it read, written,
  passed to a function, or freed again on ANY path?
- Functions that free their argument. If close_x(ptr), destroy_x(ptr) or a validation
  helper frees ptr on some path, every use of ptr in the CALLER after that call is suspicious.
- Error paths and cleanup code (goto cleanup, early return): the same pointer is often
  freed in the error branch AND again at the end.
- Pointers copied to other variables or stored in structs/lists: freeing one copy
  leaves the other copies dangling.
- Return values of malloc, calloc, realloc, fopen, getenv, strchr, lookup functions
  that are used without a NULL check.
- Pointers that walk through a buffer (p++, p += len, while (*p == ' ') p++) and are
  then passed to free(): free needs the original pointer returned by malloc.
- free() on an address that never came from malloc: &local, a stack array, a string literal.

## Not a vulnerability when
- The pointer is set to NULL right after free (free(p); p = NULL;) and every later use
  checks for NULL. free(NULL) is safe, so a second free after nulling is not a double free.
- The pointer gets a new valid value (p = malloc(...)) before the next use.
- The NULL case is handled before the dereference (if (p == NULL) return;).

## Choosing the right CWE
1. Freed memory is used later? -> CWE-416
2. Freed memory is freed again? -> CWE-415
   (a single bug can be both: report each line with its own CWE)
3. A possibly-NULL pointer is used? -> CWE-476
4. Memory is never freed (leak)? -> CWE-401
5. free() gets a pointer that was moved inside the block? -> CWE-761
6. free() gets memory that is not on the heap? -> CWE-590

## Vulnerable example (C): helper frees, caller keeps using
```c
struct conn { int fd; char peer[64]; };

int close_if_idle(struct conn *c, int idle_seconds) {
    if (idle_seconds > 300) {
        close(c->fd);
        free(c);                 /* frees the caller's object */
        return 1;
    }
    return 0;
}

void check(struct conn *c, int idle) {
    if (close_if_idle(c, idle))
        printf("closed %s\n", c->peer);   /* use after free (CWE-416) */
}
```

## Vulnerable example (C): double free on an error path
```c
int load(const char *path) {
    char *buf = malloc(4096);
    FILE *f = fopen(path, "r");
    if (f == NULL) {
        free(buf);
        goto fail;
    }
    /* ... */
    fclose(f);
fail:
    free(buf);                   /* buf already freed when fopen failed (CWE-415) */
    return -1;
}
```

## Vulnerable example (C): free of a moved pointer
```c
void trim_and_print(const char *in) {
    char *s = strdup(in);
    if (s == NULL) return;
    while (*s == ' ') s++;          /* s now points inside the block */
    puts(s);
    free(s);                        /* not the pointer strdup returned (CWE-761) */
}
```
Fix: keep the original pointer (char *start = s;) and call free(start).

## Fixed example (C)
```c
int load(const char *path) {
    char *buf = malloc(4096);
    if (buf == NULL) return -1;
    FILE *f = fopen(path, "r");
    if (f == NULL) goto fail;    /* free only once, in one place */
    /* ... */
    fclose(f);
fail:
    free(buf);
    return -1;
}
```

## How to report
- LINE: for CWE-416 the line that USES the freed pointer; for CWE-415 the SECOND free;
  for CWE-476 the line that dereferences the possibly-NULL pointer; for CWE-761 and
  CWE-590 the line with the wrong free().
- CWE: the matching member above.
- FIX: do not use or free the pointer after it is freed; set it to NULL after free,
  let only one owner free it, and check for NULL before use.

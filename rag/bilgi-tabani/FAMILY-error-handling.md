# Error handling and API misuse (return values, assertions, wrong function arguments)

FAMILY: Error handling and API misuse
LANGUAGES: C, C++ (also other languages for return values and assertions)
SEVERITY: Medium to high (crashes, privilege kept after a failed drop, use of invalid data)

## Members (pick the most specific one that fits)
- CWE-252: Unchecked Return Value
  The result of a function that can fail is ignored: setuid, setgid, chroot, chdir,
  read, write, fread, scanf, malloc, fopen, pthread_mutex_lock. The program continues as
  if the call had worked.
- CWE-253: Incorrect Check of Function Return Value
  The result IS checked, but the wrong way: a pointer compared with < 0, == -1 tested for a
  function that returns NULL, strcmp() == 1 instead of != 0, scanf() == 0 that misses EOF
  (-1), a negative error code treated as a valid length.
- CWE-617: Reachable Assertion
  assert() or abort() can be triggered by outside data (a length, an index, a message
  field), so an attacker can stop the program (denial of service).
- CWE-628: Function Call with Incorrectly Specified Arguments
  A function is called with arguments in the wrong order, of the wrong type or value, or
  with the wrong variable, so it does something different than intended (for example
  memset(buf, sizeof(buf), 0) sets zero bytes, strncpy(dst, src, sizeof(src))).
- CWE-754: Improper Check for Unusual or Exceptional Conditions
  General parent. Use only if none of the entries above fits.

## Look for
- Calls whose result is not used at all: a statement that starts with setuid(, chdir(,
  fread(, write(, scanf( and is not inside an if or assigned to a variable.
- Comparisons that do not match the function's error value:
  malloc/fopen/strdup/getenv (NULL on error) compared with < 0 or == -1;
  read/recv/write (-1 on error) compared only with == 0;
  scanf/sscanf/fscanf checked with == 0 (EOF is -1);
  strcmp/memcmp checked with == 1 or == -1 (only == 0 and != 0 are reliable).
- assert() whose condition depends on input, a received length or an index.
- Calls with swapped or suspicious arguments: memset(p, n, 0), calloc arguments mixed up,
  sizeof(pointer) or sizeof(src) as a size, a length argument that belongs to another buffer,
  arguments of a user-defined function passed in the wrong order.

## Not a vulnerability when
- The return value is checked against the documented error value on every path
  (if (setuid(uid) != 0) exit(1); if (p == NULL) return;).
- The function cannot fail in a way that matters (printf to stdout, free).
- The assertion only checks the program's own invariants and outside data cannot reach it
  (input is validated with a normal if before).
- The arguments match the function's documented order and meaning.

## Choosing the right CWE
1. The result of a call that can fail is ignored? -> CWE-252
2. The result is checked, but against the wrong value or with the wrong comparison? -> CWE-253
3. Outside data can make an assert()/abort() fire? -> CWE-617
4. A call gets wrong, swapped or mismatched arguments? -> CWE-628
5. None of these fits, but an error or unusual case is not handled? -> CWE-754
Do not confuse:
- CWE-476 (NULL Pointer Dereference): use this when a NULL result is dereferenced; the missing
  check itself is CWE-252 or CWE-690, but report the dereference line as CWE-476.
- CWE-120 (Buffer Copy without Checking Size of Input): when a wrong size argument causes an
  overflow and the copy itself is the visible problem.

## Vulnerable example (C): privilege drop not checked
```c
void drop_privileges(uid_t uid) {
    setuid(uid);                 /* if this fails, the program keeps root (CWE-252) */
    run_untrusted_plugin();
}
```

## Vulnerable example (C): wrong check of a pointer result
```c
char *buf = malloc(len);
if (buf < 0) {                   /* malloc returns NULL, never a negative value (CWE-253) */
    return -1;
}
memcpy(buf, src, len);
```

## Vulnerable example (C): assertion on input
```c
int read_record(FILE *f, char *out, size_t cap) {
    unsigned int n;
    if (fread(&n, sizeof n, 1, f) != 1) return -1;
    assert(n <= cap);            /* a crafted file stops the program (CWE-617) */
    return (int)fread(out, 1, n, f);
}
```

## Fixed example (C)
```c
void drop_privileges(uid_t uid) {
    if (setuid(uid) != 0) {
        perror("setuid");
        exit(1);
    }
    run_untrusted_plugin();
}
/* and: if (buf == NULL) return -1;   if (n > cap) return -1;  (no assert on input) */
```

## How to report
- LINE: the call whose result is ignored (CWE-252), the wrong comparison (CWE-253),
  the assert() (CWE-617), or the call with wrong arguments (CWE-628).
- CWE: the matching member above.
- FIX: compare the result with the function's documented error value and stop or recover on
  error; replace assertions on input with normal checks; pass arguments in the documented order.

# Pointer and type errors (untrusted pointers, bad pointer offsets, uninitialized pointers, type confusion)

FAMILY: Pointer and type errors
LANGUAGES: C, C++
SEVERITY: High to critical (crashes, memory disclosure, memory corruption, code execution)

## Members (pick the most specific one that fits)
- CWE-822: Untrusted Pointer Dereference
  A value that comes from outside the program (input, file, network, shared memory,
  a message field) is turned into a pointer and then read or written through.
- CWE-823: Use of Out-of-range Pointer Offset
  A pointer is moved by an offset (base + offset, &table[offset]) that comes from input
  or is not checked, so it points outside the intended object.
- CWE-824: Access of Uninitialized Pointer
  A pointer variable is used before it was given a valid address (declared but never set
  on some path).
- CWE-843: Access of Resource Using Incompatible Type ('Type Confusion')
  Memory is accessed as a different type than the one it holds: a union read through the
  wrong member, a void* or base-struct pointer cast to the wrong struct, a message whose
  type field is not checked before the cast.

## Look for
- Casts from integers or input data to pointers: (char *)value, (struct x *)strtoul(...),
  pointers stored inside packets, files or messages and used directly.
- Function pointers or callbacks taken from a table with an index that comes from input.
- Pointer arithmetic with a value from input: buf + offset, msg->data + hdr->len.
- Unions and tagged structs: is the tag/type field checked before a member is used?
- void* parameters, generic containers and callbacks that cast to a specific struct:
  can a different type reach that cast?
- C++ static_cast / reinterpret_cast between unrelated or derived classes without a type check.
- Pointer variables declared without an initial value and used on a path where no
  assignment happened.

## Not a vulnerability when
- The pointer comes only from the program itself (malloc, &local, a known table) and is
  never built from outside data.
- The offset or index is checked against the object size before it is used.
- The type tag is checked (switch on msg->type, dynamic_cast with a NULL check) and each
  branch uses only the member that matches the tag.
- Every path assigns the pointer before use (or it is initialized to NULL and checked).

## Choosing the right CWE
1. Outside data becomes the pointer itself? -> CWE-822
2. Outside data becomes an offset added to a valid pointer? -> CWE-823
   (if a buffer read or write past the end is the visible result, CWE-125 or CWE-787 also fit)
3. Pointer used before it was ever set? -> CWE-824
4. Memory read or written as the wrong type? -> CWE-843
Do not confuse:
- CWE-476 (NULL Pointer Dereference): the pointer is NULL, not untrusted or of the wrong type.
- CWE-416 (Use After Free): the pointer was valid but its memory was freed.

## Vulnerable example (C): pointer taken from a message
```c
struct request { int op; unsigned long reply_addr; };

void handle(struct request *req) {
    char *reply = (char *)req->reply_addr;   /* address chosen by the sender */
    strcpy(reply, "OK");                     /* writes anywhere (CWE-822) */
}
```

## Vulnerable example (C): type field not checked
```c
enum kind { NUM, TEXT };
struct value { enum kind kind; union { long num; char *text; } u; };

void show(struct value *v) {
    printf("%s\n", v->u.text);   /* if v->kind is NUM, the number is used as a pointer (CWE-843) */
}
```

## Fixed example (C)
```c
void show(struct value *v) {
    if (v->kind == TEXT)
        printf("%s\n", v->u.text);
    else
        printf("%ld\n", v->u.num);
}
```

## How to report
- LINE: the line that dereferences the untrusted, out-of-range or uninitialized pointer,
  or the line that uses memory through the wrong type.
- CWE: the matching member above.
- FIX: never build pointers from outside data (use an index into a known table and check
  it), check offsets against the object size, initialize pointers, and check the type
  tag before using a union member or casting.

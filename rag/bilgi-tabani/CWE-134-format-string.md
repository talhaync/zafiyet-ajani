# CWE-134: Use of Externally-Controlled Format String

FAMILY: Format string
LANGUAGES: C, C++ (main risk); Python (str.format variant)
SEVERITY: High in C/C++ (memory read and write, code execution); medium in Python (information leak)

## Summary
A format string vulnerability happens when data that an attacker can control is
used as the FORMAT argument of a printf-family function, instead of being passed
as a normal argument. The attacker can then put format specifiers such as %x,
%s or %n into the input.

## Why it is dangerous
- %x and %p print values from the stack, leaking memory contents such as pointers or secrets.
- %s reads memory at addresses taken from the stack and can crash the program.
- %n WRITES to memory, which can lead to arbitrary code execution.

## Look for
- A printf-family call whose format argument is a variable, not a string literal.
- C printf family and the position of the format argument:
  printf(fmt, ...), vprintf(fmt, ...)                 -> 1st argument
  fprintf(stream, fmt, ...), vfprintf, dprintf(fd, fmt, ...) -> 2nd argument
  sprintf(buf, fmt, ...), vsprintf                     -> 2nd argument
  snprintf(buf, size, fmt, ...), vsnprintf             -> 3rd argument
  syslog(priority, fmt, ...)                           -> 2nd argument
  wprintf family and err/warn/errx/warnx (BSD)         -> same idea
- Trace where the variable comes from: command-line arguments, stdin, files,
  network input, environment variables, or a function parameter that receives
  any of these.
- Wrapper functions: a helper like log_message(const char *msg) that calls
  printf(msg) is vulnerable if any caller passes user data to it.

## Not a vulnerability when
- The format argument is a string literal: printf("%s", user_input) is SAFE,
  even though user_input is attacker-controlled.
- The variable used as the format is a constant defined in the program and
  never influenced by input.
- snprintf(buf, sizeof(buf), "%s", data) is safe from format string attacks
  (check the buffer size separately for overflow issues).

## Do not confuse with
- CWE-120 / CWE-787 (buffer overflow): sprintf(buf, "%s", long_input) with a
  literal format is a buffer overflow, NOT a format string vulnerability.
- CWE-20 (improper input validation): too general; when the format argument is
  attacker-controlled, report CWE-134.

## Vulnerable example (C)
```c
void show_banner(const char *username) {
    printf(username);            /* username becomes the format string */
    printf("\n");
}

void audit(const char *event) {
    syslog(LOG_INFO, event);     /* event becomes the format string */
}
```

## Fixed example (C)
```c
void show_banner(const char *username) {
    printf("%s\n", username);    /* literal format, input is only data */
}

void audit(const char *event) {
    syslog(LOG_INFO, "%s", event);
}
```

## Vulnerable example (Python)
```python
# The template comes from the user. "{user.__init__.__globals__}" can leak secrets.
def render_greeting(template, user):
    return template.format(user=user)
```

## Fixed example (Python)
```python
# The template is fixed by the program; user data is only inserted as a value.
def render_greeting(user):
    return "Hello, {name}!".format(name=user.name)
```

## How to report
- LINE: the line of the printf-family call (or .format call) that receives the
  controlled format string.
- CWE: CWE-134 Use of Externally-Controlled Format String
- FIX: pass a string literal as the format and the input as an argument,
  for example printf("%s", input).

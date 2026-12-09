# Resource exhaustion (denial of service by memory, CPU, recursion or endless loops)

FAMILY: Uncontrolled resource consumption
LANGUAGES: All (Python, JavaScript, Java, PHP, C, C#, Go)
SEVERITY: Medium (one request can slow down or crash the service)

## Members (pick the most specific one that fits)
- CWE-400: Uncontrolled Resource Consumption
  Also called resource exhaustion. General: input decides how much memory, CPU, disk
  or time is used, with no limit.
- CWE-770: Allocation of Resources Without Limits or Throttling
  Input sets the size of an allocation, the number of items, threads, connections or
  files, and there is no maximum (new byte[len], [0] * n, ?limit=1000000, no upload size limit).
- CWE-1333: Inefficient Regular Expression Complexity
  Also called ReDoS. A regex with nested or overlapping repetition, such as (a+)+,
  (\w+\s?)*$, (.*a){10}, is applied to user input and backtracks for a very long time.
- CWE-674: Uncontrolled Recursion
  Recursion depth depends on input (nested JSON/XML, tree or path parsing) with no
  depth limit, so deep input exhausts the stack.
- CWE-835: Loop with Unreachable Exit Condition
  Also called infinite loop. A loop whose exit depends on input can run forever, for
  example a parser that does not advance when a length field is 0.

## Look for
- Sizes or counts from input used directly: new byte[Integer.parseInt(header)],
  bytearray(int(request.args["size"])), Array(Number(req.query.n)), malloc(len) with
  len from a packet, range(int(count)) creating objects, LIMIT taken from the request.
- Reading whole inputs without a limit: request.get_data(), file.read() on uploads,
  readAllBytes() on request streams, express.raw/json with a huge limit.
- Regex patterns with a quantified group that itself contains a quantifier
  ((x+)+, (x*)*, (x|x?)+, (\w+\s?)*), used with re.match, Pattern.compile, new RegExp, preg_match.
- Recursive functions called on user-controlled nested data without a depth counter.
- while/for loops where the counter is advanced by a value read from input.

## Not a vulnerability when
- The value is checked against a maximum before use (if size > MAX_SIZE: reject),
  or the framework enforces a limit (MAX_CONTENT_LENGTH, client_max_body_size,
  express.json({ limit: "100kb" })).
- Pagination limits are capped (limit = min(int(q), 100)).
- The regex has no nested quantifiers, is anchored and simple, or a linear-time engine
  (RE2, Go regexp, Rust regex) is used, or a timeout is set.
- Recursion has a depth limit, or an iterative algorithm is used.
- The loop always advances (e.g. offset += max(1, len)).

## Choosing the right CWE
1. Regex backtracking on user input? -> CWE-1333
2. Recursion depth controlled by input? -> CWE-674
3. Loop that may never end? -> CWE-835
4. Allocation size/count/rate without a limit? -> CWE-770
5. Other unbounded use of CPU, memory or disk? -> CWE-400

## Vulnerable example (Python): ReDoS in validation
```python
NAME_RE = re.compile(r"^([a-zA-Z]+\s?)*$")

def valid_name(name):
    return NAME_RE.match(name) is not None   # "aaaaaaaaaaaaaaaaaaaaaaaaaaaa!" takes very long
```

## Fixed example (Python)
```python
NAME_RE = re.compile(r"^[a-zA-Z]+(?: [a-zA-Z]+)*$")

def valid_name(name):
    return len(name) <= 100 and NAME_RE.match(name) is not None
```

## Vulnerable example (Java): allocation from a header
```java
int len = Integer.parseInt(request.getHeader("X-Payload-Length"));
byte[] buf = new byte[len];
```

## Vulnerable example (JavaScript): unbounded result size
```javascript
const rows = await db.collection("events").find({}).limit(Number(req.query.limit)).toArray();
```

## Vulnerable example (C): recursion depth from input
```c
int parse_group(const char *s, size_t *pos) {
    while (s[*pos] == '(') { (*pos)++; parse_group(s, pos); }   /* "((((((...": stack exhaustion */
    return 0;
}
```

## How to report
- LINE: the line that allocates, loops, recurses or runs the regex with the
  input-controlled size or data.
- CWE: CWE-1333, CWE-674, CWE-835, CWE-770 or CWE-400 as above.
- FIX: enforce maximum sizes, counts and depths; cap pagination; use linear-time or
  simple regexes and limit input length; make loops always progress.

# Race conditions (shared data and check-then-use)

FAMILY: Concurrency and timing
LANGUAGES: C, C++, Java, Python, Go, JavaScript (Node.js), PHP
SEVERITY: Medium to high (double spending, privilege escalation through files, data corruption)

## Members (pick the most specific one that fits)
- CWE-362: Concurrent Execution using Shared Resource with Improper Synchronization
  Also called race condition. Two threads or requests read and change the same data
  (a counter, a balance, a shared map, a global variable) without a lock or transaction.
- CWE-367: Time-of-check Time-of-use (TOCTOU) Race Condition
  The code checks something (file exists, user may access a file, enough balance) and
  later uses it, but the state can change between the check and the use.
  Predictable temporary file names (mktemp(), tmpnam(), "/tmp/app_" + pid) are a TOCTOU problem too:
  an attacker creates the file or a symlink with that name first. If a symlink is followed,
  CWE-59 Improper Link Resolution Before File Access is also acceptable.

## Look for
- C: access(path, ...) or stat(path, ...) followed by open(path, ...) / fopen(path, ...),
  especially in setuid programs; mktemp(), tmpnam(); globals changed in threads without
  pthread_mutex_lock.
- Python: os.path.exists(p) / os.access(p) then open(p); read-modify-write of shared
  values in threads (counter += 1) without threading.Lock; web handlers that read a
  balance or stock, check it, then write the new value in separate statements.
- Java: non-final shared fields changed in servlets or singletons without synchronized,
  HashMap shared between threads, check-then-act on a ConcurrentHashMap (containsKey then put).
- SQL: SELECT balance ... then UPDATE ... SET balance = <computed in code> without a
  transaction or row lock.

## Not a vulnerability when
- A lock protects the whole check-and-update (synchronized, Lock, threading.Lock, mutex).
- The update is atomic in one statement: UPDATE accounts SET balance = balance - ?
  WHERE id = ? AND balance >= ?, AtomicInteger, putIfAbsent, compareAndSet.
- A transaction with row locking is used (SELECT ... FOR UPDATE).
- Files are opened safely: open with O_CREAT | O_EXCL, O_NOFOLLOW, fstat on the
  opened descriptor, mkstemp(), tempfile.NamedTemporaryFile(), Files.createTempFile().
- The code is single-threaded and the data is not shared between requests.

## Choosing the right CWE
1. Check of a file/resource state, then later use of it? -> CWE-367
2. Shared data changed by several threads/requests without synchronization? -> CWE-362
3. Predictable temporary file name, or a symlink in a shared directory is followed? -> CWE-367 (CWE-59 also acceptable)

## Vulnerable example (C): access() then open()
```c
if (access(report_path, W_OK) == 0) {          /* checks the real user's permission */
    int fd = open(report_path, O_WRONLY);       /* path may now be a symlink to /etc/shadow */
    write(fd, data, len);
}
```

## Fixed example (C)
```c
int fd = open(report_path, O_WRONLY | O_NOFOLLOW);
if (fd >= 0 && fstat(fd, &st) == 0 && st.st_uid == getuid()) {
    write(fd, data, len);
}
```

## Vulnerable example (Python): balance check and update
```python
@app.post("/withdraw")
def withdraw():
    amount = int(request.form["amount"])
    acc = Account.query.get(current_user.account_id)
    if acc.balance >= amount:          # two parallel requests both pass this check
        acc.balance -= amount
        db.session.commit()
```
Fix: one atomic statement: UPDATE accounts SET balance = balance - :a WHERE id = :id AND balance >= :a

## Vulnerable example (Java): shared counter in a servlet
```java
public class VisitServlet extends HttpServlet {
    private int visits = 0;
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) { visits++; }
}
```

## How to report
- LINE: the line that USES the resource after the check (open, write, update), and
  mention the check line in REASON.
- CWE: CWE-367 or CWE-362 as above.
- FIX: make check and use one atomic operation (locks, atomic SQL, transactions,
  O_EXCL/O_NOFOLLOW, fstat on the open descriptor, mkstemp).

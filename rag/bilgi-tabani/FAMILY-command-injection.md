# Command injection (OS commands and command arguments)

FAMILY: Command injection
LANGUAGES: Python, PHP, Java, JavaScript (Node.js), C, Ruby, Go
SEVERITY: Critical (attacker runs any command on the server)

## Members (pick the most specific one that fits)
- CWE-78: Improper Neutralization of Special Elements used in an OS Command
  Also called OS command injection or shell injection. Input reaches a command that
  is run by a SHELL, so ; | & $( ) ` and newlines start new commands.
  This is the usual answer for system(), os.system(), exec() with a shell.
- CWE-77: Improper Neutralization of Special Elements used in a Command
  General parent (also covers non-OS commands). Prefer CWE-78 for shell commands.
- CWE-88: Improper Neutralization of Argument Delimiters in a Command
  Also called argument injection. No shell is involved, but input becomes an
  extra OPTION of the program, for example a value that starts with "-" or "--".

## Look for
- C: system(), popen(), execl()/execlp() with "sh", "-c".
- Python: os.system(), os.popen(), subprocess.run/call/Popen/check_output with shell=True,
  commands built with f-strings, +, % or .format().
- PHP: system(), exec(), shell_exec(), passthru(), popen(), proc_open(), backticks `...`.
- Java: Runtime.getRuntime().exec(String) with concatenation, ProcessBuilder("sh", "-c", cmd).
- Node.js: child_process.exec() / execSync() with a template literal or +.
- Then check where the variable comes from: request parameters, form fields,
  file names, uploaded file metadata, environment variables, command-line arguments.

## Not a vulnerability when
- The program is started WITHOUT a shell and the input is a separate list element:
  subprocess.run(["convert", path, out]) (shell=False), execFile("convert", [path]),
  new ProcessBuilder("convert", path, out). This is safe from CWE-78
  (but check CWE-88 if the input can start with "-").
- The input comes from a fixed allow-list or is strictly validated
  (for example only [A-Za-z0-9._-] and not starting with "-").
- The whole command is a constant with no outside data.
- escapeshellarg() (PHP) or shlex.quote() (Python) is applied to each argument.

## Choosing the right CWE
1. Input goes through a shell? -> CWE-78
2. No shell, but input can add options ("-o", "--upload-pack=...")? -> CWE-88
3. A non-OS command language? -> CWE-77

## Vulnerable example (Python): archive tool
```python
def make_backup(folder):
    subprocess.run(f"tar -czf /backups/{folder}.tgz /data/{folder}", shell=True)
```
A folder name like `x; rm -rf /` runs a second command.

## Fixed example (Python)
```python
def make_backup(folder):
    if not re.fullmatch(r"[A-Za-z0-9_-]+", folder):
        raise ValueError("bad folder name")
    subprocess.run(["tar", "-czf", f"/backups/{folder}.tgz", f"/data/{folder}"])
```

## Vulnerable example (PHP)
```php
$host = $_GET['domain'];
echo shell_exec("nslookup " . $host);
```

## Vulnerable example (Node.js)
```javascript
const { exec } = require("child_process");
exec(`convert ${req.query.file} -resize 200x200 thumb.png`, done);
```

## Vulnerable example (Java)
```java
String cmd = "sh -c \"du -sh /home/" + user + "\"";
Process p = Runtime.getRuntime().exec(cmd);
```

## Vulnerable example (argument injection, CWE-88)
```python
# No shell, but repo can be "--upload-pack=touch /tmp/pwned"
subprocess.run(["git", "clone", repo, "/tmp/checkout"])
```
Fix: put "--" before user-supplied arguments (["git", "clone", "--", repo, ...])
and reject values that start with "-".

## How to report
- LINE: the line where the command string is built or executed with the input.
- CWE: CWE-78 (shell command), CWE-88 (argument injection) or CWE-77 (other commands).
- FIX: avoid the shell; pass arguments as a list; validate input with an allow-list;
  if a shell is unavoidable, quote every argument.

# Secrets and credentials (hard-coded, stored or sent unprotected)

FAMILY: Credential and secret handling
LANGUAGES: All (Python, Java, JavaScript, PHP, C, C#, Go, configuration files)
SEVERITY: High (anyone who reads the code or the traffic gets the account)

## Members (pick the most specific one that fits)
- CWE-798: Use of Hard-coded Credentials
  Also called hard-coded credentials. A password, API key, token, private key or
  connection string with a password is written directly in the source code.
- CWE-259: Use of Hard-coded Password
  The hard-coded secret is specifically a password (CWE-798 is also acceptable).
- CWE-312: Cleartext Storage of Sensitive Information
  Passwords, tokens, card numbers or personal data are saved without protection
  (database column, file, browser localStorage, cookie).
- CWE-522: Insufficiently Protected Credentials
  Credentials are stored or sent in a weak way: base64 "encoding", reversible
  encryption with a fixed key, passwords in URLs or query strings.
- CWE-319: Cleartext Transmission of Sensitive Information
  Secrets travel over an unencrypted channel: http://, ftp://, telnet, SMTP without TLS.
- CWE-732: Incorrect Permission Assignment for Critical Resource
  A file with secrets (or any critical file) is created readable or writable by
  everyone: chmod 777 / 0o666, umask(0), world-readable key files.

## Look for
- Assignments of string literals to names like password, passwd, pwd, secret, token,
  api_key, apikey, access_key, private_key, client_secret, auth:
  DB_PASSWORD = "Winter2024!", String apiKey = "sk_live_...".
- Literals passed directly to login or connect functions:
  connect(user="app", password="...") , DriverManager.getConnection(url, "root", "..."),
  new PDO($dsn, 'admin', '...'), mysql_real_connect(..., "root", "...", ...).
- Strings that look like keys: "-----BEGIN PRIVATE KEY-----", "AKIA..." (AWS),
  "ghp_..." (GitHub), "sk_live_..." , long random-looking base64/hex values.
- Passwords saved as-is: INSERT INTO users (name, password) VALUES (?, ?) with the raw
  password, localStorage.setItem("token", ...), writing passwords to a file.
- http:// URLs used for login, payment or API calls with tokens; credentials in URLs
  ("https://user:pass@host", "?password=").
- chmod(path, 0777), os.chmod(path, 0o666), umask(0), open(..., 0666) for key or config files.

## Not a vulnerability when
- The secret is read at runtime: os.environ["DB_PASSWORD"], System.getenv("API_KEY"),
  process.env.API_KEY, a secrets manager, a config file outside the repository.
- The value is an obvious placeholder or empty: "changeme" in an example file,
  "", "<YOUR_API_KEY>", "xxx" (still worth a note in production code, but not a finding).
- Passwords are stored only as a slow salted hash (bcrypt, scrypt, argon2, PBKDF2).
- The URL is http:// but only to localhost or for non-sensitive data.

## Choosing the right CWE
1. Secret written in the source? -> CWE-798 (a password: CWE-259 also acceptable)
2. Secret saved in plain text? -> CWE-312 (passwords stored with a fast hash: see the crypto family, CWE-916)
3. Secret protected only by encoding/fixed-key encryption or put in a URL? -> CWE-522
4. Secret sent over http/ftp/telnet? -> CWE-319
5. File permissions too open? -> CWE-732

## Vulnerable example (Python)
```python
import psycopg2
conn = psycopg2.connect(host="db.internal", user="billing", password="S3cure!Billing")
```

## Fixed example (Python)
```python
import os, psycopg2
conn = psycopg2.connect(host="db.internal", user="billing", password=os.environ["BILLING_DB_PASSWORD"])
```

## Vulnerable example (Java)
```java
private static final String SMTP_PASSWORD = "mailer-2023";
transport.connect("smtp.corp.local", "noreply", SMTP_PASSWORD);
```

## Vulnerable example (JavaScript): token over plain HTTP and in localStorage
```javascript
localStorage.setItem("authToken", token);
fetch("http://api.example.com/v1/payments", { headers: { Authorization: `Bearer ${token}` } });
```

## Vulnerable example (C): key file readable by everyone
```c
FILE *f = fopen("/etc/app/private.key", "w");
fputs(key_pem, f);
fclose(f);
chmod("/etc/app/private.key", 0666);
```

## How to report
- LINE: the line that contains the secret literal, stores/sends the secret, or sets the permissions.
- CWE: CWE-798, CWE-259, CWE-312, CWE-522, CWE-319 or CWE-732 as above.
- FIX: read secrets from the environment or a secrets manager; store passwords only as
  slow salted hashes; use HTTPS/TLS; give key files owner-only permissions (0600).

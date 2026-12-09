# Information exposure (error messages, logs, responses, debug mode)

FAMILY: Sensitive information exposure
LANGUAGES: All (Python, Java, JavaScript, PHP, C#, C)
SEVERITY: Low to high (depends on what leaks: stack traces and versions help attackers,
passwords and personal data are a direct breach)

## Members (pick the most specific one that fits)
- CWE-209: Generation of Error Message Containing Sensitive Information
  Error details go to the user: stack traces, SQL errors, file paths, internal hostnames,
  library versions.
- CWE-532: Insertion of Sensitive Information into Log File
  Passwords, tokens, session IDs, card numbers or personal data are written to logs.
- CWE-200: Exposure of Sensitive Information to an Unauthorized Actor
  General: a response, file or endpoint reveals data the caller should not see
  (password hashes in an API response, other users' emails, debug pages,
  framework debug mode such as Flask debug=True, which is CWE-489 Active Debug Code).
- CWE-548: Exposure of Information Through Directory Listing
  The server shows the list of files in a folder (log files, backups, keys, uploads), so
  anyone can find and download files that were never linked.

## Look for
- Exception text sent in responses:
  return str(e) / traceback.format_exc() in Flask or Django views,
  e.printStackTrace(response.getWriter()), response.getWriter().println(e.getMessage()),
  res.status(500).send(err.stack) or res.json({ error: err }),
  die(mysqli_error($conn)), echo $e->getMessage(), ini_set('display_errors', 1).
- Log calls that include secrets:
  logger.info(f"login {username} {password}"), log.debug("token=" + token),
  console.log(req.body) on login or payment routes, printf/syslog with passwords.
- Responses that return whole database objects: return jsonify(user.__dict__),
  res.json(user) where user includes passwordHash, apiKey or other users' data.
- app.run(debug=True), DEBUG = True in production settings, phpinfo(), exposed
  /debug or /actuator endpoints.
- Directory listing switched on: serveIndex(...) in Express, autoindex on (nginx),
  Options +Indexes (Apache), listing handlers on folders such as logs/, ftp/, backup/, uploads/.

## Not a vulnerability when
- The user gets a generic message ("Something went wrong", an error ID) and the details
  are logged on the server only.
- Logged data is masked or excluded (password fields removed, only the last 4 digits of a card).
- The response is built from an explicit list of safe fields (a DTO or serializer with
  only public fields).
- Debug mode is enabled only in a development configuration that is clearly not used in production.

## Choosing the right CWE
1. Exception or system details shown to the user? -> CWE-209
2. Secrets or personal data written to logs? -> CWE-532
3. A folder's file list is shown to visitors? -> CWE-548
4. Other leaks (response fields, debug pages, debug mode)? -> CWE-200

## Vulnerable example (Python, Flask): error details to the client
```python
@app.post("/import")
def import_csv():
    try:
        rows = parse_upload(request.files["data"])
    except Exception:
        return traceback.format_exc(), 500
```

## Fixed example (Python)
```python
@app.post("/import")
def import_csv():
    try:
        rows = parse_upload(request.files["data"])
    except Exception:
        app.logger.exception("import failed")
        return {"error": "Import failed"}, 500
```

## Vulnerable example (Java): password in the log
```java
log.info("Login attempt user=" + username + " password=" + password);
```

## Vulnerable example (Node.js): whole user object in the response
```javascript
app.get("/api/me", requireAuth, async (req, res) => {
  const user = await User.findById(req.user.id);
  res.json(user);                       // includes passwordHash and resetToken
});
```

## Vulnerable example (PHP)
```php
$result = mysqli_query($conn, $sql) or die("Query failed: " . mysqli_error($conn));
```

## How to report
- LINE: the line that sends the error/data to the client or writes the secret to the log.
- CWE: CWE-209, CWE-532 or CWE-200 as above.
- FIX: show generic errors and log details server-side; never log secrets (mask them);
  return only the fields the client needs; disable debug mode in production.

# Path traversal (file paths controlled by input)

FAMILY: Path traversal
LANGUAGES: All (Python, PHP, Java, JavaScript, C, C#, Go)
SEVERITY: High (reading or overwriting files outside the intended folder)

## Members (pick the most specific one that fits)
- CWE-22: Improper Limitation of a Pathname to a Restricted Directory
  Also called path traversal or directory traversal. Input is used to build a path
  inside a base folder, but "../" or an absolute path lets it escape that folder.
  This is the usual answer.
- CWE-23: Relative Path Traversal
  The escape uses relative sequences such as "../" (also "Zip Slip" when extracting archives).
- CWE-36: Absolute Path Traversal
  The escape uses an absolute path such as "/etc/passwd" or "C:\Windows\...".
- CWE-73: External Control of File Name or Path
  Input fully controls a file name or path (there may be no base folder at all).

## Look for
- File operations whose path contains input:
  Python open(), send_file(), os.path.join(BASE, name);
  PHP fopen(), file_get_contents(), readfile(), include/require, unlink(), file_put_contents();
  Java new File(base, name), Paths.get(...), FileInputStream;
  Node.js fs.readFile / createReadStream / sendFile with path.join(...);
  C fopen(), open().
- Paths built by concatenation: BASE + "/" + name, $dir . $file.
- Archive extraction (zip, tar) that writes entries using their stored names (Zip Slip).
- Note: os.path.join(BASE, "/etc/passwd") and path.join in some cases return the
  absolute path and ignore BASE.

## Not a vulnerability when
- The path is resolved and then CHECKED to be inside the base folder:
  real = os.path.realpath(os.path.join(BASE, name)); real.startswith(BASE + os.sep)
  (compare with a trailing separator, otherwise "/data/files2" passes a "/data/files" check).
- Only the base name is used: os.path.basename(name), Path(name).getFileName().
- The file name is taken from a fixed allow-list or is an ID mapped to a stored path.
- The input is checked to contain only safe characters (no "/", "\", "..") before use.

## Choosing the right CWE
1. Input escapes a base folder? -> CWE-22 (CWE-23 for "../", CWE-36 for absolute paths)
2. Input fully decides the file path (no base folder)? -> CWE-73
3. PHP include/require of a user-chosen file? -> often labelled CWE-98; CWE-22 is also acceptable.

## Vulnerable example (Python, Flask): download endpoint
```python
UPLOADS = "/srv/app/uploads"

@app.route("/download")
def download():
    name = request.args.get("name")
    return send_file(os.path.join(UPLOADS, name))   # name = "../../etc/passwd"
```

## Fixed example (Python)
```python
@app.route("/download")
def download():
    name = request.args.get("name", "")
    full = os.path.realpath(os.path.join(UPLOADS, name))
    if not full.startswith(UPLOADS + os.sep):
        abort(400)
    return send_file(full)
```

## Vulnerable example (Java)
```java
String report = request.getParameter("report");
File f = new File("/opt/reports/" + report);
Files.copy(f.toPath(), response.getOutputStream());
```

## Vulnerable example (Node.js)
```javascript
app.get("/avatar", (req, res) => {
  res.sendFile(path.join(__dirname, "avatars", req.query.img));
});
```

## Vulnerable example (Zip Slip, Python)
```python
with zipfile.ZipFile(upload) as z:
    for entry in z.namelist():
        with open(os.path.join(dest, entry), "wb") as out:   # entry = "../../.bashrc"
            out.write(z.read(entry))
```

## How to report
- LINE: the line where the path is built from input, or where the file operation uses it.
- CWE: CWE-22 (or CWE-23 / CWE-36 / CWE-73 as above).
- FIX: resolve the real path and check it stays inside the base folder;
  use basename or an allow-list of file names.

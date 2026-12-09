# CWE-434: Unrestricted Upload of File with Dangerous Type

FAMILY: Unrestricted file upload
ALSO CALLED: Unrestricted File Upload
LANGUAGES: PHP, Python, Java, JavaScript (Node.js), C#
SEVERITY: Critical when the file can be executed (web shell), high otherwise

## Summary
Users can upload a file whose type is dangerous, and the server stores it where it
can be executed or served as active content. Classic case: uploading shell.php into
a folder that the web server runs as PHP, then opening /uploads/shell.php.

## Look for
- PHP: move_uploaded_file($_FILES['f']['tmp_name'], "uploads/" . $_FILES['f']['name'])
  into a folder under the web root.
- Python: f.save(os.path.join(UPLOAD_DIR, f.filename)) in Flask, files saved under static/.
- Node.js: multer diskStorage with filename: file.originalname into a public/ folder.
- Java: part.write(uploadDir + part.getSubmittedFileName()) inside the web application
  folder (JSP files there can run).
- Weak type checks that attackers bypass:
  - checking only the client-sent Content-Type ($_FILES['f']['type'], file.mimetype);
  - a blocklist (".php" blocked but .phtml, .php5, .phar, .PhP, .jsp, .aspx, .htaccess allowed);
  - substring checks (strpos($name, ".jpg") accepts "shell.jpg.php");
  - checking only that the file looks like an image (getimagesize) but keeping the original extension.

## Not a vulnerability when
- The extension is taken from the LAST part of the name, lower-cased and checked
  against an allow-list (png, jpg, pdf ...), and ideally the content type is checked too.
- The server generates its own random file name instead of using the uploaded name.
- Files are stored outside the web root or in a place where scripts never run, and
  are served with a safe content type or Content-Disposition: attachment.
- Note: secure_filename() (Flask) only fixes path problems; it does NOT check the type.

## Choosing the right CWE
1. Dangerous file type can be stored where it runs or is served? -> CWE-434
2. The uploaded file name contains "../" and is used in the path? -> CWE-22
   (report both CWE-434 and CWE-22 when both are true).
3. Uploaded HTML or SVG is shown in the browser and runs JavaScript? -> CWE-79
4. Only missing size limit (disk or memory exhaustion)? -> CWE-400 / CWE-770

## Vulnerable example (PHP): avatar upload with a Content-Type check
```php
if ($_FILES['avatar']['type'] === 'image/png') {
    move_uploaded_file($_FILES['avatar']['tmp_name'],
                       __DIR__ . "/public/avatars/" . $_FILES['avatar']['name']);
}
```

## Fixed example (PHP)
```php
$allowed = ['png' => 'image/png', 'jpg' => 'image/jpeg'];
$ext  = strtolower(pathinfo($_FILES['avatar']['name'], PATHINFO_EXTENSION));
$mime = (new finfo(FILEINFO_MIME_TYPE))->file($_FILES['avatar']['tmp_name']);
if (!isset($allowed[$ext]) || $allowed[$ext] !== $mime) {
    http_response_code(400);
    exit;
}
$name = bin2hex(random_bytes(16)) . "." . $ext;
move_uploaded_file($_FILES['avatar']['tmp_name'], "/var/app-data/avatars/" . $name);
```

## Vulnerable example (Python, Flask)
```python
@app.post("/attachments")
def upload():
    f = request.files["doc"]
    f.save(os.path.join("static/attachments", f.filename))   # also CWE-22
```

## Vulnerable example (Node.js, multer)
```javascript
const storage = multer.diskStorage({
  destination: "public/uploads",
  filename: (req, file, cb) => cb(null, file.originalname),
});
```

## How to report
- LINE: the line that stores the uploaded file (move_uploaded_file, save, write),
  and mention the weak check line if there is one.
- CWE: CWE-434 Unrestricted Upload of File with Dangerous Type
- FIX: allow-list extensions and check the content; generate a random name;
  store outside the web root where files cannot be executed.

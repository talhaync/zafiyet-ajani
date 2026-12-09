# Web session problems: CSRF, session fixation, cookie trust and cookie flags

FAMILY: Session and request integrity
LANGUAGES: PHP, Python, Java, JavaScript (Node.js), C#
SEVERITY: High for CSRF and session fixation; medium for trusting cookies; low for missing cookie flags

## Members (pick the most specific one that fits)
- CWE-352: Cross-Site Request Forgery
  Also called CSRF or XSRF. A request that CHANGES something (money transfer, email or
  password change, delete) is accepted only because the browser sent the session
  cookie. No CSRF token or origin check, so another website can send the request for the victim.
- CWE-384: Session Fixation
  After login the application keeps the same session ID it had before login, so an
  attacker who planted that ID shares the logged-in session.
- CWE-565: Reliance on Cookies without Validation and Integrity Checking
  A security decision uses a cookie value the user can edit (role=admin, user_id=7,
  is_paid=1) without a server-side session or a checked signature.
- CWE-1004: Sensitive Cookie Without 'HttpOnly' Flag
  A session or auth cookie can be read by JavaScript (makes XSS worse).
- CWE-614: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute
  A session or auth cookie can be sent over plain HTTP.
  (A missing or None SameSite attribute on such a cookie is CWE-1275.)

## Look for
- CSRF: POST/PUT/PATCH/DELETE handlers, or GET handlers that change data, that use
  cookie-based sessions and never check a token: PHP handlers that only check
  $_SESSION['user']; Flask apps without CSRFProtect / Flask-WTF; Express apps without
  CSRF middleware; Django views with @csrf_exempt; Spring http.csrf().disable() or
  csrf(c -> c.disable()) in a browser application.
- Session fixation: login code that stores the user in the session without
  session_regenerate_id(true) (PHP), request.changeSessionId() or invalidate + new
  session (Java), req.session.regenerate() (Express); session IDs accepted from the URL.
- Cookie trust: if request.cookies.get("role") == "admin", $_COOKIE['user_id'] used to
  load an account, isAdmin read from a cookie.
- Cookie flags: setcookie("session", $token) without options; res.cookie("sid", id)
  without { httpOnly: true, secure: true }; new Cookie("auth", token) without
  setHttpOnly(true) / setSecure(true); SESSION_COOKIE_SECURE = False in production settings.

## Not a vulnerability when
- CSRF: a per-session token is sent in the form or header and compared with
  hash_equals / a framework check; or the API authenticates with an
  Authorization: Bearer header instead of cookies; or the endpoint only reads data.
- Session fixation: the session ID is regenerated right after a successful login.
- Cookie trust: the cookie only holds a random session ID and all decisions use
  server-side data, or the cookie is signed and the signature is verified.
- Cookie flags: the cookie is not sensitive (theme=dark, language=tr).
  Report missing flags only for session, auth or other sensitive cookies.

## Choosing the right CWE
1. State-changing request with cookie auth and no token check? -> CWE-352
2. Same session ID before and after login? -> CWE-384
3. Security decision from an editable cookie value? -> CWE-565
4. Sensitive cookie missing HttpOnly -> CWE-1004; missing Secure -> CWE-614.
   These are lower severity: report them after more serious problems.

## Vulnerable example (PHP): change email without a token (CWE-352)
```php
session_start();
if (isset($_SESSION['uid']) && $_SERVER['REQUEST_METHOD'] === 'POST') {
    update_email($_SESSION['uid'], $_POST['email']);
}
```

## Fixed example (PHP)
```php
session_start();
if (!hash_equals($_SESSION['csrf'] ?? '', $_POST['csrf'] ?? '')) {
    http_response_code(403);
    exit;
}
update_email($_SESSION['uid'], $_POST['email']);
```

## Vulnerable example (PHP): login without new session ID (CWE-384)
```php
if (password_verify($_POST['pw'], $row['hash'])) {
    $_SESSION['uid'] = $row['id'];          // fix: session_regenerate_id(true); first
}
```

## Vulnerable example (Python): role from a cookie (CWE-565)
```python
if request.cookies.get("role") == "admin":
    return render_template("admin.html", users=all_users())
```

## Vulnerable example (Node.js): session cookie without flags (CWE-1004, CWE-614)
```javascript
res.cookie("sid", sessionId);
// fix: res.cookie("sid", sessionId, { httpOnly: true, secure: true, sameSite: "lax" });
```

## How to report
- LINE: CSRF - the handler line that performs the change; fixation - the login line
  that sets the user in the session; cookie trust - the line that reads the cookie for
  the decision; flags - the line that sets the cookie.
- CWE: CWE-352, CWE-384, CWE-565, CWE-1004 or CWE-614 as above.
- FIX: CSRF tokens (or SameSite cookies plus no state changes on GET); regenerate the
  session ID at login; keep security data on the server; set HttpOnly, Secure and SameSite.

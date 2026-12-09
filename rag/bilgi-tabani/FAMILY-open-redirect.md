# CWE-601: URL Redirection to Untrusted Site

FAMILY: Open redirect
ALSO CALLED: Open Redirect, Unvalidated Redirect
LANGUAGES: Python, PHP, Java, JavaScript (Node.js and browser), C#
SEVERITY: Medium (phishing with a trusted domain, stealing tokens in login flows)

## Summary
The application sends the user's browser to a URL taken from input, for example
https://shop.example/login?next=https://evil.example. The link looks trusted because
it starts with the real domain.

## Look for
- Server side redirects with input:
  Python Flask redirect(request.args.get("next")), Django HttpResponseRedirect(request.GET["next"]);
  PHP header("Location: " . $_GET['url']);
  Java response.sendRedirect(request.getParameter("returnUrl")), Spring "redirect:" + param;
  Node.js res.redirect(req.query.to).
- Browser side: location.href = ..., window.location = ..., location.assign(...)
  with a value from location.search, location.hash or postMessage.
- Typical parameter names: next, return, returnUrl, redirect, redirect_uri, continue, url, to, dest.
- Weak checks that do not help:
  url.startswith("https://shop.example") (passes https://shop.example.evil.net),
  "shop.example" in url, checking only the scheme, or only blocking "http://".

## Not a vulnerability when
- The target is chosen from a fixed list or mapped from an ID (?page=orders -> "/orders").
- The value is checked to be a relative path on the same site: it starts with "/",
  does not start with "//" or "/\", and has no scheme or host after parsing.
- A framework helper checks the host, for example Django
  url_has_allowed_host_and_scheme(url, allowed_hosts={request.get_host()}).
- The parsed host is compared with an exact allow-list of hosts.

## Do not confuse with
- CWE-918 (SSRF): the SERVER fetches the URL itself.
- CWE-79 (XSS): in browser code, location = "javascript:..." runs script; report
  CWE-79 if the value can be a javascript: URL, CWE-601 for redirects to other sites.

## Vulnerable example (Python, Flask): after login
```python
@app.post("/login")
def login():
    if check_password(request.form["user"], request.form["password"]):
        return redirect(request.args.get("next", "/"))
```

## Fixed example (Python)
```python
def safe_next(target):
    target = target or ""
    parts = urlparse(target)
    if (not parts.scheme and not parts.netloc and target.startswith("/")
            and not target.startswith(("//", "/\\"))):
        return target
    return "/"

return redirect(safe_next(request.args.get("next")))
```

## Vulnerable example (PHP): logout
```php
session_destroy();
header("Location: " . $_GET['return']);
exit;
```

## Vulnerable example (Java)
```java
response.sendRedirect(request.getParameter("continue"));
```

## Vulnerable example (Node.js): weak prefix check
```javascript
const to = req.query.to;
if (to.startsWith("https://shop.example")) {   // https://shop.example.evil.net passes
  return res.redirect(to);
}
```

## How to report
- LINE: the line that performs the redirect with the user-controlled value.
- CWE: CWE-601 URL Redirection to Untrusted Site (Open Redirect)
- FIX: allow only relative paths or an exact allow-list of hosts; map IDs to fixed URLs.

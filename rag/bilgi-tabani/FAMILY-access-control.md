# Access control (missing or wrong authentication and authorization)

FAMILY: Broken access control
LANGUAGES: All web and server code (Python, JavaScript, Java, PHP, C#, Go)
SEVERITY: High to critical (reading or changing other users' data, admin actions by anyone)

## Members (pick the most specific one that fits)
- CWE-306: Missing Authentication for Critical Functionality
  A sensitive action (delete users, change settings, export data, admin pages) can be
  used without logging in at all.
- CWE-862: Missing Authorization
  The user is logged in, but the code never checks whether THIS user may do this action
  (any logged-in user can call an admin function).
- CWE-863: Incorrect Authorization
  There is a check, but it is wrong: it checks the wrong role, trusts a value the client
  sends (role=admin in the request), or can be bypassed.
- CWE-639: Authorization Bypass Through User-Controlled Key
  Also called IDOR (Insecure Direct Object Reference). The user sends an ID
  (/invoices/1043) and the code loads that record without checking that it belongs to the user.
- CWE-287: Improper Authentication
  The login itself is broken: password not really checked, token signature not
  verified, authentication that can be skipped.
- CWE-307: Improper Restriction of Excessive Authentication Attempts
  A login or PIN check can be tried an unlimited number of times (brute force).
- CWE-501: Trust Boundary Violation
  Data from the request (parameters, headers, cookies) is stored in a trusted place such as
  the session or the application context without validation, so later code treats it as
  trusted (for example as the logged-in user's id or role).
- CWE-348: Use of Less Trusted Source
  A security decision uses a value the client can set although a trusted one exists:
  rate limiting or IP allow-lists keyed on X-Forwarded-For / X-Real-IP instead of the
  connection address, so a client gets unlimited tries by sending a new header value.
  (General parents: CWE-284 Improper Access Control, CWE-285 Improper Authorization.)

## Look for
- Route handlers that load, change or delete a record using an ID from the request
  (path, query, body) and never compare the record's owner with the current user:
  Invoice.query.get(invoice_id), findById(req.params.id), repository.findById(id),
  "SELECT ... WHERE id = ?" without "AND user_id = ?".
- Admin or sensitive routes without the authentication decorator or middleware the
  rest of the code uses (@login_required, @PreAuthorize, [Authorize], requireAuth,
  is_admin checks).
- Role or permission taken from the request: request.form["role"], $_GET['admin'],
  req.body.isAdmin, a hidden form field, a header the client can set.
- Token checks that do not verify: jwt.decode(token, options={"verify_signature": False}),
  algorithms=["none"], comparing a token only by its length or prefix.
- Login functions with no attempt counter, delay or lockout.
- session.setAttribute(...) / request.getSession().putValue(...) / session[...] = ... /
  $_SESSION[...] = ... with a value (or key) taken from the request without validation.
- Rate limiters or IP checks that read headers['x-forwarded-for'] or X-Real-IP themselves
  (or trust every proxy) instead of the real client address.

## Not a vulnerability when
- The query or check includes the current user: WHERE id = ? AND owner_id = ?,
  if invoice.owner_id != current_user.id: abort(403).
- The route has the same authentication/authorization decorator or middleware as the
  other protected routes, or the whole router/app is protected.
- The endpoint is meant to be public (login, register, health check, public catalog).
- Note: report only what the shown code proves. If authentication clearly happens in
  code that is not shown (for example a global middleware is registered), do not report it.

## Choosing the right CWE
1. Sensitive action with no login check at all? -> CWE-306
2. Logged in, but no permission/role check? -> CWE-862
3. A check exists but trusts client data or checks the wrong thing? -> CWE-863
4. Record loaded by a user-supplied ID without an ownership check? -> CWE-639
5. Login or token verification itself is broken? -> CWE-287 (signature not verified: CWE-347)
6. Unlimited login attempts? -> CWE-307
7. Rate limit or IP check keyed on a header the client can set? -> CWE-348
8. Request data stored in the session or another trusted store without validation? -> CWE-501

## Vulnerable example (Python, Flask): IDOR
```python
@app.get("/invoices/<int:invoice_id>/pdf")
@login_required
def invoice_pdf(invoice_id):
    invoice = Invoice.query.get_or_404(invoice_id)     # any user can read any invoice
    return send_file(invoice.pdf_path)
```

## Fixed example (Python)
```python
@app.get("/invoices/<int:invoice_id>/pdf")
@login_required
def invoice_pdf(invoice_id):
    invoice = Invoice.query.filter_by(id=invoice_id, owner_id=current_user.id).first_or_404()
    return send_file(invoice.pdf_path)
```

## Vulnerable example (Node.js, Express): admin route without middleware
```javascript
app.get("/orders", requireAuth, listMyOrders);
app.delete("/admin/users/:id", async (req, res) => {        // no requireAuth, no role check
  await User.deleteOne({ _id: req.params.id });
  res.sendStatus(204);
});
```

## Vulnerable example (PHP): role from the request
```php
if ($_POST['role'] === 'admin') {
    delete_product($_POST['product_id']);
}
```

## Vulnerable example (Java): token not verified
```java
String[] parts = token.split("\\.");
String payload = new String(Base64.getUrlDecoder().decode(parts[1]));
String userId = new JSONObject(payload).getString("sub");   // signature never checked
```

## How to report
- LINE: the line that performs the unprotected action or loads the record by the
  user-supplied ID (or the route definition that lacks the check).
- CWE: CWE-306, CWE-862, CWE-863, CWE-639, CWE-287 or CWE-307 as above.
- FIX: check authentication and the user's permission on the server for every
  sensitive action; filter records by the current user; verify token signatures;
  limit login attempts.

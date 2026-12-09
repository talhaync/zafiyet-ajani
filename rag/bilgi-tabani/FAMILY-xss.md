# Cross-site scripting (XSS) and output encoding

FAMILY: Cross-site scripting
LANGUAGES: PHP, JavaScript (browser and Node.js), Java, Python, C#, any web code
SEVERITY: High (stealing sessions, acting as the victim, changing the page)

## Members (pick the most specific one that fits)
- CWE-79: Improper Neutralization of Input During Web Page Generation
  Also called cross-site scripting or XSS (reflected, stored, DOM-based).
  This is the usual answer for any XSS.
- CWE-80: Improper Neutralization of Script-Related HTML Tags in a Web Page
  Also called basic XSS: input with <script> or HTML tags is placed in the page
  without escaping < > &. CWE-79 is also acceptable.
- CWE-116: Improper Encoding or Escaping of Output
  General output-encoding problem (wrong or missing escaping for the context).
  Prefer CWE-79 when the output is an HTML page.

## Types of XSS
- Reflected: a request parameter is written straight into the response.
- Stored: input is saved (database, file) and later shown to other users without escaping.
- DOM-based: browser JavaScript takes data from location.hash, location.search,
  document.referrer or postMessage and writes it with innerHTML, document.write, etc.

## Look for
- Server side: request data written into HTML without escaping:
  PHP echo/print with $_GET/$_POST/$_REQUEST/$_COOKIE or with a variable holding them;
  Java response.getWriter().print(request.getParameter(...));
  Python returning HTML strings built with f-strings or +;
  Node.js res.send / res.write with a template literal or + that contains input.
- Template engines with escaping turned off: {{ x | safe }} (Jinja2), {!! x !!} (Blade),
  <%- x %> (EJS), Markup(x), th:utext.
- Browser side: innerHTML, outerHTML, insertAdjacentHTML, document.write, jQuery .html(),
  React dangerouslySetInnerHTML with data from the URL or from the server.
- Input placed inside attributes or JavaScript blocks (href="...", onclick="...",
  <script>var x = '...'</script>). HTML escaping alone is not enough there.

## Not a vulnerability when
- The value is escaped for the right context before output:
  htmlspecialchars($x, ENT_QUOTES) (PHP), html.escape(x) (Python),
  StringEscapeUtils.escapeHtml4 / OWASP Encoder (Java), a library such as escape-html (Node).
- An auto-escaping template engine is used normally: {{ x }} in Jinja2/Twig,
  <%= x %> in EJS, JSX {x} in React.
- The browser code uses textContent, innerText or setAttribute for plain values.
- The response is sent as text/plain or application/json (not text/html) and is not
  rendered as HTML by the client.

## Do not confuse with
- CWE-94 / CWE-1336 (code or template injection on the SERVER): XSS code runs in the
  victim's BROWSER. If input becomes the server-side template itself, report CWE-1336.
- CWE-20 (Improper Input Validation): too general; report CWE-79 when input reaches HTML output.

## Vulnerable example (PHP): search page
```php
$q = $_GET['q'];
echo "<h2>Results for " . $q . "</h2>";
```

## Fixed example (PHP)
```php
$q = $_GET['q'] ?? '';
echo "<h2>Results for " . htmlspecialchars($q, ENT_QUOTES, 'UTF-8') . "</h2>";
```

## Vulnerable example (Java servlet)
```java
String city = request.getParameter("city");
response.getWriter().println("<p>Weather for " + city + "</p>");
```

## Vulnerable example (browser JavaScript, DOM-based)
```javascript
const tab = decodeURIComponent(location.hash.slice(1));
document.getElementById("title").innerHTML = "Section: " + tab;
```
Fix: document.getElementById("title").textContent = "Section: " + tab;

## Vulnerable example (Jinja2 template)
```html
<div class="bio">{{ user.bio | safe }}</div>   <!-- bio is written by the user -->
```

## How to report
- LINE: the line where the input is written into the HTML (or into innerHTML etc.).
  If a variable holding the input is built on one line and sent on another,
  report the building line and mention the sending line.
- CWE: CWE-79 (or CWE-80 for plain tag injection, CWE-116 for non-HTML output encoding).
- FIX: escape output for its context, use auto-escaping templates, use textContent
  in browser code.

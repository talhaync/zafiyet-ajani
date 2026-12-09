# CWE-918: Server-Side Request Forgery

FAMILY: Server-side request forgery
ALSO CALLED: SSRF
LANGUAGES: Python, PHP, Java, JavaScript (Node.js), Go, C (libcurl)
SEVERITY: High (reaching internal services, cloud metadata, reading local files)

## Summary
The server fetches a URL (or connects to a host) that the user chose. The request
comes from INSIDE the network, so the attacker can reach things they cannot reach
directly: http://127.0.0.1 admin pages, internal hosts (10.x, 192.168.x),
cloud metadata at http://169.254.169.254, or file:// and gopher:// URLs.

## Look for
- An outgoing request whose URL or host comes from input:
  Python requests.get/post(url), urllib.request.urlopen(url), httpx.get(url);
  PHP curl_init($url), curl_setopt($ch, CURLOPT_URL, $url), file_get_contents($url),
  fopen($url), getimagesize($url);
  Java new URL(u).openStream() / openConnection(), HttpClient with URI.create(u),
  RestTemplate.getForObject(u, ...), Jsoup.connect(u);
  Node.js fetch(url), axios.get(url), http.get(url), got(url);
  C curl_easy_setopt(curl, CURLOPT_URL, url).
- Partly controlled URLs: "http://" + host + "/status", f"https://{tenant}.api/...".
- Common features: link previews, "import image from URL", webhooks, PDF/HTML
  renderers, health checks, proxy endpoints.

## Not a vulnerability when
- The URL is fixed by the developer and the input is only a validated value inside it
  (for example a numeric ID: f"https://api.partner.com/items/{int(item_id)}").
- The URL is parsed and the scheme and host are compared with an exact allow-list
  (parts.hostname in ALLOWED_HOSTS), and redirects are disabled or re-checked.
- Note: these checks are NOT enough and the code stays vulnerable:
  substring checks ("partner.com" in url -> http://partner.com.evil.net),
  startswith on the raw string, and blocklists of "localhost" or "127.0.0.1"
  (bypassed with 127.1, [::1], decimal IPs, DNS names that point to 127.0.0.1, or redirects).

## Do not confuse with
- CWE-601 (open redirect): the USER'S BROWSER is sent to the URL; the server does not fetch it.
- CWE-611 (XXE): an XML entity makes the parser fetch a URL; report CWE-611 there.
- CWE-22 / CWE-73: input controls a local file path, not a URL.

## Vulnerable example (Python, Flask): link preview
```python
@app.post("/preview")
def preview():
    page = requests.get(request.json["url"], timeout=5)
    return {"title": extract_title(page.text)}
```

## Fixed example (Python)
```python
ALLOWED_HOSTS = {"images.partner-cdn.com", "static.partner-cdn.com"}

def fetch_allowed(url):
    parts = urlparse(url)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
        raise ValueError("host not allowed")
    return requests.get(url, timeout=5, allow_redirects=False)
```

## Vulnerable example (PHP): import avatar from URL
```php
$ch = curl_init($_POST['avatar_url']);
curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
$image = curl_exec($ch);
```

## Vulnerable example (Java): webhook test
```java
URL target = new URL(request.getParameter("hook"));
try (InputStream in = target.openStream()) { log.info(new String(in.readAllBytes())); }
```

## Vulnerable example (Node.js)
```javascript
const resp = await fetch(req.body.feedUrl);
res.json(await resp.json());
```

## How to report
- LINE: the line that sends the request with the user-controlled URL.
- CWE: CWE-918 Server-Side Request Forgery (SSRF)
- FIX: allow-list exact schemes and hosts after parsing the URL; do not follow
  redirects; block private and loopback addresses after DNS resolution.

from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse


class LanguageHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        params = parse_qs(urlparse(self.path).query)
        language = params.get("lang", ["en"])[0]
        language = language.replace("\r", "").replace("\n", "")
        self.send_response(204)
        self.send_header("Set-Cookie", "lang=" + language)
        self.end_headers()


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8000), LanguageHandler).serve_forever()

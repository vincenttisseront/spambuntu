"""Faux GitHub du banc (http://127.0.0.1:8099) : sert ce que tools/bench/github.py a déposé dans /bench/github."""
import http.server, json, os, re, urllib.parse

D = "/bench/github"


def read(name):
    with open(os.path.join(D, name), "rb") as fh:
        return fh.read()


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def answer(self):
        url = urllib.parse.urlsplit(self.path)
        query, path = urllib.parse.parse_qs(url.query), re.sub(r"^/repos/[^/]+/[^/]+", "", url.path)
        data = json.loads(read("depot.json"))
        if path == "/releases":
            return data["releases"]
        if path == "/branches":
            return [{"name": b} for b in data["branches"]]
        if path.startswith("/branches/"):
            return {"commit": data["branches"][urllib.parse.unquote(path[10:])][0]}
        if path == "/commits":
            return next(c for c in data["branches"].values() if c[0]["sha"] == query["sha"][0])[:int(query["per_page"][0])]
        if path == "/contents/VERSION":
            return read(query["ref"][0] + ".version")
        if path.startswith("/tarball/"):
            return read(path[9:] + ".tar.gz")
        return read(os.path.basename(path))

    def do_GET(self):
        try:
            code, body = 200, self.answer()
        except (OSError, KeyError, IndexError, StopIteration):
            code, body = 404, {"message": "Not Found"}
        body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("127.0.0.1", 8099), Handler).serve_forever()

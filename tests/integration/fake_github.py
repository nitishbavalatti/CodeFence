"""A local HTTPS stand-in for GitHub's GraphQL API, just enough for `gh pr comment`. Records every request."""
import http.server, json, ssl, threading, re

class FakeGitHub:
    def __init__(self, certdir, comment_limit=65536, fail_comment_with=None, port=443):
        self.requests, self.comments, self.limit, self.fail = [], [], comment_limit, fail_comment_with
        outer = self
        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def _send(self, code, obj):
                b = json.dumps(obj).encode(); self.send_response(code)
                self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
            def do_POST(self):
                n = int(self.headers.get("Content-Length", 0)); raw = self.rfile.read(n)
                try: body = json.loads(raw)
                except Exception: body = {"raw": raw[:200].decode("latin1")}
                q = body.get("query", "") if isinstance(body, dict) else ""
                outer.requests.append(dict(path=self.path, auth=self.headers.get("Authorization"), q=q[:80].replace("\n", " "), vars=body.get("variables") if isinstance(body, dict) else None))
                if "addComment" in q or "AddComment" in q or "CommentCreate" in q:
                    text = (body["variables"]["input"]).get("body", "")
                    if outer.fail: return self._send(200, {"errors": [{"message": outer.fail}]})
                    if len(text) > outer.limit: return self._send(200, {"errors": [{"type": "UNPROCESSABLE", "message": "Body is too long (maximum is 65536 characters)"}]})
                    outer.comments.append(text)
                    return self._send(200, {"data": {"addComment": {"commentEdge": {"node": {"url": "https://fake/pr/7#issuecomment-1"}}}}})
                if "pullRequest" in q:
                    pr = {"id": "PR_1", "number": 7, "title": "t", "state": "OPEN", "url": "https://fake/o/r/pull/7", "headRefName": "feature", "baseRefName": "main",
                          "headRepositoryOwner": {"login": "o"}, "headRepository": {"name": "r"}, "isCrossRepository": False, "maintainerCanModify": False,
                          "author": {"login": "u"}, "body": "", "closed": False, "isDraft": False, "mergeable": "MERGEABLE", "reviewDecision": "",
                          "comments": {"nodes": [], "totalCount": 0}}
                    return self._send(200, {"data": {"repository": {"pullRequest": pr, "id": "R1", "hasIssuesEnabled": True}}})
                return self._send(200, {"data": {}})
            do_GET = do_POST
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(f"{certdir}/cert.pem", f"{certdir}/key.pem")
        self.srv.socket = ctx.wrap_socket(self.srv.socket, server_side=True)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()

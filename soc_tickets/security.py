"""Checks applied to every request before any page code runs.

1. Host header must be an allowed name (stops DNS rebinding).
2. A browser POST must come from our own pages (Origin header).
3. The request body has a size limit.
4. Every response gets restrictive security headers.
"""
from urllib.parse import urlsplit

from starlette.responses import PlainTextResponse

MAX_BODY_BYTES = 2 * 1024 * 1024
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
SECURITY_HEADERS = [
    (b"content-security-policy",
     b"default-src 'none'; style-src 'self'; form-action 'self'; "
     b"base-uri 'none'; frame-ancestors 'none'"),
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"same-origin"),
    (b"cache-control", b"no-store"),
]


def host_name(netloc: str) -> str:
    """'localhost:8765' -> 'localhost', '[::1]:8765' -> '::1'."""
    try:
        return urlsplit("//" + netloc).hostname or ""
    except ValueError:
        return ""


def origin_netloc(origin: str) -> str | None:
    """'http://localhost:8765' -> 'localhost:8765'; None if it cannot be read."""
    try:
        return urlsplit(origin).netloc.lower()
    except ValueError:
        return None


class Guard:
    def __init__(self, app, allowed_hosts):
        self.app = app
        self.allowed_hosts = {host.lower() for host in allowed_hosts}

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                message["headers"] = list(message["headers"]) + SECURITY_HEADERS
            await send(message)

        async def refuse(status, text):
            await PlainTextResponse(text, status)(scope, receive, send_with_headers)

        headers = {k.decode("latin-1"): v.decode("latin-1") for k, v in scope["headers"]}
        host = headers.get("host", "")
        if host_name(host) not in self.allowed_hosts:
            return await refuse(400, "Host header not allowed")
        if scope["method"] not in ("GET", "HEAD"):
            origin = headers.get("origin")
            if origin is not None and origin_netloc(origin) != host.lower():
                return await refuse(403, "Cross-site request refused")

        # Read the body here so the limit also covers requests without Content-Length.
        body, more = b"", True
        while more:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body += message.get("body", b"")
            more = message.get("more_body", False)
            if len(body) > MAX_BODY_BYTES:
                return await refuse(413, "Request body too large")

        replayed = False

        async def receive_again():
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        await self.app(scope, receive_again, send_with_headers)

"""Bound request buffering before application-level body parsing."""

from __future__ import annotations

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send


class BodyLimitMiddleware:
    """Count actual ASGI body bytes before passing the request downstream.

    The server has already allocated each incoming chunk. This middleware
    bounds retained request data, not server-level allocation or concurrency.
    """

    def __init__(self, app: ASGIApp, max_bytes: int):
        if type(max_bytes) is not int or max_bytes <= 0:
            raise ValueError("max_bytes must be a positive integer")
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                raise RuntimeError("Unexpected ASGI request message")
            chunk = message.get("body", b"")
            if len(chunk) > self.max_bytes - len(body):
                response = JSONResponse(
                    {"detail": "request body too large"},
                    status_code=413,
                    headers={
                        "X-Content-Type-Options": "nosniff",
                        "X-Frame-Options": "DENY",
                        "Referrer-Policy": "no-referrer",
                        "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
                        "Cache-Control": "no-store",
                        "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
                    },
                )
                await response(scope, receive, send)
                return
            body.extend(chunk)
            if not message.get("more_body", False):
                break

        replayed = False

        async def bounded_receive():
            nonlocal replayed
            if not replayed:
                replayed = True
                payload = bytes(body)
                body.clear()
                return {"type": "http.request", "body": payload, "more_body": False}
            return await receive()

        await self.app(scope, bounded_receive, send)

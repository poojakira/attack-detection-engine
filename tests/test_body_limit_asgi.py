"""Direct ASGI tests: no database, network or credentials required."""

import asyncio

import pytest

pytest.importorskip("starlette")

from detection_engine.platform.body_limit import BodyLimitMiddleware


def exercise(chunks, *, limit=4, headers=None):
    calls = []
    sent = []
    messages = iter(
        {"type": "http.request", "body": chunk, "more_body": i < len(chunks) - 1}
        for i, chunk in enumerate(chunks)
    )

    async def receive():
        return next(messages)

    async def send(message):
        sent.append(message)

    async def downstream(scope, receive, send):
        calls.append(await receive())
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    scope = {"type": "http", "method": "POST", "path": "/", "headers": headers or []}
    asyncio.run(BodyLimitMiddleware(downstream, limit)(scope, receive, send))
    return calls, sent


@pytest.mark.parametrize("chunks", [[b"12345"], [b"12", b"345"], [b"1234", b"5"]])
def test_oversized_request_never_reaches_app(chunks):
    calls, sent = exercise(chunks, headers=[(b"content-length", b"1")])
    assert calls == []
    assert sent[0]["status"] == 413


@pytest.mark.parametrize("chunks", [[b"1234"], [b"12", b"34"], [b""]])
def test_bounded_request_is_replayed_exactly(chunks):
    calls, sent = exercise(chunks)
    assert calls == [{"type": "http.request", "body": b"".join(chunks), "more_body": False}]
    assert sent[0]["status"] == 200


@pytest.mark.parametrize("limit", [0, -1, True])
def test_invalid_limit(limit):
    with pytest.raises(ValueError, match="positive integer"):
        BodyLimitMiddleware(None, limit)

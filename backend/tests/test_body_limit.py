"""ASGI request-body limits with fragmented and disconnected clients."""
import unittest
from main import BodyLimit


class BodyLimitTests(unittest.IsolatedAsyncioTestCase):
    async def exercise(self, chunks, maximum=8):
        calls = []
        output = []
        incoming = iter(chunks)

        async def receive():
            return next(incoming)

        async def send(message):
            output.append(message)

        async def downstream(scope, receive, send):
            calls.append(await receive())

        middleware = BodyLimit(downstream, maximum=maximum)
        await middleware({"type": "http", "method": "POST"}, receive, send)
        return calls, output

    async def test_fragmented_body_is_replayed_once_at_limit(self):
        calls, output = await self.exercise([
            {"type": "http.request", "body": b"abcd", "more_body": True},
            {"type": "http.request", "body": b"efgh", "more_body": False},
        ])
        self.assertEqual(calls, [
            {"type": "http.request", "body": b"abcdefgh", "more_body": False},
        ])
        self.assertEqual(output, [])

    async def test_oversized_first_chunk_never_calls_app(self):
        calls, output = await self.exercise([
            {"type": "http.request", "body": b"x" * 9, "more_body": False},
        ])
        self.assertEqual(calls, [])
        self.assertEqual(output[0]["status"], 413)

    async def test_over_limit_across_chunks_never_calls_app(self):
        calls, output = await self.exercise([
            {"type": "http.request", "body": b"12345678", "more_body": True},
            {"type": "http.request", "body": b"9", "more_body": False},
        ])
        self.assertEqual(calls, [])
        self.assertEqual(output[0]["status"], 413)

    async def test_disconnected_request_is_not_forwarded(self):
        calls, output = await self.exercise([
            {"type": "http.request", "body": b"ab", "more_body": True},
            {"type": "http.disconnect"},
        ])
        self.assertEqual(calls, [])
        self.assertEqual(output, [])

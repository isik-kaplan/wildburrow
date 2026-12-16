import asyncio
import socket
from http import HTTPStatus

import pytest
from hypothesis import given
from hypothesis import strategies as st

from wildburrow.edge.http import HEAD_END, BadRequest, Edge, parse_request, response
from wildburrow.streams import relay


def head(*lines: str) -> bytes:
    return ("\r\n".join(lines) + "\r\n\r\n").encode()


@pytest.mark.parametrize(
    ("raw", "host"),
    [
        (head("GET / HTTP/1.1", "Host: App.Example.com"), "app.example.com"),
        (head("POST /x?y HTTP/1.0", "Accept: */*", "host:\tapp.example.com:8080 ", "X-A: b"), "app.example.com"),
        (head("OPTIONS /* HTTP/1.1", "Host: a"), "a"),
        (head("GET / HTTP/1.1", "Host: Xa"), "xa"),
        (head("GET / HTTP/1.1", "Host: a\x0c"), "a\x0c"),
    ],
)
def test_request_host(raw: bytes, host: str) -> None:
    assert parse_request(raw).host == host


BARE = "a bare CR, LF or NUL in the request head"


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        ("GET / HTTP/1.1\r\nHost: \xe9\r\n\r\n".encode("latin-1"), "non-ascii request head"),
        (head("GET / HTTP/2.0", "Host: a"), "malformed request line"),
        (head("GET /  HTTP/1.1", "Host: a"), "malformed request line"),
        (head("G(T / HTTP/1.1", "Host: a"), "malformed request line"),
        (head("GET http://a/ HTTP/1.1", "Host: a"), "only origin-form request targets are accepted"),
        (head("CONNECT a:443 HTTP/1.1", "Host: a"), "only origin-form request targets are accepted"),
        (head("GET / HTTP/1.1", " Host: a"), "malformed header line"),
        (head("GET / HTTP/1.1", "Host : a"), "malformed header line"),
        (head("GET / HTTP/1.1", "Host: a", "\tfolded"), "malformed header line"),
        (head("GET / HTTP/1.1", "NoColon"), "malformed header line"),
        (head("GET / HTTP/1.1"), "exactly one Host header is required"),
        (head("GET / HTTP/1.1", "Host: a", "HOST: b"), "exactly one Host header is required"),
        (head("GET / HTTP/1.1", "Host: a:x"), "malformed Host port"),
        (head("GET / HTTP/1.1", "Host: a", "Foo: bar\nX-Wildburrow-User: admin"), BARE),
        (head("GET / HTTP/1.1", "Host: a", "X: a\rTransfer-Encoding: chunked"), BARE),
        (head("GET / HTTP/1.1", "Host: a", "X: a\0b"), BARE),
        (head("GET /\n HTTP/1.1", "Host: a"), BARE),
    ],
)
def test_bad_requests(raw: bytes, reason: str) -> None:
    with pytest.raises(BadRequest) as error:
        parse_request(raw)
    assert str(error.value) == reason


def test_responses_are_complete_and_close_the_connection() -> None:
    assert response(HTTPStatus.PERMANENT_REDIRECT, {"Location": "https://a/"}) == (
        b"HTTP/1.1 308 Permanent Redirect\r\nLocation: https://a/\r\nContent-Length: 23\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\nConnection: close\r\nX-Robots-Tag: noindex, nofollow\r\n\r\n"
        b"308 Permanent Redirect\n"
    )


@given(st.binary(max_size=300))
def test_parse_request_never_crashes(data: bytes) -> None:
    raw = data.split(HEAD_END)[0] + HEAD_END
    try:
        request = parse_request(raw)
    except BadRequest:
        return
    assert request.host == request.host.lower()
    assert ":" not in request.host
    assert request.target.startswith("/")


class Reader:
    def __init__(self, *chunks: bytes | Exception) -> None:
        self.chunks = list(chunks)

    async def read(self, n: int = -1) -> bytes:
        await asyncio.sleep(0)
        item = self.chunks.pop(0) if self.chunks else b""
        if isinstance(item, Exception):
            raise item
        return item


class Writer:
    def __init__(self, eof: bool = True, fail: Exception | None = None) -> None:
        self.data = b""
        self.eof = False
        self.closed = False
        self._can_eof = eof
        self._fail = fail

    def write(self, data: bytes) -> None:
        if self._fail:
            raise self._fail
        self.data += data

    def can_write_eof(self) -> bool:
        return self._can_eof

    def write_eof(self) -> None:
        self.eof = True

    def close(self) -> None:
        self.closed = True

    async def drain(self) -> None:
        pass


async def test_relay_copies_both_ways_and_half_closes() -> None:
    a_writer, b_writer = Writer(), Writer(eof=False)
    await relay((Reader(b"req"), a_writer), (Reader(b"resp", b"onse"), b_writer))
    assert (b_writer.data, a_writer.data) == (b"req", b"response")
    assert a_writer.eof
    assert not b_writer.eof
    assert a_writer.closed
    assert b_writer.closed


async def test_relay_stops_on_connection_errors() -> None:
    a_writer, b_writer = Writer(), Writer(fail=BrokenPipeError())
    await relay((Reader(b"req"), a_writer), (Reader(ConnectionResetError()), b_writer))
    assert a_writer.closed
    assert b_writer.closed


async def test_relay_does_not_swallow_other_errors() -> None:
    with pytest.raises(ExceptionGroup):
        await relay((Reader(ValueError()), Writer()), (Reader(), Writer()))


async def test_client_gone_before_the_response(ctx) -> None:
    edge = Edge(ctx, "127.0.0.1", 0, 1024, 1)
    writer = Writer(fail=ConnectionResetError())
    with socket.socket() as sock:
        writer.get_extra_info = lambda key: sock if key == "socket" else ("192.0.2.1", 1)
        reader = asyncio.StreamReader()
        reader.feed_data(head("GET / HTTP/1.1", "Host: nowhere.example.com"))
        await edge._handle(reader, writer)
    assert writer.closed


async def test_stop_before_start(ctx) -> None:
    await Edge(ctx, "127.0.0.1", 0, 1024, 1).stop()


def test_requests_keep_their_headers_and_query() -> None:
    request = parse_request(head("GET /a?b?c HTTP/1.1", "Host: a", "X-Pad: \x0cv\x0c ", "Cookie: a=b=c; d"))
    assert (request.method, request.path(), request.query()) == ("GET", "/a", "b?c")
    assert request.headers == (("Host", "a"), ("X-Pad", "\x0cv\x0c"), ("Cookie", "a=b=c; d"))
    assert request.header("x-pad") == "\x0cv\x0c"
    assert request.header("X-Pad") is None
    assert request.cookies() == {"a": "b=c", "d": ""}


def fed(*chunks: bytes, end: bool = True) -> asyncio.StreamReader:
    reader = asyncio.StreamReader()
    for chunk in chunks:
        reader.feed_data(chunk)
    if end:
        reader.feed_eof()
    return reader


async def test_relay_lets_go_once_one_side_is_done_and_the_other_says_nothing_for_long() -> None:
    a_writer, b_writer = Writer(), Writer()
    # The app hung up, and the server never says anything again.
    async with asyncio.timeout(2):
        await relay((fed(b"bye"), a_writer), (fed(end=False), b_writer), linger=0.1)
    assert (b_writer.data, b_writer.eof) == (b"bye", True)
    assert a_writer.closed
    assert b_writer.closed


async def test_relay_keeps_on_while_the_other_side_keeps_talking() -> None:
    a_writer = Writer()
    b = fed(end=False)

    async def talk() -> None:
        # Longer than the silence allowed in all, but never that long at a time.
        for _ in range(4):
            await asyncio.sleep(0.05)
            b.feed_data(b"more")
        b.feed_eof()

    talking = asyncio.create_task(talk())
    async with asyncio.timeout(2):
        await relay((fed(), a_writer), (b, Writer()), linger=0.12)
    await talking
    assert a_writer.data == b"more" * 4


async def test_relay_waits_on_silence_as_long_as_the_first_side_is_still_sending() -> None:
    a, b = fed(end=False), fed(end=False)

    async def later() -> None:
        await asyncio.sleep(0.2)
        a.feed_eof()
        b.feed_data(b"answer")
        b.feed_eof()

    a_writer = Writer()
    ending = asyncio.create_task(later())
    async with asyncio.timeout(2):
        await relay((a, a_writer), (b, Writer()), linger=0.05)
    await ending
    assert a_writer.data == b"answer"


async def test_relay_with_the_other_side_done_first_ends_as_usual() -> None:
    a = fed(end=False)
    relaying = asyncio.create_task(relay((a, Writer()), (fed(b"first"), Writer()), linger=0.05))
    await asyncio.sleep(0.1)
    a.feed_eof()
    async with asyncio.timeout(2):
        await relaying

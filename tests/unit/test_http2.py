import asyncio
import contextlib
import gc
import logging
import socket
import ssl
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from datetime import timedelta
from http import HTTPStatus
from pathlib import Path

import pytest
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.errors import ErrorCodes
from h2.events import (
    ConnectionTerminated,
    DataReceived,
    InformationalResponseReceived,
    RequestReceived,
    ResponseReceived,
    StreamEnded,
    StreamReset,
    TrailersReceived,
)
from h2.settings import SettingCodes
from hyperframe.frame import GoAwayFrame

from tests.h2app import Answer, H2App
from tests.unit.test_certs import NOW, self_signed
from tests.unit.test_edge import running
from tests.unit.test_gate import HOME, OTHER, locked
from wildburrow.core.context import ServerContext
from wildburrow.core.errors import TunnelUnavailable
from wildburrow.core.locks import Entry
from wildburrow.core.types import Destination, Peer
from wildburrow.edge.app import Apps
from wildburrow.edge.exchange import BadMessage, ReadBody, Route
from wildburrow.edge.http2 import MAX_STREAMS, Http2, _Data, request_head, response_headers
from wildburrow.edge.messages import BadRequest, Request, response
from wildburrow.edge.watch import Watch
from wildburrow.store.record import IN, OUT, Recorder

PEER = Peer("192.0.2.7", 4321)
HOST = b"a.example.com"
OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
TIMEOUT = 2

type Script = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]


async def pair() -> tuple[tuple[asyncio.StreamReader, asyncio.StreamWriter], ...]:
    a, b = socket.socketpair()
    return await asyncio.open_connection(sock=a), await asyncio.open_connection(sock=b)


APPS: list[App] = []


@pytest.fixture(autouse=True)
async def apps_end() -> AsyncIterator[None]:
    """Every app's streams end with the test, closing the sockets the loop would otherwise leave to the collector."""
    yield
    tasks = [task for app in APPS for task in app.tasks]
    APPS.clear()
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


class App:
    """A tunnel whose every stream is served by `script`, counting the streams opened."""

    def __init__(self, script: Script, index: bool | None = None, http2: bool = False) -> None:
        self.script = script
        self.index = index
        self.http2 = http2
        self.opened = 0
        self.peers: list[Peer] = []
        self.tasks: list[asyncio.Task[None]] = []
        # The edge's ends of the tunnel streams.
        self.upstreams: list[asyncio.StreamWriter] = []
        APPS.append(self)

    async def open_stream(self, peer: Peer) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        self.peers.append(peer)
        self.opened += 1
        ours, theirs = await pair()
        self.upstreams.append(ours[1])
        self.tasks.append(asyncio.create_task(self._run(*theirs)))
        return ours

    async def _run(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            with contextlib.suppress(OSError, asyncio.IncompleteReadError):
                await self.script(reader, writer)
        finally:
            writer.close()


class Unavailable:
    async def open_stream(self, peer: Peer) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        raise TunnelUnavailable("gone")


def replying(*replies: bytes, seen: list[bytes] | None = None) -> Script:
    """An app reading one request head per reply, and answering it; then keeping the stream open."""

    async def script(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        for reply in replies:
            head = await reader.readuntil(b"\r\n\r\n")
            if seen is not None:
                seen.append(head)
            writer.write(reply)
            await writer.drain()
        await reader.read()

    return script


def echoing(seen: list[bytes]) -> Script:
    """An app keeping everything it's sent until the request ends, then answering it."""

    async def script(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        data = b""
        while not data.endswith(b"0\r\n\r\n") and not data.endswith(b"hello"):
            data += await reader.read(65536)
        seen.append(data)
        writer.write(OK)
        await writer.drain()
        await reader.read()

    return script


class Spy(Watch):
    def __init__(self) -> None:
        super().__init__(Recorder(), None)
        self.answers: list[tuple[str, Entry | None, int | None]] = []
        self.traffic: list[tuple[str, bytes]] = []

    def answered(self, request: Request, entry: Entry | None, status: int | None) -> None:
        self.answers.append((request.target, entry, status))

    def crossed(self, direction: str, data: bytes) -> None:
        self.traffic.append((direction, data))


@dataclass
class Reply:
    headers: dict[bytes, bytes] = field(default_factory=dict)
    informational: list[bytes] = field(default_factory=list)
    body: bytes = b""
    trailers: dict[bytes, bytes] = field(default_factory=dict)
    ended: bool = False
    reset: ErrorCodes | None = None

    @property
    def status(self) -> int:
        return int(self.headers[b":status"])


class Visitor:
    """A browser speaking HTTP/2 to the edge, by hand."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, window: int | None = None) -> None:
        self.reader, self.writer = reader, writer
        self.conn = H2Connection(H2Configuration(client_side=True, header_encoding=None))
        self.conn.initiate_connection()
        if window is not None:
            self.conn.update_settings({SettingCodes.INITIAL_WINDOW_SIZE: window})
        self.replies: dict[int, Reply] = {}
        self.read_window = window is None
        self.closed = False
        self.terminated: ErrorCodes | None = None

    async def flush(self) -> None:
        self.writer.write(self.conn.data_to_send())
        await self.writer.drain()

    async def ask(
        self, path: bytes = b"/", method: bytes = b"GET", *headers: tuple[bytes, bytes], body: bytes | None = None,
        end: bool = True,
    ) -> int:  # fmt: skip
        stream_id = self.conn.get_next_available_stream_id()
        pseudo = [(b":method", method), (b":path", path), (b":scheme", b"https"), (b":authority", HOST)]
        self.conn.send_headers(stream_id, pseudo + list(headers), end_stream=body is None and end)
        if body is not None:
            for start in range(0, max(len(body), 1), 16384):
                self.conn.send_data(
                    stream_id, body[start : start + 16384], end_stream=end and start + 16384 >= len(body)
                )
        await self.flush()
        return stream_id

    async def pump(self) -> None:
        data = await self.reader.read(65536)
        if not data:
            self.closed = True
            return
        for event in self.conn.receive_data(data):
            reply = self.replies.setdefault(getattr(event, "stream_id", 0) or 0, Reply())
            match event:
                case ResponseReceived(headers=headers):
                    reply.headers = dict(headers or [])
                case InformationalResponseReceived(headers=headers):
                    reply.informational.append(dict(headers or [])[b":status"])
                case TrailersReceived(headers=headers):
                    reply.trailers = dict(headers or [])
                case DataReceived(data=bytes(data), flow_controlled_length=int(size), stream_id=int(stream_id)):
                    reply.body += data
                    if self.read_window:
                        self.conn.acknowledge_received_data(size, stream_id)
                case StreamEnded():
                    reply.ended = True
                case StreamReset(error_code=code):
                    reply.reset = code
                case ConnectionTerminated(error_code=code):
                    self.terminated = code
        await self.flush()

    async def reply(self, stream_id: int) -> Reply:
        async with asyncio.timeout(TIMEOUT):
            while not ((found := self.replies.get(stream_id)) and (found.ended or found.reset is not None)):
                await self.pump()
                assert not self.closed
        return found

    async def get(self, *args: bytes, **options: object) -> Reply:
        return await self.reply(await self.ask(*args, **options))  # type: ignore[arg-type]


type Router = Callable[[Request, bytes, ReadBody], Awaitable[bytes | Route]]


def to(tunnel: Destination, entry: Entry | None = None) -> Router:
    async def route(request: Request, head: bytes, body: ReadBody) -> bytes | Route:
        assert request.peer == PEER
        return Route(tunnel, head, entry, None)

    return route


@dataclass
class Serving:
    visitor: Visitor
    watch: Spy
    task: asyncio.Task[None]
    writer: asyncio.StreamWriter
    edge: Http2


@contextlib.asynccontextmanager
async def serving(
    route: Router,
    *,
    indexed: Callable[[Destination], bool] = lambda tunnel: True,
    limit: int = 4096,
    wait: float = 1,
    window: int | None = None,
    apps: Apps | None = None,
) -> AsyncIterator[Serving]:
    """An edge serving one visitor, which checks once the visitor's gone that nothing failed unseen or was left over."""
    loop = asyncio.get_running_loop()
    unseen: list[dict[str, object]] = []
    loop.set_exception_handler(lambda loop, context: unseen.append(context))
    ours, theirs = await pair()
    watch = Spy()
    edge = Http2(ours, route=route, indexed=indexed, peer=PEER, watch=watch, limit=limit, timeout=wait, apps=apps)
    task = asyncio.create_task(edge.run())
    visitor = Visitor(*theirs, window=window)
    await visitor.flush()
    try:
        yield Serving(visitor, watch, task, theirs[1], edge)
    finally:
        theirs[1].close()
        async with asyncio.timeout(TIMEOUT):
            await task
        ours[1].close()
        assert edge._streams == {}
        assert edge._tasks == set()
        gc.collect()
        await asyncio.sleep(0)
        if apps is not None:
            apps.close()
        loop.set_exception_handler(None)
        assert unseen == []


# Turning requests into HTTP/1.1.


def test_a_request_becomes_an_http1_head() -> None:
    headers = [
        (b":method", b"GET"), (b":path", b"/p?q=1"), (b":scheme", b"https"), (b":authority", b"a.example.com"),
        (b"accept", b"*/*"), (b"cookie", b"a=1"), (b"cookie", b"b=2"),
    ]  # fmt: skip
    assert request_head(headers, bodiless=True) == (
        b"GET /p?q=1 HTTP/1.1\r\nhost: a.example.com\r\naccept: */*\r\ncookie: a=1; b=2\r\n\r\n"
    )


def test_a_host_header_stands_in_for_a_missing_authority() -> None:
    headers = [(b":method", b"GET"), (b":path", b"/"), (b"host", b"b.example.com")]
    assert request_head(headers, bodiless=True) == b"GET / HTTP/1.1\r\nhost: b.example.com\r\n\r\n"


def test_the_authority_wins_over_a_host_header() -> None:
    headers = [(b":method", b"GET"), (b":path", b"/"), (b"host", b"b.example.com"), (b":authority", b"a.example.com")]
    assert request_head(headers, bodiless=True) == b"GET / HTTP/1.1\r\nhost: a.example.com\r\n\r\n"


def test_a_body_without_a_length_is_chunked_for_the_app() -> None:
    headers = [(b":method", b"POST"), (b":path", b"/"), (b":authority", b"a.example.com")]
    assert request_head(headers, bodiless=False).endswith(b"\r\ntransfer-encoding: chunked\r\n\r\n")
    length = [*headers, (b"content-length", b"5")]
    assert request_head(length, bodiless=False).endswith(b"\r\ncontent-length: 5\r\n\r\n")


def test_a_request_missing_its_parts_makes_a_head_the_parser_refuses() -> None:
    assert request_head([], bodiless=True) == b"  HTTP/1.1\r\nhost: \r\n\r\n"


def test_response_headers_drop_every_header_connection_names() -> None:
    head = b"HTTP/1.1 200 OK\r\nConnection: x-a,x-b\r\nX-A: 1\r\nX-B: 2\r\nX-C: 3\r\n\r\n"
    assert response_headers(head) == [("x-c", "3")]


@pytest.mark.parametrize("bad", [b"a\r\nb", b"a\nb", b"a\rb", b"a\0b"])
@pytest.mark.parametrize("where", ["name", "value", "pseudo"])
def test_headers_that_could_split_a_line_are_refused(bad: bytes, where: str) -> None:
    headers = [(b":method", b"GET"), (b":path", b"/"), (b":authority", b"a.example.com")]
    header = {"name": (bad, b"x"), "value": (b"x", bad), "pseudo": (b":path", b"/" + bad)}[where]
    with pytest.raises(BadRequest, match=r"^unsafe header$"):
        request_head([*headers, header], bodiless=True)


def test_response_headers_drop_what_is_about_the_connection() -> None:
    head = (
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: keep-alive, X-Hop\r\nKeep-Alive: timeout=5\r\n"
        b"X-Hop: 1\r\nTransfer-Encoding: chunked\r\nUpgrade: h2c\r\nProxy-Connection: close\r\n"
        b"Set-Cookie:  a=1 \r\n\r\n"
    )
    assert response_headers(head) == [("content-type", "text/plain"), ("set-cookie", "a=1")]


def test_a_response_header_with_no_colon_is_bad() -> None:
    with pytest.raises(BadMessage, match=r"^malformed header line$"):
        response_headers(b"HTTP/1.1 200 OK\r\nbroken\r\n\r\n")


# Through the tunnel.


async def test_requests_reach_the_app_as_http1_and_come_back() -> None:
    seen: list[bytes] = []
    app = App(
        replying(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\nX-A: b\r\n\r\nhello", seen=seen)
    )
    async with serving(to(app, Entry("alice", "password"))) as s:
        reply = await s.visitor.get(b"/x?y=1", b"GET", (b"cookie", b"a=1"), (b"cookie", b"b=2"))
    assert reply.status == 200
    assert reply.body == b"hello"
    assert reply.headers[b"x-a"] == b"b"
    assert b"connection" not in reply.headers
    assert b"x-robots-tag" not in reply.headers
    assert seen == [b"GET /x?y=1 HTTP/1.1\r\nhost: a.example.com\r\ncookie: a=1; b=2\r\n\r\n"]
    assert s.watch.answers == [("/x?y=1", Entry("alice", "password"), 200)]
    assert (IN, seen[0]) in s.watch.traffic
    assert (OUT, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\nX-A: b\r\n\r\n") in s.watch.traffic
    assert (OUT, b"hello") in s.watch.traffic


async def test_a_tunnel_kept_out_of_search_engines_says_so() -> None:
    app = App(replying(OK))
    async with serving(to(app), indexed=lambda tunnel: tunnel is not app) as s:
        reply = await s.visitor.get()
    assert reply.headers[b"x-robots-tag"] == b"noindex, nofollow"


async def test_one_tunnel_stream_carries_request_after_request() -> None:
    app = App(replying(OK, OK, OK))
    async with serving(to(app)) as s:
        for _ in range(3):
            assert (await s.visitor.get()).body == b"ok"
    assert app.opened == 1


async def test_requests_at_once_each_get_a_tunnel_stream() -> None:
    gate = asyncio.Event()

    async def script(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        await gate.wait()
        writer.write(OK)
        await writer.drain()
        await reader.read()

    app = App(script)
    async with serving(to(app)) as s:
        streams = [await s.visitor.ask() for _ in range(5)]
        async with asyncio.timeout(TIMEOUT):
            while app.opened < 5:
                await asyncio.sleep(0.01)
        gate.set()
        replies = [await s.visitor.reply(stream) for stream in streams]
    assert [reply.body for reply in replies] == [b"ok"] * 5


async def test_a_stream_the_app_let_go_of_is_replaced() -> None:
    async def once(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(OK)
        await writer.drain()

    app = App(once)
    async with serving(to(app)) as s:
        assert (await s.visitor.get()).body == b"ok"
        await asyncio.sleep(0.05)
        assert (await s.visitor.get()).body == b"ok"
    assert app.opened == 2


@pytest.mark.parametrize(
    "reply",
    [
        b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok",
        b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok",
    ],
)
async def test_a_stream_the_app_said_it_closes_is_not_used_again(reply: bytes) -> None:
    app = App(replying(reply, reply))
    async with serving(to(app)) as s:
        await s.visitor.get()
        await s.visitor.get()
    assert app.opened == 2


async def test_a_body_until_close_is_relayed_and_its_stream_dropped() -> None:
    async def script(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 200 OK\r\n\r\nall of it")
        await writer.drain()

    app = App(script)
    async with serving(to(app)) as s:
        assert (await s.visitor.get()).body == b"all of it"
        assert (await s.visitor.get()).body == b"all of it"
    assert app.opened == 2


async def test_more_than_the_response_drops_the_stream() -> None:
    app = App(replying(OK + b"HTTP/1.1 200 OK\r\n", OK))
    async with serving(to(app)) as s:
        await s.visitor.get()
        await s.visitor.get()
    assert app.opened == 2


async def test_a_chunked_response_arrives_as_plain_data_without_its_trailers() -> None:
    chunked = (
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;x=y\r\nabc\r\n2\r\nde\r\n"
        b"10\r\n0123456789abcdef\r\n0\r\nX-T: 1\r\n\r\n"
    )
    app = App(replying(chunked, OK))
    async with serving(to(app)) as s:
        reply = await s.visitor.get()
        assert (await s.visitor.get()).body == b"ok"
    assert reply.body == b"abcde0123456789abcdef"
    assert b"transfer-encoding" not in reply.headers
    assert app.opened == 1


@pytest.mark.parametrize(
    ("body", "why"),
    [
        (b"zz\r\nabc\r\n0\r\n\r\n", "malformed chunk size"),
        (b"", "malformed chunk size"),
        (b"3\r\nabcX\r\n0\r\n\r\n", "malformed chunk end"),
        (b"3\r\nabc\r\n0\r\n", "cut off mid-trailers"),
        (b"3\r\nab", "cut off mid-body"),
    ],
)
async def test_a_broken_chunked_response_cuts_the_stream_off(
    body: bytes, why: str, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, "wildburrow.edge.http2")

    async def script(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + body)
        await writer.drain()

    async with serving(to(App(script))) as s:
        reply = await s.visitor.get()
    assert reply.status == 200
    assert reply.reset == ErrorCodes.INTERNAL_ERROR
    assert s.watch.answers == [("/", None, 200)]
    assert caplog.messages == [f"HTTP/2 stream from 192.0.2.7 cut short: {why}"]


@pytest.mark.parametrize(
    ("method", "reply"),
    [
        (b"HEAD", b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n"),
        (b"GET", b"HTTP/1.1 204 No Content\r\n\r\n"),
        (b"GET", b"HTTP/1.1 304 Not Modified\r\nContent-Length: 9\r\n\r\n"),
    ],
)
async def test_responses_with_no_body_end_with_their_headers(method: bytes, reply: bytes) -> None:
    app = App(replying(reply, OK))
    async with serving(to(app)) as s:
        found = await s.visitor.get(b"/", method)
        assert (await s.visitor.get()).body == b"ok"
    assert found.ended
    assert found.body == b""
    assert app.opened == 1


async def test_informational_responses_are_left_out() -> None:
    app = App(replying(b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n" + OK))
    async with serving(to(app)) as s:
        reply = await s.visitor.get()
    assert (reply.status, reply.informational, reply.body) == (200, [], b"ok")
    assert s.watch.answers == [("/", None, 200)]


async def test_a_large_response_waits_for_the_visitor_to_take_it() -> None:
    size = 200_000
    app = App(replying(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % size + b"x" * size))
    async with serving(to(app), window=1) as s:
        stream = await s.visitor.ask()
        async with asyncio.timeout(TIMEOUT):
            while len(s.visitor.replies.get(stream, Reply()).body) < 1:
                await s.visitor.pump()
        # Nothing past the window the visitor gave.
        with pytest.raises(TimeoutError):
            async with asyncio.timeout(0.1):
                await s.visitor.pump()
        assert len(s.visitor.replies[stream].body) == 1
        s.visitor.read_window = True
        s.visitor.conn.acknowledge_received_data(1, stream)
        s.visitor.conn.update_settings({SettingCodes.INITIAL_WINDOW_SIZE: 65535})
        await s.visitor.flush()
        reply = await s.visitor.reply(stream)
    assert len(reply.body) == size


async def test_a_request_body_with_a_length_goes_as_it_is() -> None:
    seen: list[bytes] = []
    app = App(echoing(seen))
    async with serving(to(app)) as s:
        reply = await s.visitor.get(b"/", b"POST", (b"content-length", b"5"), body=b"hello")
    assert reply.body == b"ok"
    assert seen == [b"POST / HTTP/1.1\r\nhost: a.example.com\r\ncontent-length: 5\r\n\r\nhello"]
    assert app.peers == [PEER]


async def test_a_request_body_without_a_length_is_chunked() -> None:
    seen: list[bytes] = []
    app = App(echoing(seen))
    async with serving(to(app)) as s:
        stream = await s.visitor.ask(b"/", b"POST", body=b"ab", end=False)
        s.visitor.conn.send_data(stream, b"")
        s.visitor.conn.send_data(stream, b"cde", end_stream=True)
        await s.visitor.flush()
        reply = await s.visitor.reply(stream)
    assert reply.body == b"ok"
    assert seen == [
        b"POST / HTTP/1.1\r\nhost: a.example.com\r\ntransfer-encoding: chunked\r\n\r\n2\r\nab\r\n3\r\ncde\r\n0\r\n\r\n"
    ]


async def test_a_request_with_a_body_never_takes_a_used_stream() -> None:
    seen: list[bytes] = []

    app = App(replying(OK))
    async with serving(to(app)) as s:
        await s.visitor.get()
        app.script = echoing(seen)
        await s.visitor.get(b"/", b"POST", (b"content-length", b"5"), body=b"hello")
    assert app.opened == 2


async def test_an_answer_before_the_whole_body_stops_the_upload() -> None:
    async def script(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(OK)
        await writer.drain()
        await reader.read()

    app = App(script)
    async with serving(to(app)) as s:
        stream = await s.visitor.ask(b"/", b"POST", body=b"start", end=False)
        reply = await s.visitor.reply(stream)
        async with asyncio.timeout(TIMEOUT):
            while reply.reset is None:
                await s.visitor.pump()
        assert (await s.visitor.get(b"/")).body == b"ok"
    assert reply.body == b"ok"
    assert reply.reset == ErrorCodes.NO_ERROR
    assert app.opened == 2


@pytest.mark.parametrize(
    ("reply", "why"),
    [
        (b"", "no response"),
        (b"HTTP/1.1 200", "cut off mid-head"),
        (b"nonsense\r\n\r\n", "malformed status line"),
        (b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n", "conflicting or malformed Content-Length"),
    ],
)
async def test_an_app_that_answers_badly_gets_the_visitor_a_bad_gateway(
    reply: bytes, why: str, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, "wildburrow.edge.http2")

    async def script(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(reply)
        await writer.drain()

    async with serving(to(App(script))) as s:
        found = await s.visitor.get()
    assert found.status == 502
    assert found.ended
    assert s.watch.answers[-1] == ("/", None, 502)
    assert caplog.messages == [f"bad response through a tunnel: {why}"]


async def test_a_broken_header_after_the_status_is_a_bad_gateway() -> None:
    async with serving(to(App(replying(b"HTTP/1.1 200 OK\r\nbroken\r\n\r\n")))) as s:
        found = await s.visitor.get()
    assert found.status == 502


async def test_an_unreachable_tunnel_is_a_bad_gateway(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, "wildburrow.edge.http2")
    async with serving(to(Unavailable(), Entry("bob", "password"))) as s:
        found = await s.visitor.get()
    assert (found.status, found.ended) == (502, True)
    assert found.headers[b"content-type"] == b"text/plain; charset=utf-8"
    assert b"connection" not in found.headers
    assert s.watch.answers == [("/", Entry("bob", "password"), 502)]
    assert caplog.messages == ["could not reach the client for a.example.com: gone"]


@pytest.mark.parametrize("header", [b"X-Bad: a\x00b", b"X-Bad: a\rb", b"X-Bad: a\nb", b"X Bad: 1", b"X-B\xe9: 1"])
async def test_a_response_header_a_browser_would_refuse_is_a_bad_gateway(header: bytes) -> None:
    async with serving(to(App(replying(b"HTTP/1.1 200 OK\r\n" + header + b"\r\nContent-Length: 0\r\n\r\n")))) as s:
        found = await s.visitor.get()
    assert found.status == 502


async def test_a_visitor_giving_up_lets_go_of_its_stream() -> None:
    started = asyncio.Event()

    async def script(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        started.set()
        await reader.read()

    app = App(script)
    async with serving(to(app)) as s:
        stream = await s.visitor.ask()
        async with asyncio.timeout(TIMEOUT):
            await started.wait()
        s.visitor.conn.reset_stream(stream, ErrorCodes.CANCEL)
        await s.visitor.flush()
        # The app sees its tunnel stream end.
        async with asyncio.timeout(TIMEOUT):
            await asyncio.gather(*app.tasks)


# What the edge answers itself.


async def test_the_edges_own_answer_is_sent_and_recorded() -> None:
    async def route(request: Request, head: bytes, body: ReadBody) -> bytes | Route:
        return response(HTTPStatus(418), [("X-Own", "1")], b"a\r\n\r\nb")

    async with serving(route) as s:
        found = await s.visitor.get(b"/tea")
    assert found.status == 418
    assert found.body == b"a\r\n\r\nb"
    assert found.headers[b"x-own"] == b"1"
    assert found.headers[b"x-robots-tag"] == b"noindex, nofollow"
    assert b"connection" not in found.headers
    assert s.watch.answers == [("/tea", None, 418)]


async def test_the_edge_reads_a_body_it_answers_itself() -> None:
    taken: list[bytes] = []

    async def route(request: Request, head: bytes, body: ReadBody) -> bytes | Route:
        taken.append(await body(3))
        taken.append(await body(4))
        return response(HTTPStatus(200))

    async with serving(route) as s:
        stream = await s.visitor.ask(b"/", b"POST", (b"content-length", b"9"), body=b"abcde", end=False)
        s.visitor.conn.send_data(stream, b"fghi", end_stream=True)
        await s.visitor.flush()
        found = await s.visitor.reply(stream)
    assert found.status == 200
    assert taken == [b"abc", b"defg"]


async def test_a_body_cut_short_is_an_incomplete_read() -> None:
    errors: list[BaseException] = []

    async def route(request: Request, head: bytes, body: ReadBody) -> bytes | Route:
        for _ in range(2):
            try:
                await body(10)
            except asyncio.IncompleteReadError as exc:
                errors.append(exc)
        return response(HTTPStatus(400))

    async with serving(route) as s:
        await s.visitor.get(b"/", b"POST", body=b"short")
    assert [(exc.partial, exc.expected) for exc in errors] == [(b"short", 10), (b"short", 10)]  # type: ignore[attr-defined]


async def test_a_body_too_slow_times_out() -> None:
    errors: list[BaseException] = []

    async def route(request: Request, head: bytes, body: ReadBody) -> bytes | Route:
        try:
            await body(10)
        except TimeoutError as exc:
            errors.append(exc)
        return response(HTTPStatus(400))

    async with serving(route, wait=0.1) as s:
        found = await s.visitor.get(b"/", b"POST", body=b"slow", end=False)
    assert found.status == 400
    assert found.reset == ErrorCodes.NO_ERROR
    assert len(errors) == 1


@pytest.mark.parametrize("end", [True, False])
async def test_body_the_edge_never_read_still_frees_the_window(end: bool) -> None:
    async def route(request: Request, head: bytes, body: ReadBody) -> bytes | Route:
        # Long enough for the body to have come and be waiting.
        await asyncio.sleep(0.02)
        return response(HTTPStatus(200))

    async with serving(route) as s:
        # Well past the connection's window, which only comes back if the edge says it took the bodies.
        for _ in range(8):
            stream = await s.visitor.ask(b"/", b"POST", body=b"x" * 16000, end=end)
            await s.visitor.reply(stream)
        assert s.visitor.conn.outbound_flow_control_window > 16000


@pytest.mark.parametrize(
    ("headers", "status"),
    [
        ([(b"x-a", b"\xe9")], 400),
        ([(b"x-big", b"y" * 5000)], 431),
    ],
)
async def test_bad_requests_are_answered_by_the_edge(
    headers: list[tuple[bytes, bytes]], status: int, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, "wildburrow.edge.http2")
    app = App(replying(OK))
    async with serving(to(app), limit=4096) as s:
        s.visitor.conn.config.validate_outbound_headers = False
        s.visitor.conn.config.normalize_outbound_headers = False
        found = await s.visitor.get(b"/", b"GET", *headers)
    assert found.status == status
    assert app.opened == 0
    assert s.watch.answers == []
    assert caplog.messages == (["bad request from 192.0.2.7: non-ascii request head"] if status == 400 else [])


@pytest.mark.parametrize(
    "headers",
    [
        [(b":method", b"GET"), (b":path", b"/"), (b":scheme", b"https")],
        [
            (b":method", b"GET"),
            (b":path", b"/"),
            (b":scheme", b"https"),
            (b":authority", HOST),
            (b"content-length", b"+0"),
        ],
    ],
)
async def test_a_request_h2_cannot_read_ends_the_connection(headers: list[tuple[bytes, bytes]]) -> None:
    app = App(replying(OK))
    async with serving(to(app)) as s:
        s.visitor.conn.config.validate_outbound_headers = False
        s.visitor.conn.send_headers(s.visitor.conn.get_next_available_stream_id(), headers, True)
        await s.visitor.flush()
        async with asyncio.timeout(TIMEOUT):
            while s.visitor.terminated is None:
                await s.visitor.pump()
        async with asyncio.timeout(TIMEOUT):
            await s.task
    assert s.visitor.terminated == ErrorCodes.PROTOCOL_ERROR
    assert app.opened == 0


# The connection.


async def test_the_edge_says_how_many_requests_may_go_at_once() -> None:
    async with serving(to(App(replying(OK))), limit=5000) as s:
        await s.visitor.get()
        settings = s.visitor.conn.remote_settings
    assert settings.max_concurrent_streams == MAX_STREAMS
    assert settings.max_header_list_size == 5000


async def test_a_visitor_saying_nothing_is_dropped() -> None:
    ours, theirs = await pair()
    edge = Http2(
        ours, route=to(App(replying(OK))), indexed=lambda t: True, peer=PEER, watch=Spy(), limit=4096, timeout=0.1
    )
    async with asyncio.timeout(TIMEOUT):
        await edge.run()
    theirs[1].close()
    ours[1].close()


async def test_a_visitor_speaking_nonsense_is_dropped(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, "wildburrow.edge.http2")
    ours, theirs = await pair()
    # Allowed to be quiet for longer than the test waits, so only the nonsense can end it in time.
    edge = Http2(
        ours, route=to(App(replying(OK))), indexed=lambda t: True, peer=PEER, watch=Spy(), limit=4096, timeout=10
    )
    task = asyncio.create_task(edge.run())
    theirs[1].write(b"GET / HTTP/1.1\r\n\r\n")
    async with asyncio.timeout(TIMEOUT):
        await task
        # It's told why before the edge goes.
        assert b"\x07" in await theirs[0].read(100)
    assert caplog.messages == ["bad HTTP/2 from 192.0.2.7: Invalid HTTP/2 preamble."]
    theirs[1].close()
    ours[1].close()


async def test_a_visitor_saying_goodbye_ends_the_connection() -> None:
    started = asyncio.Event()

    async def script(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        started.set()
        await reader.read()

    app = App(script)
    async with serving(to(app)) as s:
        stream = await s.visitor.ask()
        async with asyncio.timeout(TIMEOUT):
            await started.wait()
        # Said by hand, which leaves the visitor's own side as it was.
        s.visitor.writer.write(GoAwayFrame(0, last_stream_id=stream).serialize())
        await s.visitor.writer.drain()
        async with asyncio.timeout(TIMEOUT):
            await s.task
            await asyncio.gather(*app.tasks)


async def test_a_visitor_going_away_ends_every_stream_and_the_streams_kept() -> None:
    started = asyncio.Event()

    async def script(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        started.set()
        await reader.read()

    idle = App(replying(OK))
    busy = App(script)
    routes = {b"/idle": idle, b"/busy": busy}

    async def route(request: Request, head: bytes, body: ReadBody) -> bytes | Route:
        return Route(routes[request.target.encode()], head, None, None)

    async with serving(route) as s:
        await s.visitor.get(b"/idle")
        await s.visitor.ask(b"/busy")
        async with asyncio.timeout(TIMEOUT):
            await started.wait()
        s.writer.close()
        async with asyncio.timeout(TIMEOUT):
            await s.task
            # Both apps see their tunnel streams end.
            await asyncio.gather(*idle.tasks, *busy.tasks)


async def test_a_request_that_breaks_the_edge_is_cut_off_alone(caplog: pytest.LogCaptureFixture) -> None:
    app = App(replying(OK))

    async def route(request: Request, head: bytes, body: ReadBody) -> bytes | Route:
        if request.target == "/broken":
            raise RuntimeError("bug")
        return Route(app, head, None, None)

    async with serving(route) as s:
        assert (await s.visitor.get(b"/broken")).reset == ErrorCodes.INTERNAL_ERROR
        assert (await s.visitor.get()).body == b"ok"
    assert "HTTP/2 stream from 192.0.2.7 failed" in caplog.messages


# Through the edge, over TLS.


def tls_contexts(tmp_path: Path) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    from wildburrow.certs.manager import server_context

    key, chain = self_signed(["example.com", "*.example.com"], NOW + timedelta(days=1))
    (tmp_path / "key.pem").write_bytes(key)
    (tmp_path / "chain.pem").write_bytes(chain)
    server = server_context()
    server.load_cert_chain(tmp_path / "chain.pem", tmp_path / "key.pem")
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.check_hostname, client.verify_mode = False, ssl.CERT_NONE
    return server, client


async def closed(writer: asyncio.StreamWriter) -> None:
    """Waits for the connection to close; the edge may still be sending when it does, which TLS complains of."""
    with contextlib.suppress(ssl.SSLError):
        await writer.wait_closed()


class Certs:
    def __init__(self, context: ssl.SSLContext | None) -> None:
        self.context = context

    def context_for(self, name: str | None) -> ssl.SSLContext | None:
        return self.context


@pytest.mark.parametrize(("alpn", "version"), [(["h2", "http/1.1"], "h2"), (["http/1.1"], "http/1.1")])
async def test_browsers_asking_for_http2_get_it(
    ctx: ServerContext, tmp_path: Path, alpn: list[str], version: str
) -> None:
    server, client = tls_contexts(tmp_path)
    client.set_alpn_protocols(alpn)
    ctx.certs = Certs(server)  # type: ignore[assignment]
    ctx.root = App(replying(OK))
    async with running(ctx, tls=server) as edge:
        _, writer = await asyncio.open_connection("127.0.0.1", edge.port, ssl=client, server_hostname="example.com")
        assert writer.get_extra_info("ssl_object").selected_alpn_protocol() == version
        writer.close()
        await closed(writer)


async def test_the_edge_routes_http2_requests(ctx: ServerContext, tmp_path: Path) -> None:
    server, client = tls_contexts(tmp_path)
    client.set_alpn_protocols(["h2"])
    ctx.certs = Certs(server)  # type: ignore[assignment]
    ctx.root = App(replying(OK, OK))
    async with running(ctx, tls=server) as edge:
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", edge.port, ssl=client, server_hostname="example.com"
        )
        visitor = Visitor(reader, writer)
        await visitor.flush()
        stream = visitor.conn.get_next_available_stream_id()
        pseudo = [(b":method", b"GET"), (b":path", b"/"), (b":scheme", b"https")]
        visitor.conn.send_headers(stream, [*pseudo, (b":authority", b"example.com")], end_stream=True)
        await visitor.flush()
        assert (await visitor.reply(stream)).body == b"ok"
        # A host the connection's certificate isn't the one for.
        ctx.certs = Certs(None)  # type: ignore[assignment]
        stream = visitor.conn.get_next_available_stream_id()
        visitor.conn.send_headers(stream, [*pseudo, (b":authority", b"example.com")], end_stream=True)
        await visitor.flush()
        assert (await visitor.reply(stream)).status == 421
        writer.close()
        await closed(writer)


async def test_a_locked_tunnel_checks_each_http2_request(ctx: ServerContext, tmp_path: Path) -> None:
    server, client = tls_contexts(tmp_path)
    client.set_alpn_protocols(["h2"])
    ctx.certs = Certs(server)  # type: ignore[assignment]
    locked(ctx)
    seen: list[bytes] = []
    app = App(replying(OK, OK, seen=seen))
    ctx.registry.resolve(("a", "foo")).open_stream = app.open_stream  # type: ignore[union-attr]
    async with running(ctx, tls=server) as edge:
        reader, writer = await asyncio.open_connection("127.0.0.1", edge.port, ssl=client, server_hostname=OTHER)
        visitor = Visitor(reader, writer)
        await visitor.flush()

        async def get(*headers: tuple[bytes, bytes]) -> Reply:
            stream = visitor.conn.get_next_available_stream_id()
            pseudo = [(b":method", b"GET"), (b":path", b"/p"), (b":scheme", b"https"), (b":authority", OTHER.encode())]
            visitor.conn.send_headers(stream, [*pseudo, *headers], end_stream=True)
            await visitor.flush()
            return await visitor.reply(stream)

        bounced = await get()
        let_in = await get((b"x-wildburrow-auth", b"alice:pw"), (b"cookie", b"a=1"), (b"cookie", b"b=2"))
        writer.close()
        await closed(writer)
    assert bounced.status == 303
    assert bounced.headers[b"location"].startswith(b"https://foo.example.com/")
    assert let_in.body == b"ok"
    assert b"x-wildburrow-auth" not in seen[0].lower()
    assert b"\r\nX-Wildburrow-User: alice\r\n" in seen[0]
    assert b"\r\ncookie: a=1; b=2\r\n" in seen[0]


async def test_a_head_as_long_as_allowed_goes_through() -> None:
    headers = [
        (b":method", b"GET"),
        (b":path", b"/"),
        (b":scheme", b"https"),
        (b":authority", HOST),
        (b"x-a", b"y" * 100),
    ]
    size = len(request_head(headers, bodiless=True))
    async with serving(to(App(replying(OK))), limit=size) as s:
        assert (await s.visitor.get(b"/", b"GET", (b"x-a", b"y" * 100))).status == 200
        assert (await s.visitor.get(b"/", b"GET", (b"x-a", b"y" * 101))).status == 431


async def test_the_edge_takes_a_body_that_came_in_one_piece() -> None:
    taken: list[bytes] = []

    async def route(request: Request, head: bytes, body: ReadBody) -> bytes | Route:
        taken.append(await body(5))
        return response(HTTPStatus.OK)

    async with serving(route) as s:
        await s.visitor.get(b"/", b"POST", body=b"hello", end=False)
    assert taken == [b"hello"]


async def test_a_stream_that_carried_a_body_is_used_again() -> None:
    async def script(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        while True:
            head = await reader.readuntil(b"\r\n\r\n")
            if b"content-length: 5" in head:
                await reader.readexactly(5)
            writer.write(OK)
            await writer.drain()

    app = App(script)
    async with serving(to(app)) as s:
        assert (await s.visitor.get(b"/", b"POST", (b"content-length", b"5"), body=b"hello")).body == b"ok"
        assert (await s.visitor.get()).body == b"ok"
    assert app.opened == 1


async def test_a_silent_http2_visitor_is_dropped_after_the_header_timeout(ctx: ServerContext, tmp_path: Path) -> None:
    server, client = tls_contexts(tmp_path)
    client.set_alpn_protocols(["h2"])
    ctx.certs = Certs(server)  # type: ignore[assignment]
    async with running(ctx, tls=server, header_timeout=0.2) as edge:
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", edge.port, ssl=client, server_hostname="example.com"
        )
        async with asyncio.timeout(TIMEOUT):
            # The edge's settings, then the end.
            while await reader.read(65536):
                pass
        writer.close()
        await closed(writer)


async def test_a_login_form_posted_over_http2_logs_in(ctx: ServerContext, tmp_path: Path) -> None:
    server, client = tls_contexts(tmp_path)
    client.set_alpn_protocols(["h2"])
    ctx.certs = Certs(server)  # type: ignore[assignment]
    locked(ctx)
    async with running(ctx, tls=server) as edge:
        reader, writer = await asyncio.open_connection("127.0.0.1", edge.port, ssl=client, server_hostname=HOME)
        visitor = Visitor(reader, writer)
        await visitor.flush()
        form = b"username=alice&password=pw"
        stream = visitor.conn.get_next_available_stream_id()
        pseudo = [(b":method", b"POST"), (b":path", b"/_wildburrow/login"), (b":scheme", b"https")]
        headers = [(b":authority", HOME.encode()), (b"content-length", str(len(form)).encode())]
        visitor.conn.send_headers(stream, [*pseudo, *headers])
        visitor.conn.send_data(stream, form, end_stream=True)
        await visitor.flush()
        found = await visitor.reply(stream)
        writer.close()
        await closed(writer)
    assert found.status == 303
    assert b"=password:alice." in found.headers[b"set-cookie"]


async def test_a_visitor_gone_leaves_every_tunnel_stream_closed_by_the_time_the_edge_returns() -> None:
    started = asyncio.Event()

    async def script(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        started.set()
        await reader.read()

    busy, idle = App(script), App(replying(OK))
    routes = {"/busy": busy, "/idle": idle}

    async def route(request: Request, head: bytes, body: ReadBody) -> bytes | Route:
        return Route(routes[request.target], head, None, None)

    ours, theirs = await pair()
    edge = Http2(ours, route=route, indexed=lambda tunnel: True, peer=PEER, watch=Spy(), limit=4096, timeout=1)

    async def visit() -> None:
        visitor = Visitor(*theirs)
        await visitor.get(b"/idle")
        await visitor.ask(b"/busy")
        await started.wait()
        theirs[1].close()

    visiting = asyncio.create_task(visit())
    async with asyncio.timeout(TIMEOUT):
        await edge.run()
    assert [writer.is_closing() for writer in busy.upstreams + idle.upstreams] == [True, True]
    await visiting
    ours[1].close()


class Sent:
    def __init__(self) -> None:
        self.watch = Spy()
        self.sent: list[bytes] = []

    async def send(self, stream_id: int, data: bytes) -> None:
        self.sent.append(data)


async def test_data_written_before_a_drain_goes_out_together() -> None:
    connection = Sent()
    out = _Data(connection, 1)  # type: ignore[arg-type]
    out.write(b"a")
    out.write(b"b")
    await out.drain()
    out.write(b"c")
    await out.drain()
    assert connection.sent == [b"ab", b"c"]
    assert connection.watch.traffic == [(OUT, b"a"), (OUT, b"b"), (OUT, b"c")]


async def test_a_visitor_hanging_up_mid_response_ends_its_stream_quietly() -> None:
    size = 20_000_000
    sent = asyncio.Event()

    async def script(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % size)
        while True:
            writer.write(b"x" * 65536)
            await writer.drain()
            sent.set()

    async with serving(to(App(script)), window=2**31 - 1) as s:
        s.visitor.conn.increment_flow_control_window(2**31 - 1 - 65535)
        await s.visitor.ask()
        # The edge sends until the socket is full, never read, and is still sending when the visitor goes.
        async with asyncio.timeout(TIMEOUT):
            await sent.wait()
            await asyncio.sleep(0.1)
        s.writer.transport.abort()


# Apps that speak HTTP/2 themselves.


def speaking(app: H2App) -> App:
    return App(app.handle, http2=True)


async def test_an_app_that_speaks_http2_gets_it_over_one_connection(caplog: pytest.LogCaptureFixture) -> None:
    app = H2App()
    tunnel = speaking(app)
    entry = Entry("alice", "password")
    async with serving(to(tunnel, entry), indexed=lambda found: found is not tunnel, apps=Apps()) as s:
        asked = [await s.visitor.ask(b"/a"), await s.visitor.ask(b"/b", b"GET", (b"x-a", b"1"))]
        first, second = [await s.visitor.reply(stream_id) for stream_id in asked]
    assert (first.status, first.body, second.body) == (200, b"GET /a ", b"GET /b ")
    assert (first.ended, first.reset, second.ended, second.reset) == (True, None, True, None)
    assert first.headers[b"x-robots-tag"] == b"noindex, nofollow"
    assert app.bodiless == [True, True]
    assert tunnel.opened == 1
    headers = dict(app.requests[1][0])
    assert (headers[b":authority"], headers[b":scheme"], headers[b"x-a"]) == (HOST, b"http", b"1")
    assert sorted(s.watch.answers) == [("/a", entry, 200), ("/b", entry, 200)]
    ins = [data for direction, data in s.watch.traffic if direction == IN]
    assert ins == [
        b"GET /a HTTP/1.1\r\nhost: a.example.com\r\n\r\n",
        b"GET /b HTTP/1.1\r\nhost: a.example.com\r\nx-a: 1\r\n\r\n",
    ]
    assert (OUT, b"HTTP/1.1 200\r\nx-robots-tag: noindex, nofollow\r\n\r\n") in s.watch.traffic
    assert (OUT, b"GET /a ") in s.watch.traffic


async def test_an_indexed_tunnel_adds_no_tag_over_http2() -> None:
    async with serving(to(speaking(H2App())), apps=Apps()) as s:
        reply = await s.visitor.get(b"/a")
    assert b"x-robots-tag" not in reply.headers


async def test_a_body_and_trailers_cross_an_http2_app_as_they_are() -> None:
    async def grpc(headers: list[tuple[bytes, bytes]], body: bytes) -> Answer:
        return Answer(
            headers=[(b"content-type", b"application/grpc")], body=body[::-1], trailers=[(b"grpc-status", b"0")]
        )

    app = H2App(grpc)
    body = b"x" * 60_000 + b"y"
    async with serving(to(speaking(app)), apps=Apps()) as s:
        reply = await s.visitor.get(b"/svc/M", b"POST", (b"te", b"trailers"), body=body)
    assert (reply.status, reply.body, reply.trailers) == (200, body[::-1], {b"grpc-status": b"0"})
    assert (reply.ended, reply.reset, app.bodiless) == (True, None, [False])
    assert reply.headers[b"content-type"] == b"application/grpc"
    assert dict(app.requests[0][0])[b"te"] == b"trailers"
    assert b"".join(data for direction, data in s.watch.traffic if direction == IN).endswith(body)


async def test_an_app_that_turns_out_not_to_speak_http2_gets_http1_from_then_on(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, "wildburrow.edge.http2")

    async def http1(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        while not (await reader.readuntil(b"\r\n\r\n")).startswith(b"PRI "):
            writer.write(OK)
            await writer.drain()

    tunnel = App(http1, http2=True)
    async with serving(to(tunnel), apps=Apps()) as s:
        first = await s.visitor.get(b"/a")
        second = await s.visitor.get(b"/b")
    assert (first.status, first.body, second.body) == (200, b"ok", b"ok")
    assert tunnel.http2 is False
    # The hello, then one HTTP/1.1 stream kept for both.
    assert tunnel.opened == 2
    assert caplog.messages == [
        "a.example.com answered no HTTP/2, so it gets HTTP/1.1 from now on: closed instead of answering"
    ]


async def test_an_http2_tunnel_is_spoken_to_in_http1_without_apps() -> None:
    seen: list[bytes] = []
    async with serving(to(App(replying(OK, seen=seen), http2=True))) as s:
        assert (await s.visitor.get()).body == b"ok"
    assert seen[0].startswith(b"GET / HTTP/1.1\r\n")


class GoneTunnel:
    http2 = True

    def __init__(self) -> None:
        self.peers: list[Peer] = []

    async def open_stream(self, peer: Peer) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        self.peers.append(peer)
        raise TunnelUnavailable("gone")


async def test_an_http2_tunnel_that_cant_be_reached_is_a_bad_gateway(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, "wildburrow.edge.http2")
    tunnel = GoneTunnel()
    async with serving(to(tunnel), apps=Apps()) as s:  # type: ignore[arg-type]
        assert (await s.visitor.get()).status == 502
    assert tunnel.peers == [PEER]
    assert caplog.messages == ["could not reach the client for a.example.com: gone"]
    assert s.watch.answers == [("/", None, 502)]


async def test_an_http2_app_going_away_is_a_bad_gateway_for_waiting_and_answering_requests(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, "wildburrow.edge.http2")
    asked = asyncio.Event()

    async def hang(headers: list[tuple[bytes, bytes]], body: bytes) -> Answer:
        asked.set()
        await asyncio.Event().wait()
        raise AssertionError

    tunnel = speaking(H2App(hang, max_streams=1))
    async with serving(to(tunnel), apps=Apps()) as s:
        first, second = await s.visitor.ask(b"/a"), await s.visitor.ask(b"/b")
        async with asyncio.timeout(TIMEOUT):
            await asked.wait()
        for task in tunnel.tasks:
            task.cancel()
        replies = [await s.visitor.reply(first), await s.visitor.reply(second)]
    assert [reply.status for reply in replies] == [502, 502]
    assert caplog.messages == ["bad response through a tunnel: the connection to the app ended"] * 2
    # Nothing tried HTTP/1.1 after.
    assert tunnel.opened == 1


async def test_an_http2_app_with_a_malformed_status_is_a_bad_gateway(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, "wildburrow.edge.http2")

    async def weird(headers: list[tuple[bytes, bytes]], body: bytes) -> Answer:
        return Answer(status=b"2x0")

    async with serving(to(speaking(H2App(weird))), apps=Apps()) as s:
        assert (await s.visitor.get()).status == 502
    assert caplog.messages == ["bad response through a tunnel: malformed status b'2x0'"]


def resetting_mid_body(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> Awaitable[None]:
    """An HTTP/2 app that starts answering, then gives up."""

    async def script() -> None:
        conn = H2Connection(H2Configuration(client_side=False))
        conn.initiate_connection()
        writer.write(conn.data_to_send())
        while data := await reader.read(65536):
            for event in conn.receive_data(data):
                if isinstance(event, RequestReceived):
                    conn.send_headers(event.stream_id, [(b":status", b"200")])  # type: ignore[arg-type]
                    conn.send_data(event.stream_id, b"part")  # type: ignore[arg-type]
                    conn.reset_stream(event.stream_id)  # type: ignore[arg-type]
            writer.write(conn.data_to_send())
            await writer.drain()

    return script()


async def test_an_http2_app_giving_up_mid_body_cuts_the_stream_short(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, "wildburrow.edge.http2")
    async with serving(to(App(resetting_mid_body, http2=True)), apps=Apps()) as s:
        reply = await s.visitor.get()
    assert (reply.status, reply.body, reply.reset) == (200, b"part", ErrorCodes.INTERNAL_ERROR)
    assert caplog.messages == [
        "HTTP/2 stream from 192.0.2.7 cut short: the app reset the stream: <ErrorCodes.NO_ERROR: 0>"
    ]


async def test_a_visitor_resetting_its_stream_stops_the_apps() -> None:
    app = H2App()
    async with serving(to(speaking(app)), apps=Apps()) as s:
        stream_id = await s.visitor.ask(b"/", b"POST", body=b"half", end=False)
        # The app answers only once the body ends, so this waits for the body to cross.
        async with asyncio.timeout(TIMEOUT):
            while (IN, b"half") not in s.watch.traffic:
                await asyncio.sleep(0.01)
        s.visitor.conn.reset_stream(stream_id)
        await s.visitor.flush()
        async with asyncio.timeout(TIMEOUT):
            while app.resets != [(1, ErrorCodes.CANCEL)]:
                await asyncio.sleep(0.01)


async def test_an_app_too_slow_to_say_hello_in_http2_gets_http1(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, "wildburrow.edge.http2")

    async def slow(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if (await reader.readuntil(b"\r\n\r\n")).startswith(b"PRI "):
            await reader.read()
        writer.write(OK)
        await writer.drain()
        await reader.read()

    tunnel = App(slow, http2=True)
    async with serving(to(tunnel), wait=0.05, apps=Apps()) as s:
        assert (await s.visitor.get()).body == b"ok"
    assert tunnel.http2 is False
    assert caplog.messages == ["a.example.com answered no HTTP/2, so it gets HTTP/1.1 from now on: TimeoutError"]


class Untaken:
    """A tunnel whose streams open at once, then turn out to reach no app, as a multiplexed one's do."""

    def __init__(self, http2: bool = False) -> None:
        self.http2 = http2
        self.written: list[bytes] = []

    async def open_stream(self, peer: Peer) -> tuple[Untaken, Untaken]:
        return self, self

    async def read(self, n: int = -1) -> bytes:
        raise TunnelUnavailable("the client could not reach its local port")

    def write(self, data: bytes) -> None:
        self.written.append(data)

    async def drain(self) -> None:
        pass

    def can_write_eof(self) -> bool:
        return True

    def write_eof(self) -> None:
        pass

    def close(self) -> None:
        pass


@pytest.mark.parametrize("http2", [False, True])
async def test_a_stream_no_app_took_is_a_bad_gateway(http2: bool, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, "wildburrow.edge.http2")
    tunnel = Untaken(http2)
    async with serving(to(tunnel), apps=Apps()) as s:  # type: ignore[arg-type]
        assert (await s.visitor.get()).status == 502
    unreachable = "the client could not reach its local port"
    assert caplog.messages == [f"could not reach the client for a.example.com: {unreachable}"]
    assert s.watch.answers == [("/", None, 502)]
    assert tunnel.written != []


async def test_a_visitor_quiet_with_nothing_going_is_let_go_of() -> None:
    async def slow(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        # Longer than the visitor may be quiet with nothing going, which a request going doesn't count as.
        await asyncio.sleep(0.4)
        writer.write(OK)
        await writer.drain()
        await reader.read()

    async with serving(to(App(slow)), wait=0.2) as s:
        assert (await s.visitor.get()).status == 200
        # Then nothing is going, and quiet for that long ends the connection.
        async with asyncio.timeout(TIMEOUT):
            await s.task


async def let_go(writer: asyncio.StreamWriter) -> None:
    """Waits for the edge to close its end of a tunnel stream."""
    async with asyncio.timeout(TIMEOUT):
        while not writer.is_closing():
            await asyncio.sleep(0.01)


async def test_a_kept_stream_the_app_closes_is_let_go_of_while_the_visitor_stays() -> None:
    async def once(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(OK)
        await writer.drain()

    app = App(once)
    # Long enough that only the app closing can end it in time.
    async with serving(to(app), wait=10) as s:
        assert (await s.visitor.get()).body == b"ok"
        # Otherwise the client holds its connection to the app, half closed, for as long as the visitor stays.
        await let_go(app.upstreams[0])
        assert s.edge._idle == {}


async def test_a_kept_stream_the_app_sends_something_unasked_is_let_go_of() -> None:
    async def then(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(OK)
        await writer.drain()
        await asyncio.sleep(0.05)
        writer.write(b"nobody asked")
        await writer.drain()
        await reader.read()

    app = App(then)
    async with serving(to(app), wait=10) as s:
        assert (await s.visitor.get()).body == b"ok"
        await let_go(app.upstreams[0])
        assert (await s.visitor.get()).body == b"ok"
    assert app.opened == 2


async def test_a_kept_stream_unused_as_long_as_a_visitor_may_be_quiet_is_let_go_of() -> None:
    started = asyncio.Event()

    async def stuck(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        started.set()
        await reader.read()

    idle, busy = App(replying(OK)), App(stuck)
    routes = {b"/idle": idle, b"/busy": busy}

    async def route(request: Request, head: bytes, body: ReadBody) -> bytes | Route:
        return Route(routes[request.target.encode()], head, None, None)

    async with serving(route, wait=0.2) as s:
        await s.visitor.get(b"/idle")
        # A request going keeps the visitor from being let go of, but not the stream it no longer uses.
        await s.visitor.ask(b"/busy")
        async with asyncio.timeout(TIMEOUT):
            await started.wait()
        await let_go(idle.upstreams[0])
        assert not busy.upstreams[0].is_closing()
        assert s.edge._idle == {}


@pytest.mark.parametrize("last", [b"", b"HTTP/1.1 2"])
async def test_a_kept_stream_the_app_closes_just_as_it_is_used_again_is_replaced(last: bytes) -> None:
    async def then_gone(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(OK)
        await writer.drain()
        # Closing as the next request arrives, too late for the edge to have seen it coming.
        await reader.readuntil(b"\r\n\r\n")
        writer.write(last)
        await writer.drain()

    app = App(then_gone)
    async with serving(to(app), wait=10) as s:
        assert (await s.visitor.get()).body == b"ok"
        assert (await s.visitor.get()).body == b"ok"
    assert app.opened == 2


async def test_one_kept_stream_let_go_of_leaves_the_others_kept() -> None:
    gate = asyncio.Event()
    served: list[int] = []

    async def script(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        served.append(len(served))
        mine = served[-1]
        await gate.wait()
        writer.write(OK)
        await writer.drain()
        if mine:
            # The other one answers the next request too.
            await reader.readuntil(b"\r\n\r\n")
            writer.write(OK)
            await writer.drain()
            await reader.read()

    app = App(script)
    async with serving(to(app), wait=10) as s:
        streams = [await s.visitor.ask() for _ in range(2)]
        async with asyncio.timeout(TIMEOUT):
            while app.opened < 2:
                await asyncio.sleep(0.01)
        gate.set()
        for stream in streams:
            await s.visitor.reply(stream)
        await let_go(app.upstreams[0])
        assert len(s.edge._idle[app]) == 1
        assert (await s.visitor.get()).body == b"ok"
    assert app.opened == 2


class Resetting(App):
    """A tunnel whose streams, once the app closes them, read as reset rather than ended."""

    async def open_stream(self, peer: Peer) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        reader, writer = await super().open_stream(peer)
        read = reader.read

        async def reset(n: int = -1) -> bytes:
            if data := await read(n):
                return data
            raise ConnectionResetError

        reader.read = reset  # type: ignore[method-assign]
        return reader, writer


async def test_a_kept_stream_the_app_resets_is_let_go_of() -> None:
    async def once(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(OK)
        await writer.drain()

    app = Resetting(once)
    async with serving(to(app), wait=10) as s:
        assert (await s.visitor.get()).body == b"ok"
        await let_go(app.upstreams[0])
        assert s.edge._idle == {}

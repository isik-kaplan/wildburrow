import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator, Awaitable, Callable

import pytest
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.errors import ErrorCodes
from h2.events import RequestReceived, SettingsAcknowledged

from tests.h2app import Answer, H2App, Headers
from wildburrow.core.errors import TunnelUnavailable
from wildburrow.core.types import Peer
from wildburrow.edge.app import AppConnection, AppGone, Apps, AppUnavailable, recorded, request_headers

PEER = Peer("192.0.2.7", 4321)
GET = [(b":method", b"GET"), (b":scheme", b"http"), (b":authority", b"a.example.com"), (b":path", b"/x")]
TIMEOUT = 2

type Script = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]


class Tunnel:
    """A tunnel whose every stream reaches `script`, over real sockets."""

    def __init__(self, script: Script) -> None:
        self.script = script
        self.opened = 0
        self.tasks: list[asyncio.Task[None]] = []

    async def open_stream(self, peer: Peer) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        assert peer == PEER
        self.opened += 1
        server: asyncio.Future[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = asyncio.Future()
        listener = await asyncio.start_server(lambda r, w: server.set_result((r, w)), "127.0.0.1", 0)
        ours = await asyncio.open_connection("127.0.0.1", listener.sockets[0].getsockname()[1])
        theirs = await server
        listener.close()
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


TUNNELS: list[Tunnel] = []


@pytest.fixture(autouse=True)
async def tunnels_end() -> AsyncIterator[None]:
    yield
    tasks = [task for tunnel in TUNNELS for task in tunnel.tasks]
    TUNNELS.clear()
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


def tunnel(script: Script) -> Tunnel:
    found = Tunnel(script)
    TUNNELS.append(found)
    return found


@contextlib.asynccontextmanager
async def connected(app: H2App) -> AsyncIterator[AppConnection]:
    connection = await AppConnection.open(tunnel(app.handle), PEER, TIMEOUT)
    try:
        yield connection
    finally:
        connection.close()


async def body_of(connection: AppConnection, stream_id: int, response: object) -> bytes:
    found = b""
    while (item := await response.body.get()) is not None:  # type: ignore[attr-defined]
        found += item[0]
        await connection.taken(stream_id, item[1])
    return found


# Turning the edge's HTTP/1.1 into HTTP/2.


def test_an_http1_head_becomes_http2_headers() -> None:
    head = (
        b"POST /p?q=1 HTTP/1.1\r\nHost: a.example.com\r\nX-Wildburrow-User: alice\r\nConnection: keep-alive\r\n"
        b"Keep-Alive: timeout=5\r\nTransfer-Encoding: chunked\r\nUpgrade: h2c\r\nProxy-Connection: x\r\n"
        b"TE: trailers\r\nCookie:  a=1 \r\n\r\n"
    )
    assert request_headers(head) == [
        (b":method", b"POST"), (b":scheme", b"http"), (b":authority", b"a.example.com"), (b":path", b"/p?q=1"),
        (b"x-wildburrow-user", b"alice"), (b"te", b"trailers"), (b"cookie", b"a=1"),
    ]  # fmt: skip


def test_a_value_with_colons_is_kept_whole() -> None:
    assert request_headers(b"GET / HTTP/1.1\r\nhost: h:8443\r\nreferer: http://a:1/\r\n\r\n")[2:] == [
        (b":authority", b"h:8443"), (b":path", b"/"), (b"referer", b"http://a:1/"),
    ]  # fmt: skip


def test_te_other_than_trailers_is_left_out() -> None:
    assert request_headers(b"GET / HTTP/1.1\r\nhost: h\r\nte: gzip\r\n\r\n") == [
        (b":method", b"GET"), (b":scheme", b"http"), (b":authority", b"h"), (b":path", b"/"),
    ]  # fmt: skip


def test_a_head_with_no_host_has_an_empty_authority() -> None:
    assert request_headers(b"GET / HTTP/1.1\r\n\r\n")[2] == (b":authority", b"")


def test_a_response_is_recorded_in_http1() -> None:
    assert recorded(b"200", [(b"a", b"1"), (b"b", b"2")]) == b"HTTP/1.1 200\r\na: 1\r\nb: 2\r\n\r\n"


# The connection.


async def test_a_request_and_its_response() -> None:
    app = H2App()
    async with connected(app) as connection:
        stream_id, response = await connection.request(GET, end=True)
        headers = await response.headers
        assert dict(headers)[b":status"] == b"200"
        assert await body_of(connection, stream_id, response) == b"GET /x "
        assert response.trailers == []
        assert response.failure is None
        await connection.done(stream_id)
        assert connection._responses == {}
    assert app.requests[0][0][:4] == GET


async def test_trailers_come_with_the_response() -> None:
    async def answer(headers: Headers, body: bytes) -> Answer:
        return Answer(body=b"ok", trailers=[(b"grpc-status", b"0")])

    async with connected(H2App(answer)) as connection:
        stream_id, response = await connection.request(GET, end=True)
        await response.headers
        assert await body_of(connection, stream_id, response) == b"ok"
        assert response.trailers == [(b"grpc-status", b"0")]


async def test_a_body_larger_than_the_window_waits_for_the_app() -> None:
    app = H2App()
    body = b"x" * 200_000
    post = [(b":method", b"POST"), *GET[1:]]
    async with connected(app) as connection:
        stream_id, response = await connection.request(post, end=False)
        await connection.send(stream_id, body[:100_000])
        await connection.send(stream_id, body[100_000:])
        await connection.end(stream_id)
        await response.headers
        assert await body_of(connection, stream_id, response) == b"POST /x " + body


async def test_a_large_response_comes_as_the_edge_takes_it() -> None:
    async def answer(headers: Headers, body: bytes) -> Answer:
        return Answer(body=b"y" * 300_000)

    async with connected(H2App(answer)) as connection:
        stream_id, response = await connection.request(GET, end=True)
        await response.headers
        assert len(await body_of(connection, stream_id, response)) == 300_000


async def test_requests_wait_for_room_the_app_allows() -> None:
    gate = asyncio.Event()

    async def answer(headers: Headers, body: bytes) -> Answer:
        await gate.wait()
        return Answer(body=b"ok")

    async with connected(H2App(answer, max_streams=1)) as connection:
        first, response = await connection.request(GET, end=True)
        second = asyncio.create_task(connection.request(GET, end=True))
        await asyncio.sleep(0.05)
        assert not second.done()
        gate.set()
        await response.headers
        await body_of(connection, first, response)
        await connection.done(first)
        async with asyncio.timeout(TIMEOUT):
            other, later = await second
        await later.headers
        assert await body_of(connection, other, later) == b"ok"


async def test_letting_go_of_a_stream_still_going_stops_it() -> None:
    gate = asyncio.Event()
    app = H2App(lambda headers, body: gate.wait())  # type: ignore[arg-type, return-value]
    async with connected(app) as connection:
        stream_id, _ = await connection.request(GET, end=True)
        await connection.done(stream_id)
        async with asyncio.timeout(TIMEOUT):
            while app.resets != [(stream_id, ErrorCodes.CANCEL)]:
                await asyncio.sleep(0.01)
        # Letting go of one already done does nothing.
        await connection.done(stream_id)


async def test_an_app_going_away_fails_what_is_still_coming(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, "wildburrow.edge.app")
    gate = asyncio.Event()
    app = H2App(lambda headers, body: gate.wait())  # type: ignore[arg-type, return-value]
    async with connected(app) as connection:
        stream_id, response = await connection.request(GET, end=True)
        for task in TUNNELS[-1].tasks:
            task.cancel()
        with pytest.raises(AppGone, match=r"^the connection to the app ended$"):
            async with asyncio.timeout(TIMEOUT):
                await response.headers
        assert connection.closed
        assert await response.body.get() is None
        with pytest.raises(AppGone, match=r"^the connection to the app ended$"):
            await connection.request(GET, end=True)
        with pytest.raises(AppGone, match=r"^the connection to the app ended$"):
            await connection.send(stream_id, b"late")
        with pytest.raises(AppGone, match=r"^the connection to the app ended$"):
            await connection.end(stream_id)


def goodbye(after_request: bool) -> Script:
    async def script(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        conn = H2Connection(H2Configuration(client_side=False))
        conn.initiate_connection()
        if after_request:
            writer.write(conn.data_to_send())
            while not any(isinstance(event, RequestReceived) for event in conn.receive_data(await reader.read(65536))):
                pass
        # Else its hello and goodbye come together.
        conn.close_connection()
        writer.write(conn.data_to_send())
        await writer.drain()
        await reader.read()

    return script


async def test_an_app_saying_goodbye_ends_the_connection() -> None:
    connection = await AppConnection.open(tunnel(goodbye(after_request=True)), PEER, TIMEOUT)
    _, response = await connection.request(GET, end=True)
    with pytest.raises(AppGone, match=r"^the connection to the app ended$"):
        async with asyncio.timeout(TIMEOUT):
            await response.headers
    assert connection.closed


async def test_an_app_hanging_up_ends_the_connection() -> None:
    async def hang_up(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        conn = H2Connection(H2Configuration(client_side=False))
        conn.initiate_connection()
        conn.receive_data(await reader.read(65536))
        writer.write(conn.data_to_send())
        await writer.drain()
        writer.write_eof()
        await reader.read()

    connection = await AppConnection.open(tunnel(hang_up), PEER, TIMEOUT)
    async with asyncio.timeout(TIMEOUT):
        while not connection.closed:
            await asyncio.sleep(0.01)


async def test_an_app_saying_goodbye_at_hello_is_unavailable() -> None:
    with pytest.raises(AppUnavailable, match=r"^went away instead of answering$"):
        await AppConnection.open(tunnel(goodbye(after_request=False)), PEER, TIMEOUT)


async def test_an_app_speaking_nonsense_after_saying_hello_is_dropped(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, "wildburrow.edge.app")

    async def nonsense(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        conn = H2Connection(H2Configuration(client_side=False))
        conn.initiate_connection()
        writer.write(conn.data_to_send())
        conn.receive_data(await reader.read(65536))
        writer.write(conn.data_to_send())
        # The edge acknowledges the app's settings only once it has its hello, so the nonsense comes after.
        while not any(isinstance(event, SettingsAcknowledged) for event in conn.receive_data(await reader.read(65536))):
            pass
        writer.write(b"\x00\x00\x01\x00\x00\x00\x00\x00\x00x")
        await writer.drain()
        await reader.read()

    connection = await AppConnection.open(tunnel(nonsense), PEER, TIMEOUT)
    async with asyncio.timeout(TIMEOUT):
        while not connection.closed:
            await asyncio.sleep(0.01)
    assert caplog.messages == [
        "the HTTP/2 connection to an app failed: "
        "Received frame with invalid header: Stream ID must be non-zero for DataFrame"
    ]


async def test_an_app_resetting_a_stream_fails_its_response() -> None:
    async def resetting(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        conn = H2Connection(H2Configuration(client_side=False))
        conn.initiate_connection()
        writer.write(conn.data_to_send())
        while data := await reader.read(65536):
            for event in conn.receive_data(data):
                if getattr(event, "headers", None) is not None:
                    conn.reset_stream(event.stream_id)  # type: ignore[attr-defined]
            writer.write(conn.data_to_send())
            await writer.drain()

    connection = await AppConnection.open(tunnel(resetting), PEER, TIMEOUT)
    _, response = await connection.request(GET, end=True)
    with pytest.raises(AppGone, match=r"^the app reset the stream: <ErrorCodes.NO_ERROR: 0>$"):
        async with asyncio.timeout(TIMEOUT):
            await response.headers
    connection.close()
    # Closing twice is the same as once.
    connection.close()


# An app that doesn't speak HTTP/2.


# An HTTP/1.1 answer is too short to be a whole frame, so it's the hang-up that tells.
@pytest.mark.parametrize("reply", [b"HTTP/1.1 400 Bad Request\r\n\r\n", b""])
async def test_an_app_answering_otherwise_is_unavailable(reply: bytes) -> None:
    async def http1(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.read(100)
        writer.write(reply)
        await writer.drain()

    with pytest.raises(AppUnavailable, match=r"^closed instead of answering$"):
        await AppConnection.open(tunnel(http1), PEER, TIMEOUT)


async def test_an_app_saying_nothing_is_unavailable() -> None:
    async def silent(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.read()

    found = tunnel(silent)
    with pytest.raises(AppUnavailable, match=r"^TimeoutError$"):
        await AppConnection.open(found, PEER, 0.05)
    # The tunnel stream it took is let go of.
    async with asyncio.timeout(TIMEOUT):
        await asyncio.gather(*found.tasks)


async def test_an_unreachable_tunnel_says_so() -> None:
    with pytest.raises(TunnelUnavailable, match="gone"):
        await AppConnection.open(Unavailable(), PEER, TIMEOUT)


# Shared by every visitor.


async def test_each_tunnel_has_one_connection_shared_until_it_ends() -> None:
    apps = Apps()
    app = H2App()
    found = tunnel(app.handle)
    first, second = await asyncio.gather(apps.get(found, PEER, TIMEOUT), apps.get(found, PEER, TIMEOUT))
    assert first is second
    assert found.opened == 1
    first.close()
    again = await apps.get(found, PEER, TIMEOUT)
    assert again is not first
    assert found.opened == 2
    other = await apps.get(tunnel(app.handle), PEER, TIMEOUT)
    apps.close()
    assert again.closed
    assert other.closed


async def test_a_body_goes_out_a_byte_at_a_time_through_a_window_of_one() -> None:
    app = H2App(window=1)
    post = [(b":method", b"POST"), *GET[1:]]
    async with connected(app) as connection:
        stream_id, response = await connection.request(post, end=False)
        async with asyncio.timeout(TIMEOUT):
            await connection.send(stream_id, b"abc")
        await connection.end(stream_id)
        await response.headers
        assert await body_of(connection, stream_id, response) == b"POST /x abc"


async def test_an_app_too_slow_to_say_hello_is_unavailable_to_every_visitor() -> None:
    async def silent(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.read()

    with pytest.raises(AppUnavailable, match=r"^TimeoutError$"):
        async with asyncio.timeout(TIMEOUT):
            await Apps().get(tunnel(silent), PEER, 0.05)


async def test_a_request_cut_short_as_it_starts_leaves_its_place_free() -> None:
    async def answer(headers: Headers, body: bytes) -> Answer:
        return Answer(body=b"ok")

    async with connected(H2App(answer, max_streams=1)) as connection:
        flush = connection._flush
        stuck = asyncio.Event()

        async def stalled() -> None:
            await stuck.wait()

        connection._flush = stalled  # type: ignore[method-assign]
        # Cut short as a visitor's reset cuts it, with a body still to come.
        starting = asyncio.create_task(connection.request(GET, end=False))
        await asyncio.sleep(0.01)
        starting.cancel()
        with pytest.raises(asyncio.CancelledError):
            await starting
        connection._flush = flush  # type: ignore[method-assign]
        # Anything else that was flushing then goes on.
        stuck.set()
        async with asyncio.timeout(TIMEOUT):
            stream_id, response = await connection.request(GET, end=True)
            await response.headers
            assert await body_of(connection, stream_id, response) == b"ok"

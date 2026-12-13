import asyncio
import contextlib
from collections.abc import AsyncIterator, Awaitable, Callable

import pytest

from tests.conftest import free_port
from tests.h2app import H2App, listening
from wildburrow.client import http2
from wildburrow.client.http2 import HELLO, asking, says, speaks_http2
from wildburrow.client.http2 import listening as rechecked

type Handler = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]


@contextlib.asynccontextmanager
async def serving(handle: Handler) -> AsyncIterator[int]:
    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    async with server:
        yield server.sockets[0].getsockname()[1]
        server.close_clients()


def answering(*replies: bytes, seen: list[bytes] | None = None) -> Handler:
    """An app answering each connection's first message with the next of `replies`, keeping what it was sent."""
    left = list(replies)

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        got = await reader.readuntil(b"\r\n\r\n")
        if seen is not None:
            seen.append(got)
        writer.write(left.pop(0))
        await writer.drain()
        writer.close()

    return handle


def asked(port: int) -> bytes:
    return asking("127.0.0.1", port)


async def test_the_check_names_itself_and_offers_to_switch() -> None:
    assert asking("127.0.0.1", 3000) == (
        b"OPTIONS /wildburrow-http2-check HTTP/1.1\r\nHost: 127.0.0.1:3000\r\n"
        b"User-Agent: wildburrow (checking whether this app speaks HTTP/2)\r\n"
        b"Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAIAAAAA\r\n\r\n"
    )
    assert asking("::1", 3000).split(b"\r\n")[1] == b"Host: [::1]:3000"


@pytest.mark.parametrize(
    "reply",
    [
        b"HTTP/1.1 204 No Content\r\n\r\n",
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.0 405 Method Not Allowed\r\n\r\n",
        b"HTTP/1.1 1010\r\n\r\n",
    ],
)
async def test_an_app_answering_in_http1_is_http1_and_sees_nothing_but_the_named_request(reply: bytes) -> None:
    seen: list[bytes] = []
    async with serving(answering(reply, seen=seen)) as port:
        assert await speaks_http2("127.0.0.1", port) is False
    assert seen == [asked(port)]


async def test_an_app_switching_to_http2_speaks_it_without_the_hello() -> None:
    seen: list[bytes] = []
    reply = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n"
    async with serving(answering(reply, seen=seen)) as port:
        assert await speaks_http2("127.0.0.1", port) is True
    assert seen == [asked(port)]


async def test_an_app_that_speaks_only_http2_gets_the_hello_after_the_request() -> None:
    app = H2App()
    async with listening(app) as port:
        assert await speaks_http2("127.0.0.1", port) is True
    # The request it turned away, then the hello.
    assert app.connections == 2


@pytest.mark.parametrize(
    "reply",
    [
        b"",
        # Nine bytes that aren't a SETTINGS frame, then the same type on another stream.
        b"\x00\x00\x00\x05\x00\x00\x00\x00\x00",
        b"\x00\x00\x00\x04\x00\x00\x00\x00\x01",
        b"HTTP/1.1 400 Bad Request\r\n\r\n",
    ],
)
async def test_an_app_answering_the_hello_otherwise_is_http1(reply: bytes) -> None:
    seen: list[bytes] = []
    async with serving(answering(b"", reply, seen=seen)) as port:
        assert await speaks_http2("127.0.0.1", port) is False
    assert seen == [asked(port), HELLO[: HELLO.index(b"\r\n\r\n") + 4]]


async def test_an_app_that_says_nothing_is_http1() -> None:
    seen: list[bytes] = []

    async def silent(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        seen.append(await reader.readuntil(b"\r\n\r\n"))
        await reader.read()
        writer.close()

    async with serving(silent) as port:
        assert await speaks_http2("127.0.0.1", port, wait=0.05) is False
    assert seen == [asked(port), HELLO[: HELLO.index(b"\r\n\r\n") + 4]]


async def test_an_app_gone_before_the_hello_is_not_known_yet() -> None:
    port = free_port()
    server = await asyncio.start_server(answering(b""), "127.0.0.1", port)

    async def stop(*args: object) -> None:
        server.close()
        server.close_clients()
        await server.wait_closed()

    async with server:
        original = asyncio.open_connection
        calls = 0

        async def once(host: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            nonlocal calls
            calls += 1
            if calls == 2:
                await stop()
            return await original(host, port)

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(asyncio, "open_connection", once)
            assert await speaks_http2("127.0.0.1", port) is None


async def test_nothing_listening_is_not_known() -> None:
    assert await speaks_http2("127.0.0.1", free_port()) is None


async def test_an_app_not_up_yet_is_checked_again_until_it_is() -> None:
    port = free_port()
    app = H2App()
    checking = asyncio.create_task(rechecked("127.0.0.1", port, recheck=0.02))
    await asyncio.sleep(0.1)
    assert not checking.done()
    server = await asyncio.start_server(app.handle, "127.0.0.1", port)
    async with server:
        async with asyncio.timeout(2):
            assert await checking is True
        server.close_clients()


def test_what_the_check_says() -> None:
    assert says(True, "localhost", 3000) == "localhost:3000 speaks HTTP/2, which the server speaks to it"
    assert says(False, "localhost", 3000) == (
        "localhost:3000 speaks HTTP/1.1 (checked with a request for /wildburrow-http2-check, which --http 1 skips; "
        "--http 2 if it speaks HTTP/2 but turns down upgrades)"
    )


async def test_the_check_goes_to_the_host_and_port_it_was_given(monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[tuple[str, int]] = []
    real = asyncio.open_connection

    async def spy(host: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        asked.append((host, port))
        return await real(host, port)

    monkeypatch.setattr(asyncio, "open_connection", spy)
    async with listening(H2App()) as port:
        assert await speaks_http2("127.0.0.1", port) is True
    assert asked == [("127.0.0.1", port), ("127.0.0.1", port)]


async def test_looking_again_asks_the_same_host(monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[tuple[str, int]] = []
    answers = [None, True]

    async def check(host: str, port: int, path: str, user_agent: str) -> bool | None:
        asked.append((host, port))
        assert (path, user_agent) == ("/p", "a")
        return answers.pop(0)

    monkeypatch.setattr(http2, "speaks_http2", check)
    assert await rechecked("127.0.0.2", 7, 0, "/p", "a") is True
    assert asked == [("127.0.0.2", 7), ("127.0.0.2", 7)]

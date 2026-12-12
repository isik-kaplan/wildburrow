import asyncio
import contextlib
from collections.abc import AsyncIterator, Awaitable, Callable

import pytest

from tests.conftest import free_port
from tests.h2app import H2App, listening
from wildburrow.client import http2
from wildburrow.client.http2 import HELLO, says, speaks_http2
from wildburrow.client.http2 import listening as rechecked

type Handler = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]


@contextlib.asynccontextmanager
async def serving(handle: Handler) -> AsyncIterator[int]:
    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    async with server:
        yield server.sockets[0].getsockname()[1]
        server.close_clients()


def answering(reply: bytes) -> Handler:
    """An HTTP/1.1 app answering whatever it's sent with `reply`."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(reply)
        await writer.drain()
        writer.close()

    return handle


async def test_an_http2_app_is_found_to_speak_it() -> None:
    app = H2App()
    async with listening(app) as port:
        assert await speaks_http2("127.0.0.1", port) is True
    assert app.connections == 1


@pytest.mark.parametrize(
    "reply",
    [
        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 505 HTTP Version Not Supported\r\n\r\n",
        b"",
        # Nine bytes that aren't a SETTINGS frame, then the same type on another stream.
        b"\x00\x00\x00\x05\x00\x00\x00\x00\x00",
        b"\x00\x00\x00\x04\x00\x00\x00\x00\x01",
    ],
)
async def test_anything_else_is_http1(reply: bytes) -> None:
    async with serving(answering(reply)) as port:
        assert await speaks_http2("127.0.0.1", port) is False


async def test_an_app_that_says_nothing_is_http1() -> None:
    seen: list[bytes] = []

    async def silent(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        seen.append(await reader.readexactly(len(HELLO)))
        await reader.read()

    async with serving(silent) as port:
        assert await speaks_http2("127.0.0.1", port, wait=0.05) is False
    assert seen == [HELLO]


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
        'localhost:3000 speaks HTTP/1.1 (checked with an HTTP/2 hello, which your app may log as "PRI * HTTP/2.0"; '
        "--http 1 skips the check)"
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
    assert asked == [("127.0.0.1", port)]


async def test_looking_again_asks_the_same_host(monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[tuple[str, int]] = []
    answers = [None, True]

    async def check(host: str, port: int) -> bool | None:
        asked.append((host, port))
        return answers.pop(0)

    monkeypatch.setattr(http2, "speaks_http2", check)
    assert await rechecked("127.0.0.2", 7, recheck=0) is True
    assert asked == [("127.0.0.2", 7), ("127.0.0.2", 7)]

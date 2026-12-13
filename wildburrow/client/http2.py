"""Whether the local app speaks HTTP/2 without TLS, for the server to speak it to the app."""

import asyncio
from collections.abc import Awaitable, Callable
from enum import Enum

from wildburrow.protocol import NAME


def check_path(name: str) -> str:
    """The path the check asks an app for, on a server called `name`."""
    return f"/{name}-http2-check"


def agent(name: str) -> str:
    """The user agent the check says it's from, on a server called `name`."""
    return f"{name} (checking whether this app speaks HTTP/2)"


# First, a request any HTTP/1.1 app logs under the server's name, offering to switch to HTTP/2.
CHECK_PATH = check_path(NAME)
AGENT = agent(NAME)
# An empty SETTINGS frame's payload would do, but some servers want a value: push off.
UPGRADE_SETTINGS = "AAIAAAAA"
SWITCHING = b"101"
# Only for an app that doesn't answer that in HTTP/1.1, what every HTTP/2 connection starts with, which no header can
# be added to: the preface and an empty SETTINGS frame.
HELLO = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + b"\x00\x00\x00\x04\x00\x00\x00\x00\x00"
# An HTTP/2 app answers with a SETTINGS frame: its header's fourth byte is the type, 4, and its stream is 0.
FRAME_HEADER = 9
SETTINGS = b"\x04"
CONNECTION_STREAM = b"\x00\x00\x00\x00"
WAIT = 2.0
# How often to look again for an app that isn't listening yet.
RECHECK = 2.0


class Http(Enum):
    """Which HTTP the server speaks to the app: whichever it answers to, or the one asked for."""

    AUTO = "auto"
    HTTP1 = "1"
    HTTP2 = "2"


def says(result: bool, host: str, port: int, path: str = CHECK_PATH) -> str:
    """The line telling the user what the check found, and what it left in the app's log."""
    if result:
        return f"{host}:{port} speaks HTTP/2, which the server speaks to it"
    return (
        f"{host}:{port} speaks HTTP/1.1 (checked with a request for {path}, which --http 1 skips; "
        "--http 2 if it speaks HTTP/2 but turns down upgrades)"
    )


def asking(host: str, port: int, path: str = CHECK_PATH, user_agent: str = AGENT) -> bytes:
    """The request asking the app to switch to HTTP/2, which says whose it is."""
    authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    return (
        f"OPTIONS {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {user_agent}\r\n"
        f"Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: {UPGRADE_SETTINGS}\r\n\r\n"
    ).encode()


async def _answer(
    host: str, port: int, data: bytes, read: Callable[[asyncio.StreamReader], Awaitable[bytes]], wait: float
) -> bytes | None:
    """What the app answers `data` with, as far as `read` reads; b"" when it doesn't; None when nothing listens."""
    try:
        reader, writer = await asyncio.open_connection(host, port)
    except OSError:
        return None
    try:
        writer.write(data)
        await writer.drain()
        async with asyncio.timeout(wait):
            return await read(reader)
    except OSError, TimeoutError, asyncio.IncompleteReadError:
        # Closed on it, or never answered. Any bytes neither HTTP/1 nor a SETTINGS frame's header say the same.
        return b""  # pragma: no mutate
    finally:
        writer.close()


async def speaks_http2(
    host: str, port: int, wait: float = WAIT, path: str = CHECK_PATH, user_agent: str = AGENT
) -> bool | None:
    """Whether the app on `port` speaks HTTP/2; None when nothing listens there yet.

    An app answering in HTTP/1.1 has its answer: switching to HTTP/2, or not. Only an app that doesn't, as one that
    speaks nothing but HTTP/2 doesn't, gets the HTTP/2 hello, which it answers with its settings.
    """
    line = await _answer(host, port, asking(host, port, path, user_agent), lambda reader: reader.readline(), wait)
    if line is None or line.startswith(b"HTTP/1."):
        return None if line is None else line.split()[1:2] == [SWITCHING]
    header = await _answer(host, port, HELLO, lambda reader: reader.readexactly(FRAME_HEADER), wait)
    if header is None:
        return None
    return header[3:4] == SETTINGS and header[5:] == CONNECTION_STREAM


async def listening(
    host: str, port: int, recheck: float = RECHECK, path: str = CHECK_PATH, user_agent: str = AGENT
) -> bool:
    """Whether the app speaks HTTP/2, looking again every `recheck` seconds until something listens on `port`."""
    while True:
        found = await speaks_http2(host, port, path=path, user_agent=user_agent)
        if found is not None:
            return found
        await asyncio.sleep(recheck)

"""Whether the local app speaks HTTP/2 without TLS, for the server to speak it to the app."""

import asyncio
from enum import Enum

# What every HTTP/2 connection starts with, which no header can be added to: the preface and an empty SETTINGS frame.
HELLO = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + b"\x00\x00\x00\x04\x00\x00\x00\x00\x00"
# An HTTP/2 app answers with a SETTINGS frame: its header's fourth byte is the type, 4, and its stream is 0.
FRAME_HEADER = 9
SETTINGS = 4
CONNECTION_STREAM = b"\x00\x00\x00\x00"
WAIT = 2.0
# How often to look again for an app that isn't listening yet.
RECHECK = 2.0


class Http(Enum):
    """Which HTTP the server speaks to the app: whichever it answers to, or the one asked for."""

    AUTO = "auto"
    HTTP1 = "1"
    HTTP2 = "2"


def says(result: bool, host: str, port: int) -> str:
    """The line telling the user what the check found and what it may have left in the app's log."""
    if result:
        return f"{host}:{port} speaks HTTP/2, which the server speaks to it"
    return (
        f"{host}:{port} speaks HTTP/1.1 (checked with an HTTP/2 hello, which your app may log as "
        f'"PRI * HTTP/2.0"; --http 1 skips the check)'
    )


async def speaks_http2(host: str, port: int, wait: float = WAIT) -> bool | None:
    """Whether the app on `port` answers an HTTP/2 hello in kind; None when nothing listens there yet."""
    try:
        reader, writer = await asyncio.open_connection(host, port)
    except OSError:
        return None
    try:
        writer.write(HELLO)
        await writer.drain()
        async with asyncio.timeout(wait):
            header = await reader.readexactly(FRAME_HEADER)
        return header[3] == SETTINGS and header[5:] == CONNECTION_STREAM
    except OSError, TimeoutError, asyncio.IncompleteReadError:
        # An HTTP/1.1 app that closes on the hello, or never answers it.
        return False
    finally:
        writer.close()


async def listening(host: str, port: int, recheck: float = RECHECK) -> bool:
    """Whether the app speaks HTTP/2, looking again every `recheck` seconds until something listens on `port`."""
    while True:
        found = await speaks_http2(host, port)
        if found is not None:
            return found
        await asyncio.sleep(recheck)

"""
HTTP/2 to a tunnel's app, for one whose client found it speaks HTTP/2: one connection through one tunnel stream,
carrying every visitor's requests to it at once, trailers and all.
"""

import asyncio
import contextlib
import logging
import weakref
from typing import Any

from h2.connection import H2Connection
from h2.errors import ErrorCodes
from h2.events import (
    ConnectionTerminated,
    DataReceived,
    Event,
    RemoteSettingsChanged,
    ResponseReceived,
    StreamEnded,
    StreamReset,
    TrailersReceived,
    WindowUpdated,
)
from h2.exceptions import H2Error

from wildburrow.core.errors import TunnelUnavailable
from wildburrow.core.types import Destination, Peer, StreamReader, StreamWriter
from wildburrow.edge.exchange import HEADER_CODING, LINE_END
from wildburrow.edge.messages import HEAD_END, HOP_BY_HOP
from wildburrow.streams import CHUNK

log = logging.getLogger(__name__)
TRAILERS = b"trailers"

type Headers = list[tuple[bytes, bytes]]


class AppUnavailable(Exception):
    """The app didn't answer in HTTP/2."""


class AppGone(Exception):
    """The connection to the app ended before the response did."""


def request_headers(head: bytes) -> Headers:
    """An HTTP/1.1 request head, as the edge would send it, in HTTP/2."""
    line, *rest = head.removesuffix(HEAD_END).split(LINE_END)
    # The edge made this line, with no whitespace but its two spaces: splitting on any whitespace is the same.
    method, target, _ = line.split(b" ")  # pragma: no mutate
    host = b""
    fields: Headers = []
    for field in rest:
        name, _, value = field.partition(b":")
        name, value = name.strip().lower(), value.strip()
        if name == b"host":
            host = value
        elif name.decode(HEADER_CODING) not in HOP_BY_HOP and (name != b"te" or value == TRAILERS):
            fields.append((name, value))
    return [(b":method", method), (b":scheme", b"http"), (b":authority", host), (b":path", target), *fields]


def recorded(status: bytes, headers: Headers) -> bytes:
    """A response head in HTTP/1.1, for the record of what crossed."""
    lines = [b"HTTP/1.1 " + status, *(name + b": " + value for name, value in headers)]
    return LINE_END.join(lines) + HEAD_END


class Response:
    """What the app answers on one stream, as it comes."""

    def __init__(self) -> None:
        self.headers: asyncio.Future[Headers] = asyncio.get_running_loop().create_future()
        # Each piece of the body with how much of the window it took, then None at its end.
        self.body: asyncio.Queue[tuple[bytes, int] | None] = asyncio.Queue()
        self.trailers: Headers = []
        self.failure: Exception | None = None

    def fail(self, exc: Exception) -> None:
        self.failure = exc
        if not self.headers.done():
            self.headers.set_exception(exc)
        self.body.put_nowait(None)


class AppConnection:
    def __init__(self, reader: StreamReader, writer: StreamWriter) -> None:
        self._reader, self._writer = reader, writer
        # h2's defaults: the client's side, with headers left as bytes.
        self._conn = H2Connection()
        self._responses: dict[int, Response] = {}
        self._wake = asyncio.Event()
        self._reading: asyncio.Task[None] | None = None
        self.closed = False

    @classmethod
    async def open(cls, tunnel: Destination, peer: Peer, wait: float) -> AppConnection:
        """A connection to the app, once it's answered in HTTP/2."""
        reader, writer = await tunnel.open_stream(peer)
        connection = cls(reader, writer)
        try:
            await connection._start(wait)
        except AppUnavailable, TunnelUnavailable:
            writer.close()
            raise
        except (OSError, TimeoutError, H2Error) as exc:
            writer.close()
            raise AppUnavailable(str(exc) or type(exc).__name__) from None
        return connection

    async def _start(self, wait: float) -> None:
        self._conn.initiate_connection()
        await self._flush()
        async with asyncio.timeout(wait):
            while True:
                data = await self._reader.read(CHUNK)
                if not data:
                    raise AppUnavailable("closed instead of answering")
                events = self._conn.receive_data(data)
                await self._flush()
                if any(isinstance(event, RemoteSettingsChanged) for event in events):
                    break
        if not self._events(events):
            raise AppUnavailable("went away instead of answering")
        self._reading = asyncio.create_task(self._read())

    async def _flush(self) -> None:
        if data := self._conn.data_to_send():
            self._writer.write(data)
            await self._writer.drain()

    async def _read(self) -> None:
        try:
            while data := await self._reader.read(CHUNK):
                if not self._events(self._conn.receive_data(data)):
                    return
                await self._flush()
        except (OSError, H2Error) as exc:
            log.info("the HTTP/2 connection to an app failed: %s", exc)
        finally:
            self.close()

    def _events(self, events: list[Event]) -> bool:
        for event in events:
            match event:
                case ResponseReceived(stream_id=int(stream_id), headers=headers):
                    self._responses[stream_id].headers.set_result(list(headers or []))
                case DataReceived(stream_id=int(stream_id), data=bytes(data), flow_controlled_length=int(size)):
                    self._responses[stream_id].body.put_nowait((data, size))
                case TrailersReceived(stream_id=int(stream_id), headers=headers):
                    self._responses[stream_id].trailers = list(headers or [])
                case StreamEnded(stream_id=int(stream_id)):
                    self._responses[stream_id].body.put_nowait(None)
                    # A stream ending makes room for one more.
                    self._woken()
                case StreamReset(stream_id=int(stream_id), error_code=code):
                    self._responses[stream_id].fail(AppGone(f"the app reset the stream: {code!r}"))
                    self._woken()
                case WindowUpdated() | RemoteSettingsChanged():
                    self._woken()
                case ConnectionTerminated():
                    return False
        return True

    def _woken(self) -> None:
        self._wake.set()
        self._wake = asyncio.Event()

    def close(self) -> None:
        """Ends the connection, and every response still coming on it."""
        if self.closed:
            return
        self.closed = True
        for response in self._responses.values():
            response.fail(AppGone("the connection to the app ended"))
        self._woken()
        self._writer.close()

    async def request(self, headers: Headers, end: bool) -> tuple[int, Response]:
        """Starts a request, once the app has room for one more, returning its stream and the response to come."""
        while not self.closed and self._conn.open_outbound_streams >= self._conn.remote_settings.max_concurrent_streams:
            await self._wake.wait()
        if self.closed:
            raise AppGone("the connection to the app ended")
        stream_id = self._conn.get_next_available_stream_id()
        response = self._responses[stream_id] = Response()
        self._conn.send_headers(stream_id, headers, end_stream=end)
        try:
            await self._flush()
        except BaseException:
            # Cut short before the caller has the stream to let go of: let go of it here, or it holds a place for good.
            self._forget(stream_id)
            raise
        return stream_id, response

    def _forget(self, stream_id: int) -> None:
        """Lets go of a stream, stopping it if it's still going, which the next flush tells the app."""
        self._responses.pop(stream_id, None)
        with contextlib.suppress(H2Error):
            self._conn.reset_stream(stream_id, ErrorCodes.CANCEL)

    async def send(self, stream_id: int, data: bytes) -> None:
        """Sends a request's body as fast as the app lets it."""
        while data:
            if self.closed:
                raise AppGone("the connection to the app ended")
            window = min(self._conn.local_flow_control_window(stream_id), self._conn.max_outbound_frame_size)
            if window <= 0:
                await self._wake.wait()
                continue
            self._conn.send_data(stream_id, data[:window])
            data = data[window:]
            await self._flush()

    async def end(self, stream_id: int) -> None:
        """Ends a request's body."""
        if self.closed:
            raise AppGone("the connection to the app ended")
        self._conn.end_stream(stream_id)
        await self._flush()

    async def taken(self, stream_id: int, size: int) -> None:
        """Hands back window for body the edge has passed on."""
        self._conn.acknowledge_received_data(size, stream_id)
        await self._flush()

    async def done(self, stream_id: int) -> None:
        """Lets go of a stream, stopping it if it's still going."""
        self._forget(stream_id)
        with contextlib.suppress(OSError):
            await self._flush()


class Apps:
    """The HTTP/2 connection to each tunnel's app, opened when its first request comes and shared by every visitor."""

    def __init__(self) -> None:
        self._open: weakref.WeakKeyDictionary[Any, AppConnection] = weakref.WeakKeyDictionary()
        self._opening: weakref.WeakKeyDictionary[Any, asyncio.Lock] = weakref.WeakKeyDictionary()

    async def get(self, tunnel: Destination, peer: Peer, wait: float) -> AppConnection:
        async with self._opening.setdefault(tunnel, asyncio.Lock()):
            found = self._open.get(tunnel)
            if found is None or found.closed:
                found = self._open[tunnel] = await AppConnection.open(tunnel, peer, wait)
            return found

    def close(self) -> None:
        for connection in list(self._open.values()):
            connection.close()

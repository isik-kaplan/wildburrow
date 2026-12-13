"""Many tunnel streams over the one websocket a client keeps with its server, from 0.11.0.

A stream is a run of binary messages on the control connection, beside its JSON text: a kind, the stream's id and a
payload. The server opens a stream, and the client answers whether its app took the connection. Each side sends a
stream only as many bytes as the other has room for, and grants more as it reads, so a visitor who reads slowly holds
up only their own stream.
"""

import asyncio
import contextlib
import struct
from collections.abc import Awaitable, Callable

from websockets.exceptions import ConnectionClosed

from wildburrow.core.errors import TunnelUnavailable
from wildburrow.streams import CHUNK

OPEN, OPENED, FAILED, DATA, EOF, CLOSE, CREDIT = range(7)
KINDS = 7
HEADER = struct.Struct(">BI")
COUNT = struct.Struct(">I")
# Room each side keeps for a stream's unread bytes: enough for a download at about 30 MB/s over a 30 ms round trip.
WINDOW = 1 << 20
# A frame fits wherever a chunk on a websocket of its own did.
FRAME = CHUNK - HEADER.size
UNREACHABLE = "the client could not reach its local port"
CLOSED = "the other side closed the stream"

Send = Callable[[bytes], Awaitable[None]]


class MuxError(ValueError):
    """A frame the protocol has no place for."""


def frame(kind: int, stream_id: int, payload: bytes = b"") -> bytes:
    return HEADER.pack(kind, stream_id) + payload


class Stream:
    """One stream's reading and writing ends, as `relay` and the edge use them."""

    def __init__(self, mux: Mux, stream_id: int) -> None:
        self.id = stream_id
        self._mux = mux
        self._buffer = bytearray()
        self._eof = False
        # Bytes read since the other side was last told it may send more.
        self._read = 0
        # Bytes the other side still has room for.
        self._credit = WINDOW
        self._outgoing = bytearray()
        self._ending = False
        # Why writing can't go on, once it can't.
        self._broken: str | None = None
        self._readable = asyncio.Event()
        self._writable = asyncio.Event()

    async def read(self, n: int = -1) -> bytes:
        while not self._buffer and not self._eof:
            self._readable.clear()
            await self._readable.wait()
        size = len(self._buffer) if n < 0 else n
        chunk = bytes(self._buffer[:size])
        del self._buffer[:size]
        self._read += len(chunk)
        # WINDOW is even, so halving it either way is the same number.
        if self._read >= WINDOW // 2 and not self._eof:  # pragma: no mutate
            granted, self._read = self._read, 0
            await self._mux.quietly(frame(CREDIT, self.id, COUNT.pack(granted)))
        return chunk

    def write(self, data: bytes) -> None:
        self._outgoing += data

    def can_write_eof(self) -> bool:
        return True

    def write_eof(self) -> None:
        self._ending = True

    async def drain(self) -> None:
        while self._outgoing:
            while not self._credit and self._broken is None:
                self._writable.clear()
                await self._writable.wait()
            self._check()
            size = min(len(self._outgoing), self._credit, FRAME)
            payload = bytes(self._outgoing[:size])
            del self._outgoing[:size]
            self._credit -= size
            await self._mux.send(frame(DATA, self.id, payload))
        if self._ending:
            self._check()
            self._ending = False
            await self._mux.send(frame(EOF, self.id))

    def close(self) -> None:
        self._mux.closed(self)

    def _check(self) -> None:
        if self._broken is not None:
            raise BrokenPipeError(self._broken)

    def _received(self, data: bytes) -> None:
        if len(self._buffer) + len(data) > WINDOW:
            raise MuxError(f"stream {self.id} overran its window")
        self._buffer += data
        self._readable.set()

    def _ended(self) -> None:
        self._eof = True
        self._readable.set()

    def _granted(self, count: int) -> None:
        self._credit += count
        self._writable.set()

    def _broke(self, reason: str) -> None:
        self._broken = reason
        self._ended()
        self._writable.set()


class Mux:
    """The streams on one connection, by id."""

    def __init__(self, send: Send, opened: Callable[[Stream], None] | None = None) -> None:
        self._send = send
        # What the client does with a stream the server opens; None on the server, which opens them.
        self._opened = opened
        self._streams: dict[int, Stream] = {}
        self._answers: dict[int, asyncio.Future[None]] = {}
        self._last = 0
        self._ended: str | None = None
        self._closing: set[asyncio.Task[None]] = set()

    async def send(self, data: bytes) -> None:
        try:
            await self._send(data)
        except ConnectionClosed as exc:
            raise BrokenPipeError(str(exc)) from exc

    async def quietly(self, data: bytes) -> None:
        """Sends `data` unless the connection is gone, which every stream then hears of."""
        with contextlib.suppress(BrokenPipeError):
            await self.send(data)

    async def open(self, wait: float) -> Stream:
        """A new stream to the client's app, once the client says, within `wait` seconds, that the app took it."""
        if self._ended is not None:
            raise TunnelUnavailable(self._ended)
        self._last += 1
        stream = self._streams[self._last] = Stream(self, self._last)
        answer = self._answers[stream.id] = asyncio.get_running_loop().create_future()
        try:
            await self.send(frame(OPEN, stream.id))
            async with asyncio.timeout(wait):
                await answer
        except TimeoutError:
            stream.close()
            raise TunnelUnavailable("the client did not open a stream in time") from None
        except BrokenPipeError as exc:
            stream.close()
            raise TunnelUnavailable(str(exc)) from exc
        finally:
            del self._answers[stream.id]
        return stream

    async def accept(self, stream: Stream) -> None:
        await self.quietly(frame(OPENED, stream.id))

    async def refuse(self, stream: Stream) -> None:
        self._streams.pop(stream.id, None)
        stream._broke(UNREACHABLE)
        await self.quietly(frame(FAILED, stream.id))

    def closed(self, stream: Stream) -> None:
        """Lets go of `stream`, telling the other side unless the stream had already ended, which lets go of it."""
        if stream._broken is None:
            del self._streams[stream.id]
            stream._broke("the stream is closed")
            task = asyncio.create_task(self.quietly(frame(CLOSE, stream.id)))
            # Only keeps the task from being collected before the frame goes out.
            self._closing.add(task)  # pragma: no mutate
            task.add_done_callback(self._closing.discard)  # pragma: no mutate

    def feed(self, data: bytes) -> None:
        """Takes in one frame the other side sent."""
        try:
            kind, stream_id = HEADER.unpack_from(data)
        except struct.error:
            raise MuxError("a frame too short for its header") from None
        if kind >= KINDS:
            raise MuxError(f"unknown frame kind {kind}")
        payload = data[HEADER.size :]
        if kind == OPEN:
            if self._opened is None or stream_id in self._streams:
                raise MuxError(f"stream {stream_id} can't be opened here")
            self._opened(self._streams.setdefault(stream_id, Stream(self, stream_id)))
            return
        stream = self._streams.get(stream_id)
        # One this side has let go of: what was already on its way is dropped.
        if stream is None:
            return
        if kind in (OPENED, FAILED):
            answer = self._answers.get(stream_id)
            if answer is None or answer.done():
                raise MuxError(f"stream {stream_id} was answered unasked")
            if kind == OPENED:
                answer.set_result(None)
            else:
                del self._streams[stream_id]
                answer.set_exception(TunnelUnavailable(UNREACHABLE))
        elif kind == DATA:
            stream._received(payload)
        elif kind == EOF:
            stream._ended()
        elif kind == CLOSE:
            del self._streams[stream_id]
            stream._broke(CLOSED)
        else:
            try:
                (count,) = COUNT.unpack(payload)
            except struct.error:
                raise MuxError(f"stream {stream_id} got a credit that isn't 4 bytes") from None
            stream._granted(count)

    def end(self, reason: str) -> None:
        """Ends every stream, the connection they went over being gone."""
        self._ended = reason
        for answer in self._answers.values():
            if not answer.done():
                answer.set_exception(TunnelUnavailable(reason))
        for stream in self._streams.values():
            stream._broke(reason)
        self._streams.clear()

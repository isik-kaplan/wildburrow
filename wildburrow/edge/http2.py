"""
HTTP/2 from visitors. Each stream is a request the edge routes as it would one over HTTP/1.1, then hands to the
tunnel's app as HTTP/1.1, over tunnel streams the connection keeps open and reuses. A page that asks for hundreds of
files gets them all at once, not six at a time.
"""

import asyncio
import contextlib
import dataclasses
import logging
from collections.abc import Awaitable, Callable
from http import HTTPStatus

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.errors import ErrorCodes
from h2.events import (
    ConnectionTerminated,
    DataReceived,
    Event,
    RemoteSettingsChanged,
    RequestReceived,
    StreamEnded,
    StreamReset,
    WindowUpdated,
)
from h2.exceptions import H2Error, ProtocolError
from h2.settings import SettingCodes, Settings

from wildburrow.core.errors import TunnelUnavailable
from wildburrow.core.types import Destination, Peer, StreamReader, StreamWriter
from wildburrow.edge.app import AppConnection, AppGone, Apps, AppUnavailable, Response, recorded, request_headers
from wildburrow.edge.exchange import (
    CHUNK_SIZE,
    HEADER_CODING,
    LINE_END,
    BadMessage,
    Body,
    Buffer,
    ReadBody,
    Route,
    closes,
    request_framing,
    response_framing,
    status_of,
)
from wildburrow.edge.messages import (
    HEAD_END,
    HOP_BY_HOP,
    NOINDEX,
    TOKEN,
    UNSAFE,
    BadRequest,
    Request,
    parse_request,
    response,
)
from wildburrow.edge.watch import Counted, Watch
from wildburrow.store.record import IN, OUT
from wildburrow.streams import CHUNK

log = logging.getLogger(__name__)
ALPN = "h2"
# How many requests a visitor may have going at once on one connection, each its own tunnel stream.
MAX_STREAMS = 100
# What no header may carry, since the app reads every one back off a line of HTTP/1.1.
LAST_CHUNK = b"0" + LINE_END + LINE_END

# Where a request goes: the edge's own response, or a tunnel's app.
type RouteRequest = Callable[[Request, bytes, ReadBody], Awaitable[bytes | Route]]


class _Stream:
    """One request from the visitor, and its body as it comes."""

    def __init__(self, stream_id: int) -> None:
        self.id = stream_id
        # Each piece of the body with how much of the window it took, then None at its end.
        self.body: asyncio.Queue[tuple[bytes, int] | None] = asyncio.Queue()
        # Whether the response has begun, after which a failure can only cut the stream off.
        self.answering = False
        # Body read for the edge itself beyond what it asked for.
        self.left = b""
        self.task: asyncio.Task[None] | None = None


class _Upstream:
    """A tunnel stream, speaking HTTP/1.1 to the app."""

    def __init__(self, reader: StreamReader, writer: StreamWriter, limit: int, watch: Watch) -> None:
        self.reader = Buffer(reader, limit)
        self.writer = Counted(writer, IN, watch)
        # While kept for the next request: what lets go of it once the app does, or once it's gone unused too long.
        self.kept: asyncio.Task[None] | None = None


class _Data:
    """Writes to a visitor's stream, as `Buffer` copies a body to it."""

    def __init__(self, connection: Http2, stream_id: int) -> None:
        self._connection = connection
        self._id = stream_id
        self._pending = b""

    def write(self, data: bytes) -> None:
        self._connection.watch.crossed(OUT, data)
        self._pending += data

    async def drain(self) -> None:
        data, self._pending = self._pending, b""
        await self._connection.send(self._id, data)


def request_head(headers: list[tuple[bytes, bytes]], bodiless: bool) -> bytes:
    """The HTTP/1.1 head of a request that came as `headers`, with a body to frame unless `bodiless`."""
    pseudo: dict[bytes, bytes] = {}
    fields: list[tuple[bytes, bytes]] = []
    cookies: list[bytes] = []
    host = b""
    for name, value in headers:
        if UNSAFE.search(name.decode(HEADER_CODING)) or UNSAFE.search(value.decode(HEADER_CODING)):
            raise BadRequest("unsafe header")
        if name.startswith(b":"):
            pseudo[name] = value
        elif name == b"cookie":
            cookies.append(value)
        elif name == b"host":
            host = value
        else:
            fields.append((name, value))
    if cookies:
        # HTTP/2 lets a visitor split its cookies up, which HTTP/1.1 has in one header.
        fields.append((b"cookie", b"; ".join(cookies)))
    framed = any(name == b"content-length" for name, _ in fields)
    if not bodiless and not framed:
        fields.append((b"transfer-encoding", b"chunked"))
    method, path = pseudo.get(b":method", b""), pseudo.get(b":path", b"")
    lines = [method + b" " + path + b" HTTP/1.1", b"host: " + pseudo.get(b":authority", host)]
    lines += [name + b": " + value for name, value in fields]
    return LINE_END.join(lines) + HEAD_END


def response_headers(head: bytes) -> list[tuple[str, str]]:
    """The headers of an HTTP/1.1 response head for a visitor over HTTP/2, without those about its connection."""
    lines = head.removesuffix(HEAD_END).split(LINE_END)[1:]
    found = []
    for line in lines:
        name, sep, value = line.decode(HEADER_CODING).partition(":")
        name, value = name.strip().lower(), value.strip()
        # What a browser would drop the whole connection over, for every request on it.
        if not sep or not TOKEN.fullmatch(name) or UNSAFE.search(value):
            raise BadMessage("malformed header line")
        found.append((name, value))
    dropped = HOP_BY_HOP | {
        token.strip().lower() for name, value in found if name == "connection" for token in value.split(",")
    }
    return [(name, value) for name, value in found if name not in dropped]


class Http2:
    def __init__(
        self,
        visitor: tuple[asyncio.StreamReader, asyncio.StreamWriter],
        *,
        route: RouteRequest,
        indexed: Callable[[Destination], bool],
        peer: Peer,
        watch: Watch,
        limit: int,
        timeout: float,
        apps: Apps | None = None,
    ) -> None:
        self._reader, self._writer = visitor
        # The HTTP/2 connections to apps that speak it, shared with every other visitor's.
        self._apps = apps
        self._route = route
        self._indexed = indexed
        self._peer = peer
        self.watch = watch
        self._limit = limit
        self._timeout = timeout
        # Header names go out as given, which are lowercase, so h2 can refuse any that aren't instead of fixing them.
        # Fixing them would change nothing here, which no test can tell apart, so it isn't mutated.
        config = H2Configuration(client_side=False, normalize_outbound_headers=False)  # pragma: no mutate
        self._conn = H2Connection(config)
        self._conn.local_settings = Settings(
            client=False,
            initial_values={SettingCodes.MAX_CONCURRENT_STREAMS: MAX_STREAMS, SettingCodes.MAX_HEADER_LIST_SIZE: limit},
        )
        self._streams: dict[int, _Stream] = {}
        self._tasks: set[asyncio.Task[None]] = set()
        # Tunnel streams with nothing going, for the next request to the same tunnel.
        self._idle: dict[Destination, list[_Upstream]] = {}
        self._window = asyncio.Event()
        self._quiet: asyncio.Timeout | None = None

    def _idle_or_not(self) -> None:
        """Quiet with nothing going is idle, and let go of after a while; with streams going, a long answer or a stream
        like gRPC's can keep the visitor quiet as long as it likes."""
        if self._quiet is not None:
            idle = None if self._streams else asyncio.get_running_loop().time() + self._timeout
            self._quiet.reschedule(idle)

    async def run(self) -> None:
        self._conn.initiate_connection()
        try:
            await self._flush()
            async with asyncio.timeout(self._timeout):
                data = await self._reader.read(CHUNK)
            # Until the visitor goes, or says it's going, which h2 lets nothing more be sent after.
            while data and self._received(data):
                await self._flush()
                try:
                    async with asyncio.timeout(None) as self._quiet:
                        self._idle_or_not()
                        data = await self._reader.read(CHUNK)
                finally:
                    # Only a read waiting can be let go of: a finished timeout can't be changed.
                    self._quiet = None
            await self._flush()
        except OSError, TimeoutError:
            pass
        finally:
            for task in self._tasks:
                task.cancel()
            await asyncio.gather(*self._tasks, return_exceptions=True)
            for upstreams in self._idle.values():
                for upstream in upstreams:
                    upstream.writer.close()

    async def _flush(self) -> None:
        if data := self._conn.data_to_send():
            self._writer.write(data)
            await self._writer.drain()

    def _received(self, data: bytes) -> bool:
        """Takes in what the visitor sent; False once the connection is done for."""
        try:
            events = self._conn.receive_data(data)
        except ProtocolError as exc:
            log.info("bad HTTP/2 from %s: %s", self._peer.host, exc)
            # Telling the visitor why.
            self._conn.close_connection(ErrorCodes.PROTOCOL_ERROR)
            return False
        return all(self._event(event) for event in events)

    def _event(self, event: Event) -> bool:
        match event:
            case RequestReceived(stream_id=int(stream_id), headers=headers):
                stream = self._streams[stream_id] = _Stream(stream_id)
                self._idle_or_not()
                task = asyncio.create_task(self._serve(stream, list(headers or []), event.stream_ended is not None))
                stream.task = task
                self._tasks.add(task)
                task.add_done_callback(self._tasks.discard)
            case DataReceived(stream_id=int(stream_id), data=bytes(data), flow_controlled_length=int(size)):
                # A stream is let go of only once closed, and h2 takes any data that comes for it after that.
                self._streams[stream_id].body.put_nowait((data, size))
            case StreamEnded(stream_id=int(stream_id)) if (stream := self._streams.get(stream_id)) is not None:
                stream.body.put_nowait(None)
            case StreamReset(stream_id=int(stream_id)) if (stream := self._streams.get(stream_id)) is not None:
                # The visitor gave up on it.
                assert stream.task is not None  # noqa: S101
                stream.task.cancel()
            case WindowUpdated() | RemoteSettingsChanged():
                self._window.set()
                self._window = asyncio.Event()
            case ConnectionTerminated():
                return False
        return True

    async def send(self, stream_id: int, data: bytes) -> None:
        """Sends `data` on a stream as fast as the visitor lets it."""
        while data:
            window = min(self._conn.local_flow_control_window(stream_id), self._conn.max_outbound_frame_size)
            if window <= 0:
                await self._window.wait()
                continue
            self._conn.send_data(stream_id, data[:window])
            data = data[window:]
            await self._flush()

    async def _serve(self, stream: _Stream, headers: list[tuple[bytes, bytes]], bodiless: bool) -> None:
        try:
            await self._answer(stream, headers, bodiless)
        except (BadMessage, H2Error, OSError) as exc:
            log.info("HTTP/2 stream from %s cut short: %s", self._peer.host, exc)
            self._reset(stream, ErrorCodes.INTERNAL_ERROR)
        except Exception:
            # One request going wrong mustn't leave the visitor waiting on it, or take the others down.
            log.exception("HTTP/2 stream from %s failed", self._peer.host)
            self._reset(stream, ErrorCodes.INTERNAL_ERROR)
        finally:
            del self._streams[stream.id]
            self._idle_or_not()
            # What the visitor sent that no one read still takes up the connection's window.
            while not stream.body.empty():
                if (item := stream.body.get_nowait()) is not None:
                    self._conn.acknowledge_received_data(item[1], stream.id)
            # Answered without reading all of it, the visitor can stop sending; any other stream is closed already.
            self._reset(stream, ErrorCodes.NO_ERROR)
            # Fails only as the visitor goes, which ends the connection, cancelling this and discarding how it ended;
            # so no test can tell whether it's suppressed.
            with contextlib.suppress(OSError):  # pragma: no mutate
                await self._flush()

    def _reset(self, stream: _Stream, code: ErrorCodes) -> None:
        with contextlib.suppress(H2Error):
            self._conn.reset_stream(stream.id, code)

    async def _answer(self, stream: _Stream, headers: list[tuple[bytes, bytes]], bodiless: bool) -> None:
        try:
            head = request_head(headers, bodiless)
            if len(head) > self._limit:
                await self._own(stream, response(HTTPStatus.REQUEST_HEADER_FIELDS_TOO_LARGE))
                return
            request = dataclasses.replace(parse_request(head), peer=self._peer)
            framing = request_framing(request)
        except BadRequest as exc:
            log.info("bad request from %s: %s", self._peer.host, exc)
            await self._own(stream, response(HTTPStatus.BAD_REQUEST))
            return
        routed = await self._route(request, head, lambda size: self._take(stream, size))
        if isinstance(routed, bytes):
            self.watch.answered(request, None, status_of(routed))
            await self._own(stream, routed)
            return
        await self._forward(stream, request, routed, framing.body)

    async def _take(self, stream: _Stream, size: int) -> bytes:
        """`size` bytes of the body, for the edge answering a request itself."""
        async with asyncio.timeout(self._timeout):
            while len(stream.left) < size:
                item = await stream.body.get()
                if item is None:
                    stream.body.put_nowait(None)
                    raise asyncio.IncompleteReadError(stream.left, size)
                stream.left += item[0]
                self._conn.acknowledge_received_data(item[1], stream.id)
        found, stream.left = stream.left[:size], stream.left[size:]
        return found

    async def _own(self, stream: _Stream, reply: bytes) -> None:
        """Sends the edge's own response, made for HTTP/1.1."""
        head, _, body = reply.partition(HEAD_END)
        head += HEAD_END
        headers = [(":status", str(status_of(head))), *response_headers(head)]
        self._conn.send_headers(stream.id, headers)
        await self.send(stream.id, body)
        self._conn.end_stream(stream.id)

    async def _upstream(self, tunnel: Destination) -> _Upstream:
        reader, writer = await tunnel.open_stream(self._peer)
        return _Upstream(reader, writer, self._limit, self.watch)

    async def _ask(self, upstream: _Upstream, head: bytes) -> bytes | None:
        """Sends a bodiless request's head on a tunnel stream used before; None if the app had let it go."""
        try:
            upstream.writer.write(head)
            await upstream.writer.drain()
            return await upstream.reader.until(HEAD_END)
        except OSError, BadMessage:
            return None

    async def _forward(self, stream: _Stream, request: Request, route: Route, body: Body) -> None:
        # An ssh tunnel has no say, and speaks HTTP/1.1; a default of None would say the same as False.
        speaks = self._apps is not None and getattr(route.tunnel, "http2", False)  # pragma: no mutate
        if speaks and await self._through_app(self._apps, stream, request, route, body):  # type: ignore[arg-type]
            return
        idle = self._idle.get(route.tunnel)
        answer = None
        if body is Body.NONE and idle:
            upstream = idle.pop()
            await self._unkeep(upstream)
            if (answer := await self._ask(upstream, route.head)) is None:
                upstream.writer.close()
        if answer is None:
            try:
                upstream = await self._upstream(route.tunnel)
            except TunnelUnavailable as exc:
                log.info("could not reach the client for %s: %s", request.host, exc)
                await self._failed(stream, request, route)
                return
        sending: asyncio.Future[None] | None = None
        reusable = False
        try:
            if answer is None:
                upstream.writer.write(route.head)
                await upstream.writer.drain()
                if body is not Body.NONE:
                    sending = asyncio.ensure_future(self._upload(stream, upstream, body is Body.CHUNKED))
            reusable = await self._download(stream, request, route, upstream, answer)
        except BadMessage as exc:
            if stream.answering:
                raise
            log.info("bad response through a tunnel: %s", exc)
            await self._failed(stream, request, route)
        except TunnelUnavailable as exc:
            # Only a stream the app never took fails, and it fails before any answer.
            log.info("could not reach the client for %s: %s", request.host, exc)
            await self._failed(stream, request, route)
        finally:
            if sending is not None:
                # The app may answer before taking the whole body, which then isn't sent.
                reusable = reusable and sending.done() and not sending.cancelled() and sending.exception() is None
                sending.cancel()
            if reusable and not upstream.reader.holding:
                self._keep(route.tunnel, upstream)
            else:
                upstream.writer.close()

    def _keep(self, tunnel: Destination, upstream: _Upstream) -> None:
        """Keeps `upstream` for the next request to `tunnel`."""
        self._idle.setdefault(tunnel, []).append(upstream)
        upstream.kept = asyncio.create_task(self._kept(tunnel, upstream))
        self._tasks.add(upstream.kept)
        upstream.kept.add_done_callback(self._tasks.discard)

    async def _kept(self, tunnel: Destination, upstream: _Upstream) -> None:
        """Lets go of a kept `upstream` once the app closes it or says anything unasked, or once it's gone unused as
        long as a visitor may stay quiet. Otherwise the client would hold its connection to the app, half closed, for
        as long as the visitor stays."""
        # Gone unused too long is a TimeoutError, which is an OSError too.
        with contextlib.suppress(OSError):
            async with asyncio.timeout(self._timeout):
                # Anything at all will do, however much of it there is.
                await upstream.reader.some(1)  # pragma: no mutate
        kept = self._idle[tunnel]
        kept.remove(upstream)
        if not kept:
            del self._idle[tunnel]
        upstream.writer.close()

    @staticmethod
    async def _unkeep(upstream: _Upstream) -> None:
        """Takes a kept `upstream` back for a request; anything the app sent meanwhile is still there to be read."""
        assert upstream.kept is not None  # noqa: S101
        upstream.kept.cancel()
        # Waits without taking its cancelling as this request's own.
        await asyncio.wait([upstream.kept])

    async def _through_app(self, apps: Apps, stream: _Stream, request: Request, route: Route, body: Body) -> bool:
        """Relays a request over HTTP/2 to an app that speaks it; False when it turns out not to, after all."""
        try:
            app = await apps.get(route.tunnel, self._peer, self._timeout)
        except AppUnavailable as exc:
            log.info("%s answered no HTTP/2, so it gets HTTP/1.1 from now on: %s", request.host, exc)
            route.tunnel.http2 = False  # type: ignore[attr-defined]
            return False
        except TunnelUnavailable as exc:
            log.info("could not reach the client for %s: %s", request.host, exc)
            await self._failed(stream, request, route)
            return True
        self.watch.crossed(IN, route.head)
        try:
            app_id, response = await app.request(request_headers(route.head), end=body is Body.NONE)
        except AppGone as exc:
            log.info("bad response through a tunnel: %s", exc)
            await self._failed(stream, request, route)
            return True
        sending = None if body is Body.NONE else asyncio.ensure_future(self._upload_app(stream, app, app_id))
        try:
            try:
                headers = await response.headers
                # h2 makes sure there is one, but not that it's a number.
                status = dict(headers)[b":status"]
                if not status.isdigit():
                    raise AppGone(f"malformed status {status!r}")
            except AppGone as exc:
                log.info("bad response through a tunnel: %s", exc)
                await self._failed(stream, request, route)
                return True
            await self._relay_app(stream, request, route, app, app_id, response, status, headers)
        finally:
            if sending is not None:
                sending.cancel()
            await app.done(app_id)
        return True

    async def _upload_app(self, stream: _Stream, app: AppConnection, app_id: int) -> None:
        """Sends the app the request's body over HTTP/2, as the visitor sends it."""
        while (item := await stream.body.get()) is not None:
            data, size = item
            self.watch.crossed(IN, data)
            await app.send(app_id, data)
            self._conn.acknowledge_received_data(size, stream.id)
            await self._flush()
        await app.end(app_id)

    async def _relay_app(
        self, stream: _Stream, request: Request, route: Route, app: AppConnection, app_id: int,
        response: Response, status: bytes, headers: list[tuple[bytes, bytes]],
    ) -> None:  # fmt: skip
        """Relays the app's HTTP/2 response, trailers and all."""
        self.watch.answered(request, route.entry, int(status))
        fields = [(name, value) for name, value in headers if not name.startswith(b":")]
        if not self._indexed(route.tunnel):
            fields.append((NOINDEX[0].lower().encode(), NOINDEX[1].encode()))
        self.watch.crossed(OUT, recorded(status, fields))
        self._conn.send_headers(stream.id, [(b":status", status), *fields])
        await self._flush()
        while (item := await response.body.get()) is not None:
            data, size = item
            self.watch.crossed(OUT, data)
            await self.send(stream.id, data)
            await app.taken(app_id, size)
        if response.failure is not None:
            raise BadMessage(str(response.failure))
        if response.trailers:
            self._conn.send_headers(stream.id, response.trailers, end_stream=True)
        else:
            self._conn.end_stream(stream.id)

    async def _failed(self, stream: _Stream, request: Request, route: Route) -> None:
        self.watch.answered(request, route.entry, HTTPStatus.BAD_GATEWAY.value)
        await self._own(stream, response(HTTPStatus.BAD_GATEWAY))

    async def _upload(self, stream: _Stream, upstream: _Upstream, chunked: bool) -> None:
        """Sends the app the request's body, as the visitor sends it."""
        while (item := await stream.body.get()) is not None:
            data, size = item
            if data:
                upstream.writer.write(f"{len(data):x}".encode() + LINE_END + data + LINE_END if chunked else data)
                await upstream.writer.drain()
            self._conn.acknowledge_received_data(size, stream.id)
            await self._flush()
        if chunked:
            upstream.writer.write(LAST_CHUNK)
            await upstream.writer.drain()

    async def _download(
        self, stream: _Stream, request: Request, route: Route, upstream: _Upstream, head: bytes | None
    ) -> bool:
        """Relays the app's response; whether its tunnel stream can take another request."""
        while True:
            if head is None:
                head = await upstream.reader.until(HEAD_END)
            if head is None:
                raise BadMessage("no response")
            status = status_of(head)
            if status >= 200:
                break
            # 100 Continue and the like, which HTTP/2 has no need of here.
            head = None
        self.watch.answered(request, route.entry, status)
        framing = response_framing(request.method, status, head)
        headers = [(":status", str(status)), *response_headers(head)]
        tag = not self._indexed(route.tunnel)
        if tag:
            headers.append((NOINDEX[0].lower(), NOINDEX[1]))
        self.watch.crossed(OUT, head)
        stream.answering = True
        self._conn.send_headers(stream.id, headers, end_stream=framing.body is Body.NONE)
        await self._flush()
        out = _Data(self, stream.id)
        match framing.body:
            case Body.LENGTH:
                await upstream.reader.exactly(framing.length, out)
            case Body.CHUNKED:
                await _unchunk(upstream.reader, out)
            case Body.UNTIL_CLOSE:
                await upstream.reader.rest(out)
        if framing.body is not Body.NONE:
            self._conn.end_stream(stream.id)
        return framing.body is not Body.UNTIL_CLOSE and not closes(head)


async def _unchunk(source: Buffer, out: _Data) -> None:
    """Copies a chunked body's data, without the chunk sizes HTTP/2 frames itself; trailers are left out."""
    while True:
        line = await source.until(LINE_END)
        if line is None or (match := CHUNK_SIZE.fullmatch(line.removesuffix(LINE_END))) is None:
            raise BadMessage("malformed chunk size")
        size = int(match[1], 16)
        if not size:
            break
        await source.exactly(size, out)
        if await source.until(LINE_END) != LINE_END:
            raise BadMessage("malformed chunk end")
    while (line := await source.until(LINE_END)) != LINE_END:
        if line is None:
            raise BadMessage("cut off mid-trailers")

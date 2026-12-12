"""A local app that speaks HTTP/2 without TLS, as a Go or gRPC server would, for tests to tunnel to."""

import asyncio
import contextlib
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.errors import ErrorCodes
from h2.events import DataReceived, RequestReceived, StreamEnded, StreamReset, WindowUpdated
from h2.exceptions import H2Error
from h2.settings import SettingCodes, Settings

type Headers = list[tuple[bytes, bytes]]


@dataclass
class Answer:
    status: bytes = b"200"
    headers: Headers = field(default_factory=list)
    body: bytes = b""
    trailers: Headers = field(default_factory=list)


async def echo(headers: Headers, body: bytes) -> Answer:
    """What the request was, as the app got it."""
    pseudo = dict(headers)
    return Answer(body=pseudo[b":method"] + b" " + pseudo[b":path"] + b" " + body)


@dataclass
class H2App:
    answer: Callable[[Headers, bytes], Awaitable[Answer]] = echo
    max_streams: int | None = None
    # The window it gives each stream, when not h2's default.
    window: int | None = None
    requests: list[tuple[Headers, bytes]] = field(default_factory=list)
    # Whether each request ended with its headers, as a bodiless one does.
    bodiless: list[bool] = field(default_factory=list)
    connections: int = 0
    resets: list[tuple[int, ErrorCodes | int]] = field(default_factory=list)

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections += 1
        conn = H2Connection(H2Configuration(client_side=False, header_encoding=None))
        settings = {
            SettingCodes.MAX_CONCURRENT_STREAMS: self.max_streams,
            SettingCodes.INITIAL_WINDOW_SIZE: self.window,
        }
        conn.local_settings = Settings(
            client=False, initial_values={code: value for code, value in settings.items() if value is not None}
        )
        conn.initiate_connection()
        window = asyncio.Event()
        heads: dict[int, Headers] = {}
        bodies: dict[int, bytes] = {}
        tasks: set[asyncio.Task[None]] = set()

        async def flush() -> None:
            writer.write(conn.data_to_send())
            await writer.drain()

        async def respond(stream_id: int) -> None:
            self.requests.append((heads[stream_id], bodies[stream_id]))
            answer = await self.answer(heads[stream_id], bodies[stream_id])
            conn.send_headers(stream_id, [(b":status", answer.status), *answer.headers], end_stream=False)
            data = answer.body
            while data:
                size = min(conn.local_flow_control_window(stream_id), conn.max_outbound_frame_size)
                if size <= 0:
                    nonlocal window
                    await window.wait()
                    continue
                conn.send_data(stream_id, data[:size])
                data = data[size:]
                await flush()
            if answer.trailers:
                conn.send_headers(stream_id, answer.trailers, end_stream=True)
            else:
                conn.end_stream(stream_id)
            await flush()

        try:
            await flush()
            while data := await reader.read(65536):
                for event in conn.receive_data(data):
                    match event:
                        case RequestReceived(stream_id=int(stream_id), headers=headers, stream_ended=ended):
                            heads[stream_id], bodies[stream_id] = list(headers or []), b""
                            self.bodiless.append(ended is not None)
                        case DataReceived(stream_id=int(stream_id), data=bytes(chunk), flow_controlled_length=int(n)):
                            bodies[stream_id] += chunk
                            conn.acknowledge_received_data(n, stream_id)
                        case StreamEnded(stream_id=int(stream_id)):
                            task = asyncio.create_task(respond(stream_id))
                            tasks.add(task)
                            task.add_done_callback(tasks.discard)
                        case StreamReset(stream_id=int(stream_id), error_code=code):
                            self.resets.append((stream_id, code))
                        case WindowUpdated():
                            window.set()
                            window = asyncio.Event()
                await flush()
        except OSError, H2Error:
            pass
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            writer.close()


@contextlib.asynccontextmanager
async def listening(app: H2App) -> AsyncIterator[int]:
    """`app` listening on a local port, which this yields."""
    server = await asyncio.start_server(app.handle, "127.0.0.1", 0)
    async with server:
        yield server.sockets[0].getsockname()[1]
        server.close_clients()

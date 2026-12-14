import asyncio

import pytest
from websockets.exceptions import ConnectionClosedOK
from websockets.frames import Close

from wildburrow import mux
from wildburrow.core.errors import TunnelUnavailable
from wildburrow.mux import CLOSE, CREDIT, DATA, EOF, FAILED, OPEN, OPENED, WINDOW, Mux, MuxError, Stream, frame

GONE = ConnectionClosedOK(Close(1000, "bye"), None)


class Wire:
    """What one side sends, handed to the other side's mux unless held."""

    def __init__(self) -> None:
        self.sent: list[bytes] = []
        self.to: Mux | None = None
        self.held = False
        self.gone = False

    async def __call__(self, data: bytes) -> None:
        if self.gone:
            raise GONE
        self.sent.append(data)
        if self.to is not None and not self.held:
            self.to.feed(data)


class Pair:
    def __init__(self, wait: float = 5) -> None:
        self.up, self.down = Wire(), Wire()
        self.opened: list[Stream] = []
        self.wait = wait
        self.server = Mux(self.down)
        self.client = Mux(self.up, self.opened.append)
        self.down.to, self.up.to = self.client, self.server

    async def open(self) -> tuple[Stream, Stream]:
        opening = asyncio.create_task(self.server.open(self.wait))
        count = len(self.opened)
        while len(self.opened) == count:
            await asyncio.sleep(0)
        await self.client.accept(self.opened[-1])
        return await opening, self.opened[-1]


async def settle() -> None:
    for _ in range(5):
        await asyncio.sleep(0)


def test_the_wire_format() -> None:
    assert tuple(range(7)) == (OPEN, OPENED, FAILED, DATA, EOF, CLOSE, CREDIT)
    assert frame(DATA, 258, b"hi") == b"\x03\x00\x00\x01\x02hi"
    assert frame(OPEN, 1) == b"\x00\x00\x00\x00\x01"
    assert WINDOW == 1048576
    assert mux.FRAME == 65531
    assert mux.FRAME + mux.HEADER.size == 65536


async def test_streams_open_one_after_another_and_carry_bytes_both_ways() -> None:
    pair = Pair()
    (server, client), (second, _) = await pair.open(), await pair.open()
    assert [server.id, client.id, second.id] == [1, 1, 2]
    assert pair.down.sent == [frame(OPEN, 1), frame(OPEN, 2)]
    assert pair.up.sent == [frame(OPENED, 1), frame(OPENED, 2)]
    server.write(b"GET / ")
    server.write(b"HTTP/1.1")
    server.write_eof()
    assert server.can_write_eof()
    await server.drain()
    assert pair.down.sent[2:] == [frame(DATA, 1, b"GET / HTTP/1.1"), frame(EOF, 1)]
    assert await client.read(3) == b"GET"
    assert await client.read() == b" / HTTP/1.1"
    assert await client.read() == b""
    reading = asyncio.create_task(server.read())
    await settle()
    assert not reading.done()
    client.write(b"ok")
    await client.drain()
    assert await reading == b"ok"
    await server.drain()
    assert pair.down.sent[4:] == []


async def test_a_writer_sends_only_what_the_reader_has_room_for() -> None:
    pair = Pair()
    server, client = await pair.open()
    server.write(b"x" * (WINDOW + 10))
    draining = asyncio.create_task(server.drain())
    await settle()
    assert not draining.done()
    sizes = [len(sent) - mux.HEADER.size for sent in pair.down.sent[1:]]
    assert sizes == [mux.FRAME] * 16 + [WINDOW - 16 * mux.FRAME]
    assert await client.read(WINDOW // 2 - 1) == b"x" * (WINDOW // 2 - 1)
    assert pair.up.sent[1:] == []
    assert await client.read(1) == b"x"
    await settle()
    assert pair.up.sent[1:] == [frame(CREDIT, 1, mux.COUNT.pack(WINDOW // 2))]
    await draining
    assert len(pair.down.sent[-1]) - mux.HEADER.size == 10
    assert len(await client.read()) == WINDOW // 2 + 10


async def test_a_reader_grants_nothing_once_the_stream_has_ended() -> None:
    pair = Pair()
    server, client = await pair.open()
    server.write(b"y" * WINDOW)
    server.write_eof()
    await server.drain()
    assert len(await client.read()) == WINDOW
    assert pair.up.sent[1:] == []


async def test_a_reader_that_cannot_grant_still_reads() -> None:
    pair = Pair()
    server, client = await pair.open()
    server.write(b"z" * WINDOW)
    await server.drain()
    pair.up.gone = True
    assert len(await client.read()) == WINDOW


async def test_a_stream_is_written_to_before_the_client_answers() -> None:
    pair = Pair()
    pair.up.held = True
    stream = await pair.server.open(pair.wait)
    stream.write(b"GET /")
    await stream.drain()
    assert pair.down.sent == [frame(OPEN, 1), frame(DATA, 1, b"GET /")]
    [theirs] = pair.opened
    assert await theirs.read() == b"GET /"


async def test_a_refused_stream_fails_its_reads_and_drops_what_is_written() -> None:
    pair = Pair()
    stream = await pair.server.open(pair.wait)
    stream.write(b"x" * (WINDOW + 1))
    draining = asyncio.create_task(stream.drain())
    await settle()
    assert not draining.done()
    [theirs] = pair.opened
    await pair.client.refuse(theirs)
    await draining
    assert pair.up.sent == [frame(FAILED, 1)]
    assert pair.server._streams == pair.client._streams == pair.server._answers == {}
    for _ in range(2):
        with pytest.raises(TunnelUnavailable, match=r"^the client could not reach its local port$"):
            await stream.read()
    sent = len(pair.down.sent)
    stream.write(b"more")
    stream.write_eof()
    await stream.drain()
    stream.close()
    await settle()
    assert len(pair.down.sent) == sent
    assert pair.up.sent == [frame(FAILED, 1)]


async def test_an_open_unanswered_in_time_fails_and_is_closed() -> None:
    pair = Pair(wait=0.05)
    pair.up.held = True
    stream = await pair.server.open(pair.wait)
    with pytest.raises(TunnelUnavailable, match=r"^the client did not open a stream in time$"):
        await stream.read()
    await settle()
    assert pair.down.sent == [frame(OPEN, 1), frame(CLOSE, 1)]
    assert pair.server._streams == pair.server._answers == {}
    [theirs] = pair.opened
    assert await theirs.read() == b""
    pair.server.feed(frame(OPENED, 1))


async def test_a_stream_closed_before_its_answer_stops_waiting_for_it() -> None:
    pair = Pair(wait=0.05)
    pair.up.held = True
    stream = await pair.server.open(pair.wait)
    stream.close()
    await asyncio.sleep(0.1)
    assert pair.down.sent == [frame(OPEN, 1), frame(CLOSE, 1)]
    assert pair.server._streams == pair.server._answers == {}
    assert await stream.read() == b""


async def test_an_open_over_a_gone_connection_fails() -> None:
    pair = Pair()
    pair.down.gone = True
    with pytest.raises(TunnelUnavailable) as failed:
        await pair.server.open(pair.wait)
    assert str(failed.value) == str(GONE)
    pair.server.end("gone")
    assert pair.server._streams == pair.server._answers == {}


async def test_an_ended_mux_ends_its_streams_and_opens_no_more() -> None:
    pair = Pair()
    server, client = await pair.open()
    server.write(b"x" * WINDOW)
    await server.drain()
    pending = await pair.server.open(pair.wait)
    writing = asyncio.create_task(server.drain())
    server.write(b"more")
    await settle()
    pair.server.end("the client went away")
    with pytest.raises(TunnelUnavailable, match=r"^the client went away$"):
        await pending.read()
    with pytest.raises(BrokenPipeError, match=r"^the client went away$"):
        await writing
    assert await server.read() == b""
    with pytest.raises(TunnelUnavailable, match=r"^the client went away$"):
        await pair.server.open(pair.wait)
    assert pair.server._streams == pair.server._answers == {}
    pair.client.end("the connection to the server closed")
    assert len(await client.read()) == WINDOW
    assert await client.read() == b""


async def test_closing_tells_the_other_side_once() -> None:
    pair = Pair()
    server, client = await pair.open()
    client.write(b"partial")
    await client.drain()
    server.close()
    server.close()
    await settle()
    assert pair.down.sent[1:] == [frame(CLOSE, 1)]
    assert await client.read() == b""
    client.write(b"late")
    with pytest.raises(BrokenPipeError, match=r"^the other side closed the stream$"):
        await client.drain()
    client.write_eof()
    with pytest.raises(BrokenPipeError, match=r"^the other side closed the stream$"):
        await client.drain()
    client.close()
    await settle()
    assert pair.up.sent[1:] == [frame(DATA, 1, b"partial")]
    assert await server.read() == b"partial"
    server.write(b"after")
    with pytest.raises(BrokenPipeError, match=r"^the stream is closed$"):
        await server.drain()


async def test_frames_for_streams_let_go_of_are_dropped() -> None:
    pair = Pair()
    server, _ = await pair.open()
    server.close()
    await settle()
    for kind in (DATA, EOF, CLOSE, OPENED, FAILED):
        pair.server.feed(frame(kind, 1, b"x"))
    pair.server.feed(frame(CREDIT, 1, b"bad"))
    pair.client.feed(frame(DATA, 9, b"x"))
    assert pair.server._streams == pair.client._streams == {}


@pytest.mark.parametrize(
    ("side", "data", "error"),
    [
        ("server", b"\x03\x00\x00\x00", "a frame too short for its header"),
        ("server", frame(7, 1), "unknown frame kind 7"),
        ("server", frame(255, 1), "unknown frame kind 255"),
        ("server", frame(OPEN, 5), "stream 5 can't be opened here"),
        ("client", frame(OPEN, 1), "stream 1 can't be opened here"),
        ("client", frame(OPENED, 1), "stream 1 was answered unasked"),
        ("server", frame(OPENED, 1), "stream 1 was answered unasked"),
        ("server", frame(FAILED, 1), "stream 1 was answered unasked"),
        ("server", frame(CREDIT, 1, b"\x00\x00\x01"), "stream 1 got a credit that isn't 4 bytes"),
        ("server", frame(CREDIT, 1, b"\x00\x00\x00\x01\x00"), "stream 1 got a credit that isn't 4 bytes"),
        ("server", frame(DATA, 1, b"x" * (WINDOW + 1)), "stream 1 overran its window"),
    ],
)
async def test_frames_out_of_place_are_errors(side: str, data: bytes, error: str) -> None:
    pair = Pair()
    await pair.open()
    with pytest.raises(MuxError) as raised:
        getattr(pair, side).feed(data)
    assert str(raised.value) == error
    assert isinstance(raised.value, ValueError)


async def test_a_full_window_is_not_an_overrun() -> None:
    pair = Pair()
    server, _ = await pair.open()
    pair.server.feed(frame(DATA, 1, b"a" * (WINDOW - 1)))
    pair.server.feed(frame(DATA, 1, b"b"))
    assert len(await server.read()) == WINDOW
    with pytest.raises(MuxError, match=r"^stream 1 overran its window$"):
        pair.server.feed(frame(DATA, 1, b"c" * (WINDOW + 1)))


async def test_credit_wakes_a_waiting_writer() -> None:
    pair = Pair()
    server, _ = await pair.open()
    pair.down.held = True
    server.write(b"q" * (WINDOW + 3))
    draining = asyncio.create_task(server.drain())
    await settle()
    assert not draining.done()
    pair.server.feed(frame(CREDIT, 1, mux.COUNT.pack(2)))
    await settle()
    assert not draining.done()
    assert pair.down.sent[-1] == frame(DATA, 1, b"qq")
    pair.server.feed(frame(CREDIT, 1, mux.COUNT.pack(1)))
    await draining
    assert pair.down.sent[-1] == frame(DATA, 1, b"q")


async def test_a_send_that_fails_breaks_the_pipe() -> None:
    pair = Pair()
    server, _ = await pair.open()
    pair.down.gone = True
    server.write(b"x")
    with pytest.raises(BrokenPipeError) as broken:
        await server.drain()
    assert str(broken.value) == str(GONE)
    await pair.server.quietly(b"ignored")


async def test_reading_nothing_waits_for_something() -> None:
    pair = Pair()
    server, client = await pair.open()
    reading = asyncio.create_task(client.read(0))
    await settle()
    assert not reading.done()
    server.write(b"a")
    await server.drain()
    assert await reading == b""
    assert await client.read() == b"a"


async def test_an_open_answered_just_before_the_end_still_ends() -> None:
    pair = Pair()
    opening = asyncio.create_task(pair.server.open(pair.wait))
    await settle()
    pair.server.feed(frame(OPENED, 1))
    pair.server.end("gone")
    stream = await opening
    assert await stream.read() == b""


async def test_every_grant_is_what_was_read_since_the_last() -> None:
    pair = Pair()
    server, client = await pair.open()
    server.write(b"g" * (WINDOW + WINDOW // 2))
    draining = asyncio.create_task(server.drain())
    await settle()
    for _ in range(3):
        assert len(await client.read(WINDOW // 2)) == WINDOW // 2
        await settle()
    await draining
    granted = frame(CREDIT, 1, mux.COUNT.pack(WINDOW // 2))
    assert pair.up.sent[1:] == [granted] * 3


async def test_credit_adds_to_what_is_left() -> None:
    pair = Pair()
    server, _ = await pair.open()
    pair.down.held = True
    server.write(b"r" * (WINDOW - 10))
    await server.drain()
    pair.server.feed(frame(CREDIT, 1, mux.COUNT.pack(5)))
    server.write(b"s" * 15)
    await asyncio.wait_for(server.drain(), 1)
    assert pair.down.sent[-1] == frame(DATA, 1, b"s" * 15)


async def test_a_stream_refused_after_its_end_is_still_refused() -> None:
    pair = Pair()
    stream = await pair.server.open(pair.wait)
    [theirs] = pair.opened
    pair.client.end("gone")
    await pair.client.refuse(theirs)
    with pytest.raises(TunnelUnavailable, match=r"^the client could not reach its local port$"):
        await stream.read()


class Blocked:
    """A send that waits until let through."""

    def __init__(self, wire: Wire) -> None:
        self.wire = wire
        self.through = asyncio.Event()

    async def __call__(self, data: bytes) -> None:
        await self.through.wait()
        await self.wire(data)


async def test_a_read_never_waits_on_its_grant() -> None:
    pair = Pair()
    server, client = await pair.open()
    server.write(b"r" * WINDOW)
    await server.drain()
    blocked = pair.client._send = Blocked(pair.up)
    # Were it to wait for its grant to go, the read would lose its chunk when cut short, as an edge's is.
    async with asyncio.timeout(1):
        assert len(await client.read(WINDOW // 2)) == WINDOW // 2
    blocked.through.set()
    await settle()
    assert pair.up.sent[1:] == [frame(CREDIT, 1, mux.COUNT.pack(WINDOW // 2))]
    assert len(await client.read()) == WINDOW // 2


async def test_an_open_cut_short_lets_go_of_its_stream() -> None:
    pair = Pair()
    blocked = pair.server._send = Blocked(pair.down)
    opening = asyncio.create_task(pair.server.open(pair.wait))
    await settle()
    opening.cancel()
    with pytest.raises(asyncio.CancelledError):
        await opening
    assert pair.server._streams == pair.server._answers == {}
    blocked.through.set()
    await settle()
    # The open may have gone already: the close lets the client go of it too.
    assert pair.down.sent == [frame(CLOSE, 1)]


async def test_a_stream_the_client_closes_before_answering_waits_for_nothing() -> None:
    loop = asyncio.get_running_loop()
    unseen: list[dict[str, object]] = []
    loop.set_exception_handler(lambda loop, context: unseen.append(context))
    pair = Pair(wait=0.05)
    opening = asyncio.create_task(pair.server.open(pair.wait))
    while not pair.opened:
        await asyncio.sleep(0)
    pair.opened[0].close()
    stream = await opening
    await asyncio.sleep(0.1)
    loop.set_exception_handler(None)
    assert unseen == []
    assert pair.server._answers == {}
    assert pair.down.sent == [frame(OPEN, 1)]
    assert await stream.read() == b""

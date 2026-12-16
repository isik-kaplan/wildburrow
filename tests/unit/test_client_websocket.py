import asyncio
import contextlib
import getpass
import os
import signal
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from websockets.exceptions import ConnectionClosedError, ConnectionClosedOK
from websockets.frames import Close

from tests.conftest import free_port
from tests.h2app import H2App, listening
from wildburrow import mux, protocol
from wildburrow.client import websocket
from wildburrow.client.config import ClientConfig
from wildburrow.client.http2 import Http
from wildburrow.client.locking import LockRequest
from wildburrow.client.retry import Backoff
from wildburrow.client.websocket import Client, ClientError, hello, identity_file, sign, websocket_base
from wildburrow.stopping import Stopping, closing
from wildburrow.streams import relay

NO_WAIT = Backoff(0, 0)


@pytest.mark.parametrize(
    ("config", "base"),
    [
        (ClientConfig("tunnel.example.com"), "wss://tunnel.example.com"),
        (ClientConfig("s", url="https://other.example.com:8443/"), "wss://other.example.com:8443"),
        (ClientConfig("s", url="http://localhost:8000"), "ws://localhost:8000"),
        (ClientConfig("s", url="http://box/"), "ws://box"),
    ],
)
def test_websocket_base(config: ClientConfig, base: str) -> None:
    assert websocket_base(config) == base


def test_websocket_base_rejects_other_schemes() -> None:
    with pytest.raises(ClientError, match="must start with https:// or http://"):
        websocket_base(ClientConfig("s", url="ftp://x"))


def test_identity_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    assert identity_file("~/k") == tmp_path / "k"
    with pytest.raises(ClientError, match=r"^no SSH key found; set one with `wildburrow login --identity PATH`$"):
        identity_file("")
    (tmp_path / ".ssh").mkdir()
    (tmp_path / ".ssh" / "id_ecdsa").touch()
    assert identity_file("") == tmp_path / ".ssh" / "id_ecdsa"
    (tmp_path / ".ssh" / "id_ed25519").touch()
    assert identity_file("") == tmp_path / ".ssh" / "id_ed25519"


def test_sign_reports_ssh_keygen_errors(tmp_path: Path) -> None:
    with pytest.raises(ClientError, match="could not sign"):
        sign(tmp_path / "missing", "wildburrow", b"m")


def test_hello_messages(tmp_path: Path) -> None:
    (tmp_path / "key.pub").write_text("ssh-ed25519 AAAA laptop\n")
    key = ClientConfig("s", user="me", auth="key", identity=str(tmp_path / "key"))
    assert hello(key, input) == {"method": "key", "username": "me", "public_key": "ssh-ed25519 AAAA laptop"}
    password = ClientConfig("s", user="me", auth="password")
    prompts: list[str] = []
    assert hello(password, lambda prompt: prompts.append(prompt) or "pw") == {
        "method": "password",
        "username": "me",
        "password": "pw",
    }
    assert prompts == ["password: "]
    assert hello(ClientConfig("s", auth="token", token="t"), input) == {"method": "token", "token": "t"}
    with pytest.raises(ClientError, match="no token configured"):
        hello(ClientConfig("s", auth="token"), input)
    with pytest.raises(ClientError, match="unknown auth method 'magic'"):
        hello(ClientConfig("s", auth="magic"), input)


class FakeControl:
    def __init__(self, incoming: list[str], hold: asyncio.Event | None = None) -> None:
        self.incoming = incoming
        self.sent: list[dict] = []
        self.hold = hold

    async def __aenter__(self) -> FakeControl:
        return self

    async def __aexit__(self, *exc: object) -> None:
        pass

    async def send(self, message: str | bytes) -> None:
        self.sent.append(message if isinstance(message, bytes) else protocol.decode(message))

    async def recv(self) -> str:
        return self.incoming.pop(0)

    def __aiter__(self) -> FakeControl:
        return self

    async def __anext__(self) -> str:
        if not self.incoming:
            if self.hold is not None:
                await self.hold.wait()
            raise StopAsyncIteration
        return self.incoming.pop(0)


AUTH_FAILED = Close(4401, "authentication failed")


class Refused(FakeControl):
    def __init__(self, close: Close | None = AUTH_FAILED) -> None:
        super().__init__([])
        self.close = close

    async def recv(self) -> str:
        raise ConnectionClosedError(self.close, None)


def fake_connector(*controls: FakeControl | Exception, data_error: Exception | None = None):
    queue = [*controls, Refused()]

    def connector(url: str, **kwargs):
        if url.endswith(protocol.CONNECT_PATH):
            if isinstance(queue[0], Exception):
                raise queue.pop(0)
            return queue.pop(0)

        async def data():
            raise data_error

        return data()

    return connector


def client(port: int, lines: list[str], connector, backoff: Backoff | None = None) -> Client:
    config = ClientConfig("s", auth="token", token="t", url="http://s")
    return Client(config, port, ["app"], "127.0.0.1", out=lines.append, connector=connector, backoff=backoff or NO_WAIT)


async def run_client(*controls: FakeControl | Exception, port: int = 9) -> tuple[int, list[str]]:
    lines: list[str] = []
    return await client(port, lines, fake_connector(*controls)).run(), lines


# A welcome without features, as from a server before 0.3.0, which the client notes.
def welcome() -> str:
    return protocol.encode("welcome", identity="ci")


NEWEST = max(protocol.SINCE.values(), key=protocol.release)
OLDER = (
    f"note: s runs an older wildburrow and this client {protocol.VERSION}; "
    f"upgrade the server to {NEWEST} or later for everything this client offers"
)


@pytest.mark.parametrize(
    ("features", "told", "note"),
    [
        (list(protocol.SINCE), {"version": "0.12.0"}, None),
        ([f for f in protocol.SINCE if f != protocol.MUX], {"version": "0.10.2"}, ("wildburrow 0.10.2", "0.11.0")),
        ([protocol.SESSIONS], {}, ("an older wildburrow", NEWEST)),
    ],
)
async def test_a_server_without_every_feature_is_noted(features: list, told: dict, note: tuple | None) -> None:
    greeting = protocol.encode("welcome", identity="ci", features=features, **told)
    control = FakeControl([greeting, protocol.encode("bound", name="app", url="u")])
    _, lines = await run_client(control)
    expected = (
        []
        if note is None
        else [
            f"note: s runs {note[0]} and this client {protocol.VERSION}; "
            f"upgrade the server to {note[1]} or later for everything this client offers"
        ]
    )
    assert lines[: len(expected) + 2] == ["connected as ci", *expected, "ready: u"]


async def test_unknown_messages_are_ignored_and_a_closed_session_reconnects() -> None:
    control = FakeControl([welcome(), protocol.encode("future-feature"), protocol.encode("bound", name="app", url="u")])
    assert await run_client(control) == (
        1,
        [
            "connected as ci",
            OLDER,
            "ready: u",
            "connection lost: the server closed the connection; retrying in 0s",
            "error: authentication failed",
        ],
    )
    assert control.sent == [
        {"type": "hello", "method": "token", "token": "t", **websocket.CLIENT},
        {"type": "bind", "names": ["app"]},
    ]


async def test_rejections_end_the_client() -> None:
    control = FakeControl([welcome(), protocol.encode("rejected", reason="app is already bound by bob")])
    assert await run_client(control) == (1, ["connected as ci", OLDER, "rejected: app is already bound by bob"])


async def test_local_port_failures_are_reported(unused_tcp_port: int) -> None:
    hold = asyncio.Event()
    control = FakeControl([welcome(), protocol.encode("open", id="s1")], hold)
    session = asyncio.create_task(run_client(control, port=unused_tcp_port))
    async with asyncio.timeout(5):
        while not control.sent or control.sent[-1]["type"] != "open-failed":
            await asyncio.sleep(0.01)
    assert control.sent[-1] == {"type": "open-failed", "id": "s1"}
    hold.set()
    await session


async def test_data_connection_failures_close_the_local_socket() -> None:
    accepted = asyncio.Event()

    async def local(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        accepted.set()
        assert await reader.read() == b""
        writer.close()

    server = await asyncio.start_server(local, "127.0.0.1", 0)
    hold = asyncio.Event()
    control = FakeControl([welcome(), protocol.encode("open", id="s1")], hold)
    async with server:
        connector = fake_connector(control, data_error=OSError("refused"))
        session = asyncio.create_task(client(server.sockets[0].getsockname()[1], [], connector).run())
        await asyncio.wait_for(accepted.wait(), 5)
        await asyncio.sleep(0.05)
        hold.set()
        await session


async def test_client_errors_are_printed() -> None:
    lines: list[str] = []
    client = Client(ClientConfig("s", auth="token", url="http://s"), 9, ["a"], "127.0.0.1", out=lines.append)
    assert await client.run() == 1
    assert lines == ["error: no token configured; set one with `wildburrow login --token TOKEN`"]


async def test_bad_urls_are_printed() -> None:
    lines: list[str] = []
    config = ClientConfig("s", auth="token", token="t", url="http://")
    assert await Client(config, 9, ["a"], "127.0.0.1", out=lines.append).run() == 1
    assert lines[0].startswith("error: ")


async def test_unreachable_servers_are_retried(unused_tcp_port: int) -> None:
    lines: list[str] = []
    config = ClientConfig("s", auth="token", token="t", url=f"http://127.0.0.1:{unused_tcp_port}")
    session = asyncio.create_task(Client(config, 9, ["a"], "127.0.0.1", out=lines.append, backoff=NO_WAIT).run())
    async with asyncio.timeout(5):
        while len(lines) < 3:
            await asyncio.sleep(0.01)
    session.cancel()
    with pytest.raises(asyncio.CancelledError):
        await session
    assert all(line.startswith(f"could not connect to ws://127.0.0.1:{unused_tcp_port}: ") for line in lines)
    assert all(line.endswith("; retrying in 0s") for line in lines)


async def test_errors_without_a_message_name_the_error() -> None:
    assert await run_client(ConnectionResetError(), TimeoutError()) == (
        1,
        [
            "could not connect to ws://s: ConnectionResetError; retrying in 0s",
            "could not connect to ws://s: TimeoutError; retrying in 0s",
            "error: authentication failed",
        ],
    )


@pytest.mark.parametrize(
    ("close", "line"),
    [
        (Close(1001, "going away"), "could not connect to ws://s: going away; retrying in 0s"),
        (Close(1001, ""), "could not connect to ws://s: the server is stopping; retrying in 0s"),
        (Close(1006, ""), "could not connect to ws://s: connection closed; retrying in 0s"),
        (None, "could not connect to ws://s: connection closed; retrying in 0s"),
    ],
)
async def test_dropped_connections_are_retried(close: Close | None, line: str) -> None:
    assert await run_client(Refused(close)) == (1, [line, "error: authentication failed"])


@pytest.mark.parametrize(
    ("close", "line"),
    [
        (AUTH_FAILED, "error: authentication failed"),
        (Close(4400, "bad message"), "error: bad message"),
        (Close(4400, ""), "error: closed with code 4400"),
    ],
)
async def test_refusals_are_not_retried(close: Close, line: str) -> None:
    assert await run_client(Refused(close), FakeControl([])) == (1, [line])


@pytest.mark.parametrize("reason", ["the token expired", "ended by laptop"])
async def test_a_session_the_server_ends_is_not_retried(reason: str) -> None:
    class Ended(FakeControl):
        async def __anext__(self) -> str:
            raise ConnectionClosedError(Close(protocol.CLOSE_ENDED, reason), None)

    assert await run_client(Ended([welcome()]), FakeControl([])) == (1, ["connected as ci", OLDER, f"closed: {reason}"])


async def test_backoff_grows_until_a_login_succeeds() -> None:
    lines: list[str] = []
    session = [welcome()]
    connector = fake_connector(OSError("a"), OSError("b"), FakeControl(session), OSError("c"))
    assert await client(9, lines, connector, Backoff(0.001, 0.002)).run() == 1
    assert lines == [
        "could not connect to ws://s: a; retrying in 0.001s",
        "could not connect to ws://s: b; retrying in 0.002s",
        "connected as ci",
        OLDER,
        "connection lost: the server closed the connection; retrying in 0.001s",
        "connection lost: c; retrying in 0.002s",
        "error: authentication failed",
    ]


def test_backoff_doubles_up_to_the_maximum() -> None:
    backoff = Backoff(1, 5)
    assert [backoff.next() for _ in range(5)] == [1, 2, 4, 5, 5]
    backoff.reset()
    assert backoff.next() == 1
    capped = Backoff(10, 3)
    assert [capped.next() for _ in range(2)] == [3, 3]


@pytest.mark.parametrize(
    ("failure", "line"),
    [
        (lambda: OSError("refused"), "error: could not connect to ws://s: refused"),
        (lambda: FakeControl([welcome()]), "error: connection lost: the server closed the connection"),
    ],
)
async def test_reconnecting_can_be_turned_off(failure: Callable[[], FakeControl | Exception], line: str) -> None:
    lines: list[str] = []
    config = ClientConfig("s", auth="token", token="t", url="http://s", reconnect=False)
    client = Client(config, 9, ["app"], "127.0.0.1", out=lines.append, connector=fake_connector(failure()))
    assert await client.run() == 1
    assert lines[-1] == line


def test_backoff_follows_the_config() -> None:
    config = ClientConfig("s", auth="token", token="t", url="http://s", retry_delay=0.5, retry_max=2)
    backoff = Client(config, 9, ["app"], "127.0.0.1")._backoff
    assert [backoff.next() for _ in range(4)] == [0.5, 1, 2, 2]


def test_run_prints_to_stderr(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    config = ClientConfig("s", auth="token", url="http://s")
    assert websocket.run(config, 9, ["a"], "127.0.0.1") == 1
    assert "no token configured" in capsys.readouterr().err

    async def interrupted(self) -> int:
        raise KeyboardInterrupt

    monkeypatch.setattr(Client, "run", interrupted)
    assert websocket.run(config, 9, ["a"], "127.0.0.1") == 130
    assert capsys.readouterr().err == "interrupted\n"


class Held(FakeControl):
    """A session that stays up until the client leaves it, noting that it left."""

    def __init__(self) -> None:
        super().__init__([welcome()], asyncio.Event())
        self.left = False

    async def __aexit__(self, *exc: object) -> None:
        self.left = True


def stopped_client(lines: list[str], control: FakeControl, asked: list[str]) -> Client:
    config = ClientConfig("s", user="me", auth="password", url="http://s")
    stopping = Stopping(lambda sig, again: lines.append(closing(sig, again)))

    def ask(prompt: str) -> str:
        # The signals aren't handled yet, so ctrl+c can stop the prompt.
        asked.append(str(signal.getsignal(signal.SIGTERM)))
        return "pw"

    return Client(config, 9, ["app"], "127.0.0.1", ask, lines.append, fake_connector(control), stopping=stopping)


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP])
def test_a_signal_closes_the_session_and_says_why(sig: signal.Signals) -> None:
    lines: list[str] = []
    asked: list[str] = []
    control = Held()

    before = str(signal.getsignal(signal.SIGTERM))

    async def go() -> int:
        task = asyncio.create_task(stopped_client(lines, control, asked).run())
        while "connected as ci" not in lines:
            await asyncio.sleep(0)
        os.kill(os.getpid(), sig)
        return await task

    assert asyncio.run(go()) == 128 + sig
    assert lines == ["connected as ci", OLDER, closing(sig, again=False)]
    assert control.left
    assert asked == [before]


def test_run_says_why_a_signal_closed_the_tunnel(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class Signalled(Held):
        async def __anext__(self) -> str:
            if not self.incoming:
                os.kill(os.getpid(), signal.SIGTERM)
            return await super().__anext__()

        async def __aexit__(self, *exc: object) -> None:
            # A close that hangs, cut short by a second signal.
            os.kill(os.getpid(), signal.SIGINT)
            try:
                await asyncio.sleep(10)
            finally:
                await super().__aexit__(*exc)

    control = Signalled()
    real = websocket.Client
    monkeypatch.setattr(
        websocket, "Client", lambda *args, **kwargs: real(*args, **kwargs, connector=fake_connector(control))
    )
    config = ClientConfig("s", auth="token", token="t", url="http://s")
    assert websocket.run(config, 9, ["app"], "127.0.0.1") == 143
    assert capsys.readouterr().err == f"connected as ci\n{OLDER}\nterminated: closing the tunnel\nquitting now\n"
    assert control.left


def test_a_cancel_no_signal_asked_for_is_passed_on() -> None:
    lines: list[str] = []

    async def go() -> None:
        task = asyncio.create_task(stopped_client(lines, Held(), []).run())
        while "connected as ci" not in lines:
            await asyncio.sleep(0)
        task.cancel()
        await task

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(go())


def test_run_hands_the_tunnel_to_the_client(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = []

    class Recording:
        def __init__(self, *args: object, **kwargs: object) -> None:
            seen.append((*args, *(kwargs.get(name) for name in ("lock", "index", "http", "check_path"))))

        async def run(self) -> int:
            return 5

    monkeypatch.setattr(websocket, "Client", Recording)
    config = ClientConfig("s", auth="token", url="http://s")
    lock = LockRequest({"alice": "x"})
    assert websocket.run(config, 9, ["a"], "127.0.0.1") == 5
    assert websocket.run(config, 9, ["a"], "127.0.0.1", str.upper, lock, False, Http.HTTP2, "/c") == 5
    assert seen == [
        (config, 9, ["a"], "127.0.0.1", getpass.getpass, None, None, Http.AUTO, None),
        (config, 9, ["a"], "127.0.0.1", str.upper, lock, False, Http.HTTP2, "/c"),
    ]


class FakeWS:
    def __init__(self, incoming: list[bytes | str | Exception]) -> None:
        self.incoming = incoming
        self.sent: list[bytes | str] = []
        self.closes = 0
        self.fail_send = False

    async def recv(self) -> bytes | str:
        item = self.incoming.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    async def send(self, message: bytes | str) -> None:
        if self.fail_send:
            raise ConnectionClosedOK(Close(1000, ""), None)
        self.sent.append(message)

    async def close(self) -> None:
        self.closes += 1


async def test_stream_reads_buffers_and_markers() -> None:
    ws = FakeWS([b"hello world", "noise", b"!", protocol.EOF_MARKER])
    stream = protocol.WebSocketStream(ws)
    assert await stream.read(5) == b"hello"
    assert await stream.read() == b" world"
    assert await stream.read(10) == b"!"
    assert await stream.read() == b""
    assert await stream.read() == b""


async def test_stream_treats_a_closed_socket_as_eof() -> None:
    stream = protocol.WebSocketStream(FakeWS([ConnectionClosedOK(Close(1000, ""), None)]))
    assert await stream.read() == b""
    assert await stream.read() == b""


async def test_stream_reads_nothing_when_asked_for_nothing() -> None:
    stream = protocol.WebSocketStream(FakeWS([b"abc"]))
    assert await stream.read(0) == b""
    assert await stream.read() == b"abc"


async def test_stream_writes_on_drain_and_closes_once() -> None:
    ws = FakeWS([])
    stream = protocol.WebSocketStream(ws)
    stream.write(b"a")
    stream.write(b"b")
    assert ws.sent == []
    assert stream.can_write_eof()
    stream.write_eof()
    await stream.drain()
    assert ws.sent == [b"a", b"b", protocol.EOF_MARKER]
    stream.close()
    stream.close()
    await asyncio.sleep(0)
    assert ws.closes == 1
    ws.fail_send = True
    stream.write(b"c")
    with pytest.raises(BrokenPipeError) as error:
        await stream.drain()
    assert str(error.value) == str(ConnectionClosedOK(Close(1000, ""), None))


@pytest.mark.parametrize("message", ["[]", '{"type": 1}', "{}"])
def test_decode_rejects_non_messages(message: str) -> None:
    with pytest.raises(ValueError, match=r"^not a protocol message$"):
        protocol.decode(message)


async def test_a_stream_relays_the_local_port_over_its_own_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"pong:" + await reader.read(4))
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(echo, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    opened: list[tuple[str, int]] = []
    open_connection = asyncio.open_connection

    async def local(host: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        opened.append((host, port))
        return await open_connection("127.0.0.1", port)

    monkeypatch.setattr(websocket.asyncio, "open_connection", local)
    lingers: list[float | None] = []
    monkeypatch.setattr(websocket, "relay", lambda a, b, linger=None: lingers.append(linger) or relay(a, b, linger))
    hold = asyncio.Event()
    control = FakeControl(
        [welcome(), protocol.encode("status", message="issuing\x1b[2J"), protocol.encode("open", id="s1")], hold
    )
    data = FakeWS([b"ping", protocol.EOF_MARKER])
    connections: list[tuple[str, dict]] = []

    def connector(url: str, **kwargs: object) -> object:
        connections.append((url, kwargs))
        if url.endswith(protocol.CONNECT_PATH):
            return control if len(connections) == 1 else Refused()

        async def connect() -> FakeWS:
            return data

        return connect()

    lines: list[str] = []
    config = ClientConfig("s", auth="token", token="t", url="http://s")
    tunnel = Client(config, port, ["app"], "local.test", out=lines.append, connector=connector, backoff=NO_WAIT)
    session = asyncio.create_task(tunnel.run())
    async with server, asyncio.timeout(5):
        while not data.closes or tunnel._streams:
            await asyncio.sleep(0.01)
    hold.set()
    assert await session == 1
    assert opened == [("local.test", port)]
    assert connections[:2] == [
        ("ws://s/_wildburrow/connect", {}),
        ("ws://s/_wildburrow/data/s1", {}),
    ]
    assert data.sent == [b"pong:ping", protocol.EOF_MARKER]
    # Once the app hangs up, a server saying nothing for a minute is let go of.
    assert lingers == [60]
    # What a terminal would act on is spelled out, not acted on.
    assert lines[:3] == ["connected as ci", OLDER, "issuing\\x1b[2J"]


def test_hello_reads_the_public_half_and_sign_runs_ssh_keygen(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    read: list[str] = []
    monkeypatch.setattr(Path, "read_text", lambda self: read.append(self.name) or "ssh-ed25519 AAAA")
    hello(ClientConfig("s", auth="key", identity=str(tmp_path / "key")), input)
    assert read == ["key.pub"]
    commands: list[list[str]] = []
    monkeypatch.setattr(
        websocket.subprocess,
        "run",
        lambda command, **kwargs: commands.append(command) or SimpleNamespace(returncode=0, stdout=b"sig"),
    )
    assert sign(tmp_path / "key", "ns", b"m") == "sig"
    assert commands == [["ssh-keygen", "-Y", "sign", "-f", str(tmp_path / "key"), "-n", "ns"]]


async def test_a_stream_that_cannot_reach_its_port_or_the_server_ends_quietly(unused_tcp_port: int) -> None:
    class Gone(FakeControl):
        async def send(self, message: str) -> None:
            raise ConnectionClosedOK(Close(1000, ""), None)

    lines: list[str] = []
    await client(unused_tcp_port, lines, fake_connector())._stream(Gone([]), "s1")


TOKEN_CONFIG = ClientConfig("s", auth="token", token="t", url="http://s")
HELD = [{"name": "app", "yours": True}, {"name": "pic", "yours": False}]


async def test_held_names_logs_in_and_asks_for_them() -> None:
    control = FakeControl([welcome(), protocol.encode("status", message="x"), protocol.encode("names", names=HELD)])
    assert await websocket.held_names(TOKEN_CONFIG, input, fake_connector(control)) == HELD
    assert control.sent == [{"type": "hello", "method": "token", "token": "t", **websocket.CLIENT}, {"type": "names"}]


@pytest.mark.parametrize(
    ("control", "message"),
    [
        (Refused, "authentication failed"),
        (lambda: Refused(Close(1000, "")), "connection closed"),
        (lambda: Refused(None), "connection closed"),
        (lambda: FakeControl([welcome()]), "the server closed the connection without answering"),
        (lambda: OSError("refused"), "could not connect to ws://s: refused"),
    ],
)
async def test_held_names_says_why_it_has_none(control: Callable[[], FakeControl | Exception], message: str) -> None:
    with pytest.raises(ClientError) as error:
        await websocket.held_names(TOKEN_CONFIG, input, fake_connector(control()))
    assert str(error.value) == message


def welcomed() -> str:
    return protocol.encode("welcome", identity="ci", features=list(protocol.SINCE))


SESSIONS = [{"id": "a1", "who": "alice"}]
REACH = {"admin": True, "see": "own", "kick": "own"}


PASSWORD_CONFIG = ClientConfig("s", user="me", auth="password", url="http://s")
PASSWORD_HELLO = {"type": "hello", "method": "password", "username": "me", "password": "typed", **websocket.CLIENT}


@pytest.mark.parametrize(
    ("request_server", "answer"),
    [
        (lambda c: websocket.held_names(PASSWORD_CONFIG, lambda p: "typed", c), protocol.encode("names", names=[])),
        (lambda c: websocket.sessions(PASSWORD_CONFIG, lambda p: "typed", c), protocol.encode("sessions", sessions=[])),
        (
            lambda c: websocket.kick(PASSWORD_CONFIG, lambda listed, reach: [], lambda p: "typed", c),
            protocol.encode("sessions", sessions=[]),
        ),
        (
            lambda c: websocket.deny(PASSWORD_CONFIG, ["t"], lambda p: "typed", c),
            protocol.encode("denied", tokens=["t"], ended=[]),
        ),
        (
            lambda c: websocket.deny(PASSWORD_CONFIG, [], lambda p: "typed", c, names=["bob"]),
            protocol.encode("denied", tokens=[], ended=[]),
        ),
        (
            lambda c: websocket.tokens(PASSWORD_CONFIG, [], True, lambda p: "typed", c),
            protocol.encode("tokens", tokens=[], denied_names={}),
        ),
    ],
    ids=["names", "sessions", "kick", "deny", "deny-names", "tokens"],
)
async def test_requests_ask_the_password_with_the_prompt_given(request_server: Callable, answer: str) -> None:
    control = FakeControl([welcomed(), answer])
    await request_server(fake_connector(control))
    assert control.sent[0] == PASSWORD_HELLO


async def test_sessions_asks_a_server_that_lists_them() -> None:
    control = FakeControl(
        [welcomed(), protocol.encode("names", names=[]), protocol.encode("sessions", sessions=SESSIONS, reach=REACH)]
    )
    assert await websocket.sessions(TOKEN_CONFIG, input, fake_connector(control)) == (SESSIONS, REACH)


async def test_a_server_before_0_5_0_sends_no_reach() -> None:
    control = FakeControl([welcomed(), protocol.encode("sessions", sessions=[])])
    assert await websocket.sessions(TOKEN_CONFIG, input, fake_connector(control)) == ([], None)
    assert control.sent == [
        {"type": "hello", "method": "token", "token": "t", **websocket.CLIENT},
        {"type": "sessions"},
    ]


@pytest.mark.parametrize(
    "target", [{"session": "a1"}, {"name": "*.app"}, {"who": "alice"}], ids=["session", "name", "who"]
)
async def test_kick_names_what_to_end(target: dict[str, str]) -> None:
    answer = protocol.encode("kicked", sessions=SESSIONS, refused=["b2"])
    control = FakeControl([welcomed(), protocol.encode("sessions", sessions=SESSIONS, reach=REACH), answer])
    picked: list[tuple] = []
    pick = lambda listed, reach: picked.append((listed, reach)) or [target]  # noqa: E731
    assert await websocket.kick(TOKEN_CONFIG, pick, input, fake_connector(control)) == {
        "sessions": SESSIONS, "refused": ["b2"], "reach": REACH,
    }  # fmt: skip
    assert picked == [(SESSIONS, REACH)]
    assert control.sent[1:] == [{"type": "sessions"}, {"type": "kick", **target}]


async def test_kick_ends_each_target_over_one_login() -> None:
    first = protocol.encode("kicked", sessions=SESSIONS, refused=[])
    second = protocol.encode("kicked", sessions=[], refused=["b2"])
    control = FakeControl([welcomed(), protocol.encode("sessions", sessions=[]), first, second])
    pick = lambda listed, reach: [{"who": "a"}, {"name": "b"}]  # noqa: E731
    answer = await websocket.kick(TOKEN_CONFIG, pick, input, fake_connector(control))
    assert answer == {"sessions": SESSIONS, "refused": ["b2"], "reach": None}
    assert control.sent[2:] == [{"type": "kick", "who": "a"}, {"type": "kick", "name": "b"}]


async def test_ending_logins_ends_each_over_one_login() -> None:
    answers = [protocol.encode("ended-login", who=who, ended=[]) for who in ("a", "b")]
    control = FakeControl([welcomed_with(protocol.LOCK), *answers])
    ended = await websocket.end_logins(TOKEN_CONFIG, ["a", "b"], input, fake_connector(control))
    assert ended == [protocol.decode(answer) for answer in answers]
    assert control.sent[1:] == [{"type": "end-login", "who": "a"}, {"type": "end-login", "who": "b"}]


@pytest.mark.parametrize(
    "request_server",
    [
        lambda c: websocket.sessions(TOKEN_CONFIG, input, c),
        lambda c: websocket.kick(TOKEN_CONFIG, lambda listed, reach: [], input, c),
    ],
    ids=["sessions", "kick"],
)
@pytest.mark.parametrize("greeting", [welcome(), protocol.encode("welcome", identity="ci", features=["other"])])
async def test_an_older_server_is_told_apart(request_server: Callable, greeting: str) -> None:
    control = FakeControl([greeting])
    with pytest.raises(ClientError, match=r"^s runs an older wildburrow; this needs 0\.3\.0 or later$"):
        await request_server(fake_connector(control))
    assert len(control.sent) == 1


async def test_held_names_asks_the_password_and_connects_for_real_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    prompts: list[str] = []
    monkeypatch.setattr(getpass, "getpass", lambda prompt: prompts.append(prompt) or "pw")
    monkeypatch.setattr(websocket, "connect", fake_connector(control := FakeControl([welcome()])))
    with pytest.raises(ClientError, match="without answering"):
        await websocket.held_names(ClientConfig("s", user="me", auth="password", url="http://s"))
    assert prompts == ["password: "]
    assert control.sent[0] == {
        "type": "hello",
        "method": "password",
        "username": "me",
        "password": "pw",
        **websocket.CLIENT,
    }


def welcomed_with(*features: str) -> str:
    return protocol.encode("welcome", identity="ci", features=list(features))


async def test_a_locked_tunnel_needs_a_server_that_locks() -> None:
    lines: list[str] = []
    lock = LockRequest({"alice": "x"})
    connector = fake_connector(FakeControl([welcomed_with(protocol.SESSIONS)]))
    config = ClientConfig("s", auth="token", token="t", url="http://s")
    locked = Client(config, 9, ["app"], "127.0.0.1", out=lines.append, connector=connector, lock=lock)
    assert await locked.run() == 1
    assert lines == ["error: s runs an older wildburrow; this needs 0.4.0 or later"]


async def test_a_locked_tunnel_keeps_what_the_server_says() -> None:
    lines: list[str] = []
    lock = LockRequest({"alice": "x"}, mint=[{"label": "l", "expires": None}])
    state = {"links": {"l": {"key": "k"}}, "ended": []}
    later = {"links": {"l": {"key": "k", "used": 5}}, "ended": ["alice"]}
    control = FakeControl([
        welcomed_with(protocol.SESSIONS, protocol.LOCK),
        protocol.encode("bound", name="app", url="u"),
        protocol.encode("locked", links=[{"label": "l", "url": "http://l"}], state=state),
        protocol.encode("lock-state", state=later),
    ])  # fmt: skip
    connector = fake_connector(control)
    config = ClientConfig("s", auth="token", token="t", url="http://s")
    locked = Client(config, 9, ["app"], "127.0.0.1", out=lines.append, connector=connector, lock=lock, backoff=NO_WAIT)
    assert await locked.run() == 1
    assert control.sent[1] == {
        "type": "bind",
        "names": ["app"],
        "lock": {
            "secret": lock.secret, "users": {"alice": "x"}, "links": {}, "ended": [], "counts": {},
            "mint": [{"label": "l", "expires": None}], "settings": {},
        },
    }  # fmt: skip
    assert lines[:6] == ["connected as ci", OLDER, "ready: u", "locked:", "  alice  password: x", "  l      http://l"]
    assert (lock.state, lock.mint) == (later, [])


@pytest.mark.parametrize(
    ("request_server", "sent", "answer"),
    [
        (
            lambda c: websocket.logins(TOKEN_CONFIG, input, c),
            {"type": "logins"},
            protocol.encode("logins", tunnels=[1]),
        ),
        (
            lambda c: websocket.link(TOKEN_CONFIG, {"url": "u", "label": None}, input, c),
            {"type": "link", "url": "u", "label": None},
            protocol.encode("linked", label="link-1", url="x"),
        ),
        (
            lambda c: websocket.end_logins(TOKEN_CONFIG, ["bob"], input, c),
            {"type": "end-login", "who": "bob"},
            protocol.encode("ended-login", who="bob", ended=[]),
        ),
    ],
    ids=["logins", "link", "end-login"],
)
async def test_the_login_commands_ask_a_server_that_locks(request_server: Callable, sent: dict, answer: str) -> None:
    control = FakeControl([welcomed_with(protocol.LOCK), answer])
    result = await request_server(fake_connector(control))
    expected = {"logins": [1], "end-login": [protocol.decode(answer)]}.get(sent["type"], protocol.decode(answer))
    assert result == expected
    assert control.sent[1] == sent
    older = FakeControl([welcomed_with(protocol.SESSIONS)])
    with pytest.raises(ClientError, match=r"^s runs an older wildburrow; this needs 0\.4\.0 or later$"):
        await request_server(fake_connector(older))


@pytest.mark.parametrize(
    "request_server",
    [
        lambda config, ask, c: websocket.logins(config, ask, c),
        lambda config, ask, c: websocket.link(config, {"url": "u"}, ask, c),
        lambda config, ask, c: websocket.end_logins(config, ["bob"], ask, c),
    ],
    ids=["logins", "link", "end-login"],
)
async def test_the_login_commands_ask_for_the_password(request_server: Callable) -> None:
    prompts: list[str] = []
    control = FakeControl([welcomed_with(protocol.LOCK)])
    config = ClientConfig("s", user="me", auth="password", url="http://s")
    with pytest.raises(ClientError, match="without answering"):
        await request_server(config, lambda prompt: prompts.append(prompt) or "pw", fake_connector(control))
    assert prompts == ["password: "]


@pytest.mark.parametrize("index", [True, False])
async def test_asking_about_search_engines_needs_a_server_that_listens(index: bool) -> None:
    lines: list[str] = []
    connector = fake_connector(FakeControl([welcomed_with(protocol.SESSIONS, protocol.LOCK)]))
    config = ClientConfig("s", auth="token", token="t", url="http://s")
    client = Client(config, 9, ["app"], "127.0.0.1", out=lines.append, connector=connector, index=index)
    assert await client.run() == 1
    assert lines == ["error: s runs an older wildburrow; this needs 0.5.0 or later"]


@pytest.mark.parametrize(("index", "sent"), [(True, {"index": True}), (False, {"index": False}), (None, {})])
async def test_the_bind_says_what_the_client_asked_about_search_engines(index: bool | None, sent: dict) -> None:
    control = FakeControl([welcomed_with(protocol.SESSIONS, protocol.LOCK, protocol.INDEX)])
    config = ClientConfig("s", auth="token", token="t", url="http://s", reconnect=False)
    client = Client(
        config, 9, ["app"], "127.0.0.1", out=lambda line: None, connector=fake_connector(control), index=index
    )
    await client.run()
    assert control.sent[1] == {"type": "bind", "names": ["app"], **sent}


async def test_denying_needs_a_server_that_denies() -> None:
    control = FakeControl([welcomed_with(protocol.SESSIONS, protocol.LOCK)])
    with pytest.raises(ClientError, match=r"^s runs an older wildburrow; this needs 0\.5\.0 or later$"):
        await websocket.deny(TOKEN_CONFIG, ["t"], input, fake_connector(control))
    answered = FakeControl([welcomed_with(protocol.DENY), protocol.encode("denied", tokens=["t"], ended=["s1"])])
    assert await websocket.deny(TOKEN_CONFIG, ["t"], input, fake_connector(answered)) == {
        "type": "denied", "tokens": ["t"], "ended": ["s1"],
    }  # fmt: skip
    assert answered.sent[1] == {"type": "deny", "tokens": ["t"]}


async def test_denying_names_needs_a_server_that_denies_them() -> None:
    older = FakeControl([welcomed_with(protocol.DENY)])
    with pytest.raises(ClientError, match=r"^s runs an older wildburrow; this needs 0\.8\.0 or later$"):
        await websocket.deny(TOKEN_CONFIG, [], input, fake_connector(older), names=["bob"])
    answer = {"tokens": [], "ended": [], "names": ["bob"], "before": 7, "memory": False}
    answered = FakeControl([welcomed_with(protocol.TOKENS), protocol.encode("denied", **answer)])
    assert await websocket.deny(TOKEN_CONFIG, [], input, fake_connector(answered), names=["bob"]) == {
        "type": "denied", **answer
    }  # fmt: skip
    assert answered.sent[1] == {"type": "deny", "tokens": [], "names": ["bob"]}


GRANTS = [{"id": f"{n}" * 16, "name": "bob", "names": None, "expires": None, "issued": 1} for n in (1, 2)]


async def test_tokens_registers_each_then_lists_over_one_login() -> None:
    older = FakeControl([welcomed_with(protocol.USERS)])
    with pytest.raises(ClientError, match=r"^s runs an older wildburrow; this needs 0\.8\.0 or later$"):
        await websocket.tokens(TOKEN_CONFIG, GRANTS, True, input, fake_connector(older))
    registered = [protocol.encode("registered", id=grant["id"], memory=False) for grant in GRANTS]
    listing = protocol.encode("tokens", tokens=[{"id": "x"}], denied_names={"bob": 7}, memory=False)
    control = FakeControl([welcomed_with(protocol.TOKENS), *registered, listing])
    assert await websocket.tokens(TOKEN_CONFIG, GRANTS, True, input, fake_connector(control)) == {
        "type": "tokens", "tokens": [{"id": "x"}], "denied_names": {"bob": 7}, "memory": False,
        "registered": [grant["id"] for grant in GRANTS],
    }  # fmt: skip
    assert control.sent[1:] == [{"type": "register", **grant} for grant in GRANTS] + [{"type": "tokens"}]


async def test_tokens_registers_without_listing_and_stops_at_a_refusal() -> None:
    control = FakeControl([welcomed_with(protocol.TOKENS), protocol.encode("registered", id="1", memory=True)])
    assert await websocket.tokens(TOKEN_CONFIG, GRANTS[:1], False, input, fake_connector(control)) == {
        "memory": True, "registered": [GRANTS[0]["id"]]
    }  # fmt: skip
    refusal = protocol.encode("registered", error="only an admin can register tokens")
    refused = FakeControl([welcomed_with(protocol.TOKENS), refusal])
    assert await websocket.tokens(TOKEN_CONFIG, GRANTS, False, input, fake_connector(refused)) == {
        "error": "only an admin can register tokens", "registered": []
    }  # fmt: skip
    assert len(refused.sent) == 2


async def test_joining_sends_the_invite_before_any_login() -> None:
    control = FakeControl([protocol.encode("joined", name="carol")])
    config = ClientConfig("s", url="http://s")
    assert await websocket.join(config, {"code": "wbi_x", "password": "pw"}, fake_connector(control)) == "carol"
    assert control.sent == [{"type": "join", "code": "wbi_x", "password": "pw"}]


@pytest.mark.parametrize(
    ("control", "message"),
    [
        (
            lambda: FakeControl([protocol.encode("joined", error="that invite can't be used")]),
            "that invite can't be used",
        ),
        (
            lambda: Refused(Close(protocol.CLOSE_PROTOCOL_ERROR, "expected hello")),
            "s takes no invites; it needs 0.6.0 or later",
        ),
        (
            lambda: Refused(Close(1011, "oops")),
            "s closed the connection: received 1011 (internal error) oops; no close frame sent",
        ),
        (lambda: Refused(None), "s closed the connection: no close frame received or sent"),
    ],
)
async def test_a_join_that_doesnt_happen_says_why(control: Callable[[], FakeControl], message: str) -> None:
    # Made for each run, since a control is used up.
    with pytest.raises(ClientError) as error:
        await websocket.join(ClientConfig("s", url="http://s"), {"code": "wbi_x"}, fake_connector(control()))
    assert str(error.value) == message


@pytest.mark.parametrize(
    ("call", "args", "sent"),
    [
        (websocket.users, (), (protocol.USERS, "users", {})),
        (websocket.invite, ("carol", None), ("invite", "invited", {"name": "carol"})),
        (websocket.invite, ("carol", 60), ("invite", "invited", {"name": "carol", "expires": 60})),
        (websocket.set_admin, ("carol", True), ("set-admin", "admin-set", {"name": "carol", "admin": True})),
        (websocket.remove_user, ("carol",), ("remove-user", "removed-user", {"name": "carol"})),
    ],
)
async def test_managing_users_asks_a_server_new_enough_for_it(
    monkeypatch: pytest.MonkeyPatch, call: Callable, args: tuple, sent: tuple
) -> None:
    asked: list[tuple] = []

    async def ask_server(*args: Any, **fields: Any) -> dict[str, Any]:
        asked.append((*args, fields))
        return {}

    monkeypatch.setattr(websocket, "ask_server", ask_server)
    config = ClientConfig("s")
    assert await call(config, *args, input, print) == {}
    assert asked == [(config, *sent[:2], input, print, protocol.USERS, sent[2])]


async def test_asking_for_http2_needs_a_server_that_speaks_it() -> None:
    lines: list[str] = []
    connector = fake_connector(FakeControl([welcomed_with(protocol.TOKENS)]))
    config = ClientConfig("s", auth="token", token="t", url="http://s")
    client = Client(config, 9, ["app"], "127.0.0.1", out=lines.append, connector=connector, http=Http.HTTP2)
    assert await client.run() == 1
    assert lines == ["error: s runs an older wildburrow; this needs 0.10.0 or later"]


async def test_asking_for_http2_tells_the_server_without_checking() -> None:
    control = FakeControl([welcomed_with(protocol.HTTP2)])
    config = ClientConfig("s", auth="token", token="t", url="http://s", reconnect=False)
    lines: list[str] = []
    client = Client(
        config, free_port(), ["app"], "127.0.0.1", out=lines.append, connector=fake_connector(control),
        http=Http.HTTP2,
    )  # fmt: skip
    await client.run()
    assert control.sent[1:] == [{"type": "bind", "names": ["app"]}, {"type": "app", "http2": True}]
    assert lines == ["connected as ci", OLDER, "error: connection lost: the server closed the connection"]


async def checked(
    app: H2App | None, *features: str, http: Http = Http.AUTO, kind: type[FakeControl] = FakeControl
) -> tuple[list[str], list[dict]]:
    """What a client says and sends over one session, held open until it's done checking or it's clear it won't."""
    hold = asyncio.Event()
    control = kind([welcomed_with(*features)], hold)
    lines: list[str] = []
    config = ClientConfig("s", auth="token", token="t", url="http://s", reconnect=False)

    async def run(port: int) -> None:
        client = Client(
            config, port, ["app"], "127.0.0.1", out=lines.append, connector=fake_connector(control), http=http,
            recheck=0.5,
        )  # fmt: skip
        task = asyncio.create_task(client.run())
        async with asyncio.timeout(2):
            while len(lines) < 2:
                await asyncio.sleep(0.01)
        # Room for a message that isn't coming.
        await asyncio.sleep(0.05)
        hold.set()
        await task

    if app is None:
        async with serving_http1() as port:
            await run(port)
    else:
        async with listening(app) as port:
            await run(port)
    return lines, control.sent[2:]


@contextlib.asynccontextmanager
async def serving_http1() -> AsyncIterator[int]:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.read(100)
        writer.write(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    async with server:
        yield server.sockets[0].getsockname()[1]
        server.close_clients()


async def test_an_app_found_to_speak_http2_is_spoken_to_in_it() -> None:
    lines, sent = await checked(H2App(), protocol.HTTP2)
    port = int(lines[2].split(" ")[0].rsplit(":", 1)[1])
    assert lines[2] == f"127.0.0.1:{port} speaks HTTP/2, which the server speaks to it"
    assert sent == [{"type": "app", "http2": True}]


async def test_an_app_found_to_speak_http1_is_left_to_it() -> None:
    lines, sent = await checked(None, protocol.HTTP2)
    assert " speaks HTTP/1.1 (checked with a request for /wildburrow-http2-check" in lines[2]
    assert sent == []


@pytest.mark.parametrize(("features", "http"), [((), Http.AUTO), ((protocol.HTTP2,), Http.HTTP1)])
async def test_nothing_is_checked_for_an_older_server_or_when_http1_is_asked(
    features: tuple[str, ...], http: Http
) -> None:
    app = H2App()
    lines: list[str] = []
    control = FakeControl([welcomed_with(*features)])
    config = ClientConfig("s", auth="token", token="t", url="http://s", reconnect=False)
    async with listening(app) as port:
        client = Client(
            config, port, ["app"], "127.0.0.1", out=lines.append, connector=fake_connector(control), http=http
        )
        await client.run()
    assert app.connections == 0
    assert control.sent[2:] == []


async def test_what_was_found_is_told_again_after_a_reconnect_without_checking_again() -> None:
    app = H2App()
    holds = [asyncio.Event(), asyncio.Event()]
    controls = [FakeControl([welcomed_with(protocol.HTTP2)], hold) for hold in holds]
    lines: list[str] = []
    config = ClientConfig("s", auth="token", token="t", url="http://s")
    async with listening(app) as port:
        client = Client(
            config, port, ["app"], "127.0.0.1", out=lines.append, connector=fake_connector(*controls),
            backoff=NO_WAIT, recheck=0.01,
        )  # fmt: skip
        task = asyncio.create_task(client.run())
        async with asyncio.timeout(2):
            for control, hold in zip(controls, holds, strict=True):
                while {"type": "app", "http2": True} not in control.sent:
                    await asyncio.sleep(0.01)
                hold.set()
            await task
    # The one check: its request, then its hello.
    assert app.connections == 2
    assert sum(" speaks HTTP/2" in line for line in lines) == 1


async def test_an_app_that_isnt_up_yet_is_checked_once_it_is() -> None:
    port = free_port()
    app = H2App()
    hold = asyncio.Event()
    control = FakeControl([welcomed_with(protocol.HTTP2)], hold)
    lines: list[str] = []
    config = ClientConfig("s", auth="token", token="t", url="http://s", reconnect=False)
    client = Client(
        config, port, ["app"], "127.0.0.1", out=lines.append, connector=fake_connector(control), recheck=0.01
    )
    task = asyncio.create_task(client.run())
    await asyncio.sleep(0.05)
    assert control.sent[2:] == []
    server = await asyncio.start_server(app.handle, "127.0.0.1", port)
    async with server:
        async with asyncio.timeout(2):
            while control.sent[2:] != [{"type": "app", "http2": True}]:
                await asyncio.sleep(0.01)
        hold.set()
        await task
        server.close_clients()


async def test_a_check_still_going_when_the_session_ends_is_stopped() -> None:
    hold = asyncio.Event()
    control = FakeControl([welcomed_with(protocol.HTTP2)], hold)
    lines: list[str] = []
    config = ClientConfig("s", auth="token", token="t", url="http://s", reconnect=False)
    client = Client(
        config, free_port(), ["app"], "127.0.0.1", out=lines.append, connector=fake_connector(control), recheck=0.01
    )
    task = asyncio.create_task(client.run())
    await asyncio.sleep(0.05)
    hold.set()
    async with asyncio.timeout(2):
        await task
    checks = [t for t in asyncio.all_tasks() if t.get_coro().__qualname__ == "Client._check"]  # type: ignore[union-attr]
    assert checks == []


async def test_the_check_looks_at_the_local_port_as_often_as_asked(monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[tuple[str, int, float]] = []

    async def check(host: str, port: int, recheck: float, path: str, user_agent: str) -> bool:
        asked.append((host, port, recheck, path, user_agent))
        return False

    monkeypatch.setattr(websocket, "listening", check)
    lines, _ = await checked(None, protocol.HTTP2)
    port = int(lines[2].split(" ")[0].rsplit(":", 1)[1])
    assert asked == [
        ("127.0.0.1", port, 0.5, "/wildburrow-http2-check", "wildburrow (checking whether this app speaks HTTP/2)")
    ]


async def test_a_session_ends_only_once_its_check_has(monkeypatch: pytest.MonkeyPatch) -> None:
    ended: list[str] = []
    started, hold = asyncio.Event(), asyncio.Event()

    async def check(host: str, port: int, recheck: float, path: str, user_agent: str) -> bool:
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            await asyncio.sleep(0.05)
            ended.append("check")
        raise AssertionError

    monkeypatch.setattr(websocket, "listening", check)
    control = FakeControl([welcomed_with(protocol.HTTP2)], hold)
    config = ClientConfig("s", auth="token", token="t", url="http://s", reconnect=False)
    client = Client(config, 9, ["app"], "127.0.0.1", out=lambda line: None, connector=fake_connector(control))
    task = asyncio.create_task(client.run())
    async with asyncio.timeout(2):
        await started.wait()
    hold.set()
    await task
    assert ended == ["check"]


async def test_a_check_that_finds_the_session_gone_ends_quietly() -> None:
    class Closing(FakeControl):
        async def send(self, message: str) -> None:
            if protocol.decode(message)["type"] == protocol.APP:
                raise ConnectionClosedOK(None, None)
            await super().send(message)

    _, sent = await checked(H2App(), protocol.HTTP2, kind=Closing)
    assert sent == []


def welcomed_as(name: object) -> str:
    return protocol.encode("welcome", identity="ci", features=[protocol.HTTP2], name=name)


@pytest.mark.parametrize(
    ("welcome", "check_path", "path", "user_agent"),
    [
        (welcomed_as("acme"), None, "/acme-http2-check", "acme (checking whether this app speaks HTTP/2)"),
        (welcomed_as("acme"), "/health", "/health", "acme (checking whether this app speaks HTTP/2)"),
        # A server older than names, or one naming itself what can't go in a request line.
        (
            welcomed_with(protocol.HTTP2),
            None,
            "/wildburrow-http2-check",
            "wildburrow (checking whether this app speaks HTTP/2)",
        ),
        (
            welcomed_as("a b\r\nX: y"),
            None,
            "/wildburrow-http2-check",
            "wildburrow (checking whether this app speaks HTTP/2)",
        ),
        (welcomed_as(7), None, "/wildburrow-http2-check", "wildburrow (checking whether this app speaks HTTP/2)"),
    ],
)
async def test_the_check_goes_by_the_servers_name_unless_given_a_path(
    monkeypatch: pytest.MonkeyPatch, welcome: str, check_path: str | None, path: str, user_agent: str
) -> None:
    asked: list[tuple[str, str]] = []

    async def check(host: str, port: int, recheck: float, path: str, user_agent: str) -> bool:
        asked.append((path, user_agent))
        return False

    monkeypatch.setattr(websocket, "listening", check)
    hold = asyncio.Event()
    control = FakeControl([welcome], hold)
    lines: list[str] = []
    config = ClientConfig("s", auth="token", token="t", url="http://s", reconnect=False)
    client = Client(
        config, 9, ["app"], "127.0.0.1", out=lines.append, connector=fake_connector(control), check_path=check_path
    )
    task = asyncio.create_task(client.run())
    async with asyncio.timeout(2):
        while len(lines) < 2:
            await asyncio.sleep(0.01)
    hold.set()
    await task
    assert asked == [(path, user_agent)]
    assert lines[2] == (
        f"127.0.0.1:9 speaks HTTP/1.1 (checked with a request for {path}, which --http 1 skips; "
        "--http 2 if it speaks HTTP/2 but turns down upgrades)"
    )


async def test_streams_still_opening_when_the_client_ends_are_cancelled() -> None:
    connecting = asyncio.Event()
    cancelled: list[bool] = []

    async def local(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.read()
        writer.close()

    def connector(url: str, **kwargs: object) -> object:
        if url.endswith(protocol.CONNECT_PATH):
            return control

        async def never() -> None:
            connecting.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                cancelled.append(True)
                raise

        return never()

    server = await asyncio.start_server(local, "127.0.0.1", 0)
    hold = asyncio.Event()
    control = FakeControl([welcome(), protocol.encode("open", id="s1")], hold)
    async with server:
        config = ClientConfig("s", auth="token", token="t", url="http://s", reconnect=False)
        port = server.sockets[0].getsockname()[1]
        tunnel = Client(config, port, ["app"], "127.0.0.1", out=[].append, connector=connector)
        session = asyncio.create_task(tunnel.run())
        await asyncio.wait_for(connecting.wait(), 5)
        hold.set()
        assert await session == 1
        await asyncio.sleep(0)
    assert cancelled == [True]


async def test_a_stream_the_server_opens_over_the_control_connection_reaches_the_local_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"pong:" + await reader.read(4))
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(echo, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    opened: list[tuple[str, int]] = []
    open_connection = asyncio.open_connection

    async def local(host: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        opened.append((host, port))
        return await open_connection("127.0.0.1", port)

    monkeypatch.setattr(websocket.asyncio, "open_connection", local)
    hold = asyncio.Event()
    frames = [mux.frame(mux.OPEN, 7), mux.frame(mux.DATA, 7, b"ping"), mux.frame(mux.EOF, 7)]
    control = FakeControl([welcomed_with(protocol.MUX), *frames], hold)
    config = ClientConfig("s", auth="token", token="t", url="http://s", reconnect=False)
    connector = fake_connector(control)
    tunnel = Client(config, port, ["app"], "local.test", out=[].append, connector=connector, http=Http.HTTP1)
    session = asyncio.create_task(tunnel.run())
    async with server, asyncio.timeout(5):
        while mux.frame(mux.CLOSE, 7) not in control.sent:
            await asyncio.sleep(0.01)
    hold.set()
    assert await session == 1
    assert opened == [("local.test", port)]
    assert control.sent[1] == {"type": "bind", "names": ["app"], "mux": True}
    assert control.sent[2:] == [
        mux.frame(mux.OPENED, 7),
        mux.frame(mux.DATA, 7, b"pong:ping"),
        mux.frame(mux.EOF, 7),
        mux.frame(mux.CLOSE, 7),
    ]


async def test_the_apps_connection_is_let_go_of_when_the_server_says_nothing_after_the_app_hung_up(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hung_up = asyncio.Event()

    async def once(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"pong:" + await reader.read(4))
        await writer.drain()
        writer.write_eof()
        # Gone from the app's side, but still reading, as a socket half closed by the app is.
        await reader.read()
        hung_up.set()
        writer.close()

    server = await asyncio.start_server(once, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    monkeypatch.setattr(websocket, "LINGER", 0.1)
    hold = asyncio.Event()
    # The server never ends the stream, as one before 0.13.0 sometimes didn't.
    frames = [mux.frame(mux.OPEN, 7), mux.frame(mux.DATA, 7, b"ping")]
    control = FakeControl([welcomed_with(protocol.MUX), *frames], hold)
    config = ClientConfig("s", auth="token", token="t", url="http://s", reconnect=False)
    tunnel = Client(
        config, port, ["app"], "127.0.0.1", out=[].append, connector=fake_connector(control), http=Http.HTTP1
    )
    session = asyncio.create_task(tunnel.run())
    async with server, asyncio.timeout(5):
        await hung_up.wait()
        while mux.frame(mux.CLOSE, 7) not in control.sent:
            await asyncio.sleep(0.01)
    hold.set()
    assert await session == 1

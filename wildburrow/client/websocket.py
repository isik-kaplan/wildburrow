import asyncio
import contextlib
import getpass
import platform
import signal
import subprocess
import sys
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from typing import Any

from websockets.asyncio.client import ClientConnection, connect
from websockets.exceptions import ConnectionClosed, InvalidHandshake, InvalidURI
from websockets.frames import CloseCode

from wildburrow import protocol
from wildburrow.client.config import ClientConfig
from wildburrow.client.http2 import RECHECK, Http, agent, check_path, listening, says
from wildburrow.client.locking import LockRequest
from wildburrow.client.retry import Backoff
from wildburrow.mux import Mux, Stream
from wildburrow.stopping import Stopping, closing
from wildburrow.streams import relay

DEFAULT_IDENTITIES = ("id_ed25519", "id_ecdsa", "id_rsa")
INTERRUPTED = 128 + signal.SIGINT
FATAL_CLOSE_CODES = {protocol.CLOSE_PROTOCOL_ERROR, protocol.CLOSE_AUTH_FAILED}


# Told to the server in every hello, for its record; a server before 0.5.0 ignores it.
# Once the app has hung up, how long the server may say nothing before the client lets go of the app's connection
# itself. A server ends its side as soon as it's done, but one that doesn't, as servers before 0.13.0 sometimes didn't,
# would leave the app's connection half closed for as long as its visitor stays.
LINGER = 60
CLIENT = {"version": protocol.VERSION, "platform": platform.platform(terse=True)}


class ClientError(Exception):
    pass


def websocket_base(config: ClientConfig) -> str:
    base = config.url or f"https://{config.server}"
    if base.startswith("https://"):
        return "wss://" + base.removeprefix("https://").removesuffix("/")
    if base.startswith("http://"):
        return "ws://" + base.removeprefix("http://").removesuffix("/")
    raise ClientError(f"url must start with https:// or http://, got {base!r}")


def identity_file(identity: str) -> Path:
    return Path(identity).expanduser() if identity else default_identity()


def default_identity() -> Path:
    for name in DEFAULT_IDENTITIES:
        if (path := Path.home() / ".ssh" / name).exists():
            return path
    raise ClientError("no SSH key found; set one with `wildburrow login --identity PATH`")


def sign(key: Path, namespace: str, message: bytes) -> str:
    command = ["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", namespace]
    result = subprocess.run(command, input=message, capture_output=True)  # noqa: S603
    if result.returncode != 0:
        raise ClientError(f"ssh-keygen could not sign: {result.stderr.decode().strip()}")
    return result.stdout.decode()


def hello(config: ClientConfig, ask: Callable[[str], str]) -> dict[str, str]:
    match config.auth:
        case "key":
            public = identity_file(config.identity).with_suffix(".pub")
            return {"method": "key", "username": config.username, "public_key": public.read_text().strip()}
        case "password":
            return {"method": "password", "username": config.username, "password": ask("password: ")}
        case "token":
            if not config.token:
                raise ClientError("no token configured; set one with `wildburrow login --token TOKEN`")
            return {"method": "token", "token": config.token}
        case other:
            raise ClientError(f"unknown auth method {other!r}")


async def login(control: ClientConnection, config: ClientConfig, greeting: dict[str, str]) -> dict[str, Any]:
    """Logs in on `control` and returns the server's welcome, naming the identity it knows this client by."""
    await control.send(protocol.encode("hello", **greeting, **CLIENT))
    first = protocol.heard(await control.recv())
    if first["type"] == "challenge":
        signature = sign(identity_file(config.identity), str(first["namespace"]), str(first["message"]).encode())
        await control.send(protocol.encode("signature", signature=signature))
        first = protocol.heard(await control.recv())
    return first


def needs(config: ClientConfig, welcome: dict[str, Any], feature: str) -> None:
    if feature not in welcome.get("features", ()):
        raise ClientError(f"{config.server} runs an older wildburrow; this needs {protocol.SINCE[feature]} or later")


def older_server(config: ClientConfig, welcome: dict[str, Any]) -> str | None:
    """What to say of a server without every feature this client knows, which it then goes without."""
    features = welcome.get("features", ())
    missing = [since for feature, since in protocol.SINCE.items() if feature not in features]
    if not missing:
        return None
    # A server tells its release from 0.11.0.
    told = f"wildburrow {welcome['version']}" if "version" in welcome else "an older wildburrow"
    needed = max(missing, key=protocol.release)
    return (
        f"note: {config.server} runs {told} and this client {protocol.VERSION}; "
        f"upgrade the server to {needed} or later for everything this client offers"
    )


async def ask_server(
    config: ClientConfig,
    request: str,
    answer: str,
    ask: Callable[[str], str] | None = None,
    connector: Callable[..., Any] | None = None,
    feature: str | None = None,
    **fields: Any,
) -> dict[str, Any]:
    """Logs in as a tunnel would, sends a `request` message with `fields`, and returns the first `answer`."""
    return await converse(config, lambda exchange: exchange(request, answer, **fields), ask, connector, feature)


type Exchange = Callable[..., Awaitable[dict[str, Any]]]


async def converse[T](
    config: ClientConfig,
    talk: Callable[[Exchange], Awaitable[T]],
    ask: Callable[[str], str] | None = None,
    connector: Callable[..., Any] | None = None,
    feature: str | None = None,
) -> T:
    """Logs in as a tunnel would and has `talk` ask over that one login, with `exchange(request, answer, **fields)`."""
    greeting = hello(config, ask or getpass.getpass)
    try:
        async with (connector or connect)(f"{websocket_base(config)}{protocol.CONNECT_PATH}") as control:
            welcome = await login(control, config, greeting)
            if feature is not None:
                needs(config, welcome, feature)

            async def exchange(request: str, answer: str, **fields: Any) -> dict[str, Any]:
                await control.send(protocol.encode(request, **fields))
                async for raw in control:
                    if (message := protocol.heard(raw))["type"] == answer:
                        return message
                raise ClientError("the server closed the connection without answering")

            return await talk(exchange)
    except ConnectionClosed as exc:
        raise ClientError(
            exc.rcvd.reason if exc.rcvd is not None and exc.rcvd.reason else "connection closed"
        ) from None
    except (OSError, InvalidHandshake, InvalidURI, TimeoutError) as exc:
        raise ClientError(f"could not connect to {websocket_base(config)}: {exc}") from None


async def held_names(
    config: ClientConfig, ask: Callable[[str], str] | None = None, connector: Callable[..., Any] | None = None
) -> list[dict[str, Any]]:
    """The names bound on the server right now, each marked whether this client's identity holds it."""
    return list((await ask_server(config, "names", "names", ask, connector))["names"])


async def sessions(
    config: ClientConfig, ask: Callable[[str], str] | None = None, connector: Callable[..., Any] | None = None
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """The other sessions on the server this client's identity may see, and the server's reach (None before 0.5.0)."""
    answer = await ask_server(config, protocol.SESSIONS, protocol.SESSIONS, ask, connector, protocol.SESSIONS)
    return list(answer[protocol.SESSIONS]), answer.get("reach")


async def kick(
    config: ClientConfig,
    pick: Callable[[list[dict[str, Any]], dict[str, Any] | None], list[dict[str, str]]],
    ask: Callable[[str], str] | None = None,
    connector: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """
    Lists the sessions this identity may see, has `pick` turn them and the server's reach into targets by `session`,
    `name` or `who`, and ends each over the same login: every session ended, every id refused, and the reach.
    """

    async def talk(exchange: Exchange) -> dict[str, Any]:
        listing = await exchange(protocol.SESSIONS, protocol.SESSIONS)
        answers = [
            await exchange("kick", "kicked", **target)
            for target in pick(listing[protocol.SESSIONS], listing.get("reach"))
        ]
        return {
            "sessions": [entry for answer in answers for entry in answer["sessions"]],
            "refused": [refused for answer in answers for refused in answer["refused"]],
            "reach": listing.get("reach"),
        }

    return await converse(config, talk, ask, connector, protocol.SESSIONS)


async def logins(
    config: ClientConfig, ask: Callable[[str], str] | None = None, connector: Callable[..., Any] | None = None
) -> list[dict[str, Any]]:
    """Who may get into each of this identity's locked tunnels, and who has."""
    return list((await ask_server(config, "logins", "logins", ask, connector, protocol.LOCK))["tunnels"])


async def link(
    config: ClientConfig,
    request: dict[str, Any],
    ask: Callable[[str], str] | None = None,
    connector: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """One more link to a locked tunnel of this identity's: its label and URL, or the server's reason for none."""
    return await ask_server(config, "link", "linked", ask, connector, protocol.LOCK, **request)


async def deny(
    config: ClientConfig,
    tokens: Sequence[str],
    ask: Callable[[str], str] | None = None,
    connector: Callable[..., Any] | None = None,
    names: Sequence[str] = (),
) -> dict[str, Any]:
    """
    Stops `tokens`, and every token for one of `names` minted until now, logging in to the server, ending their
    sessions: which it denied, or why it didn't.
    """
    if not names:
        return await ask_server(config, protocol.DENY, "denied", ask, connector, protocol.DENY, tokens=list(tokens))
    # A server before denying names would deny the ids alone and say nothing of the names.
    fields = {"tokens": list(tokens), "names": list(names)}
    return await ask_server(config, protocol.DENY, "denied", ask, connector, protocol.TOKENS, **fields)


async def tokens(
    config: ClientConfig,
    grants: Sequence[dict[str, Any]],
    listing: bool,
    ask: Callable[[str], str] | None = None,
    connector: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """
    Registers each of `grants` with the server, then, if `listing`, lists the tokens it has: the ids registered, and
    the listing's fields; or why it stopped, with the ids registered before that.
    """

    async def talk(exchange: Exchange) -> dict[str, Any]:
        registered: list[str] = []
        memory = None
        for grant in grants:
            answer = await exchange("register", "registered", **grant)
            if "error" in answer:
                return {"error": answer["error"], "registered": registered}
            registered.append(grant["id"])
            memory = answer["memory"]
        listed = await exchange(protocol.TOKENS, protocol.TOKENS) if listing else {"memory": memory}
        return {**listed, "registered": registered}

    return await converse(config, talk, ask, connector, protocol.TOKENS)


async def users(
    config: ClientConfig, ask: Callable[[str], str] | None = None, connector: Callable[..., Any] | None = None
) -> dict[str, Any]:
    """Every user of the server, for an admin, or why not."""
    return await ask_server(config, protocol.USERS, "users", ask, connector, protocol.USERS)


async def invite(
    config: ClientConfig,
    name: str,
    seconds: int | None,
    ask: Callable[[str], str] | None = None,
    connector: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """A one-time code that lets someone set up their own login as `name`, or why not."""
    fields = {"name": name} if seconds is None else {"name": name, "expires": seconds}
    return await ask_server(config, "invite", "invited", ask, connector, protocol.USERS, **fields)


async def set_admin(
    config: ClientConfig,
    name: str,
    admin: bool,
    ask: Callable[[str], str] | None = None,
    connector: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Makes a user invited to the server an admin, or not."""
    return await ask_server(config, "set-admin", "admin-set", ask, connector, protocol.USERS, name=name, admin=admin)


async def remove_user(
    config: ClientConfig,
    name: str,
    ask: Callable[[str], str] | None = None,
    connector: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Stops a user invited to the server logging in, ending their sessions."""
    return await ask_server(config, "remove-user", "removed-user", ask, connector, protocol.USERS, name=name)


async def join(config: ClientConfig, request: dict[str, Any], connector: Callable[..., Any] | None = None) -> str:
    """Sets up the login an invite is for, before having one; the name it's for."""
    try:
        async with (connector or connect)(f"{websocket_base(config)}{protocol.CONNECT_PATH}") as control:
            await control.send(protocol.encode(protocol.JOIN, **request))
            answer = protocol.heard(await control.recv())
    except ConnectionClosed as exc:
        if exc.rcvd is not None and exc.rcvd.code == protocol.CLOSE_PROTOCOL_ERROR:
            needed = protocol.SINCE[protocol.USERS]
            raise ClientError(f"{config.server} takes no invites; it needs {needed} or later") from None
        raise ClientError(f"{config.server} closed the connection: {exc}") from None
    if "error" in answer:
        raise ClientError(str(answer["error"]))
    return str(answer["name"])


async def end_logins(
    config: ClientConfig,
    whos: Sequence[str],
    ask: Callable[[str], str] | None = None,
    connector: Callable[..., Any] | None = None,
) -> list[dict[str, Any]]:
    """Ends each of `whos`' password or link in every locked tunnel of this identity's, over one login."""

    async def talk(exchange: Exchange) -> list[dict[str, Any]]:
        return [await exchange("end-login", "ended-login", who=who) for who in whos]

    return await converse(config, talk, ask, connector, protocol.LOCK)


def _closed(exc: ConnectionClosed) -> str:
    """Why the server closed a connection, when it said."""
    if exc.rcvd is None:
        return "connection closed"
    if exc.rcvd.reason:
        return exc.rcvd.reason
    # Every connection a stopping server has gets this.
    if exc.rcvd.code == CloseCode.GOING_AWAY:
        return "the server is stopping"
    return "connection closed"


class Client:
    def __init__(
        self,
        config: ClientConfig,
        port: int,
        names: Sequence[str],
        local_host: str,
        ask: Callable[[str], str] = getpass.getpass,
        out: Callable[[str], None] = print,
        connector: Callable[..., Any] = connect,
        backoff: Backoff | None = None,
        lock: LockRequest | None = None,
        index: bool | None = None,
        stopping: Stopping | None = None,
        http: Http = Http.AUTO,
        recheck: float = RECHECK,
        check_path: str | None = None,
    ) -> None:
        self._stopping = stopping
        self._http = http
        # The path the check asks the app for; None for the one the server's name gives.
        self._check_path = check_path
        self._recheck = recheck
        # What the check found, once it has: kept for every session after.
        self._speaks: bool | None = None
        self._config = config
        self._lock = lock
        self._index = index
        self._port = port
        self._names = list(names)
        self._local_host = local_host
        self._ask = ask
        self._out = out
        self._base = websocket_base(config)
        self._streams: set[asyncio.Task[None]] = set()
        self._connect = connector
        self._backoff = backoff or Backoff(config.retry_delay, config.retry_max)
        self._connected = False

    async def run(self) -> int:
        try:
            greeting = hello(self._config, self._ask)
            # Only once the password is asked: until then ctrl+c has to interrupt the prompt.
            if self._stopping is not None:
                self._stopping.install()
            while True:
                try:
                    async with self._connect(f"{self._base}{protocol.CONNECT_PATH}") as control:
                        if (code := await self._session(control, greeting)) is not None:
                            return code
                    reason = "the server closed the connection"
                except ConnectionClosed as exc:
                    if exc.rcvd is not None and exc.rcvd.code == protocol.CLOSE_ENDED:
                        self._out(f"{protocol.ENDED}{exc.rcvd.reason}")
                        return 1
                    if exc.rcvd is not None and exc.rcvd.code in FATAL_CLOSE_CODES:
                        raise ClientError(exc.rcvd.reason or f"closed with code {exc.rcvd.code}") from None
                    reason = _closed(exc)
                except (OSError, InvalidHandshake, TimeoutError) as exc:
                    reason = str(exc) or type(exc).__name__
                state = "connection lost" if self._connected else f"could not connect to {self._base}"
                if not self._config.reconnect:
                    raise ClientError(f"{state}: {reason}")
                delay = self._backoff.next()
                self._out(f"{state}: {reason}; retrying in {delay:g}s")
                await asyncio.sleep(delay)
        except ClientError as exc:
            self._out(f"error: {exc}")
            return 1
        except InvalidURI as exc:
            self._out(f"error: {exc}")
            return 1
        except asyncio.CancelledError:
            if self._stopping is None or self._stopping.signal is None:
                raise
            return self._stopping.code()
        finally:
            for task in self._streams:
                task.cancel()

    async def _session(self, control: ClientConnection, greeting: dict[str, str]) -> int | None:
        welcome = await login(control, self._config, greeting)
        if self._lock is not None:
            needs(self._config, welcome, protocol.LOCK)
        if self._index is not None:
            needs(self._config, welcome, protocol.INDEX)
        if self._http is Http.HTTP2:
            needs(self._config, welcome, protocol.HTTP2)
        self._out(f"connected as {welcome['identity']}")
        if note := older_server(self._config, welcome):
            self._out(note)
        self._connected = True
        self._backoff.reset()
        asked = {} if self._lock is None else {protocol.LOCK: self._lock.spec()}
        if self._index is not None:
            asked[protocol.INDEX] = self._index
        mux = None
        if protocol.MUX in welcome.get("features", ()):
            asked[protocol.MUX] = True
            mux = Mux(control.send, lambda stream: self._spawn(self._carry(mux, stream)))
        await control.send(protocol.encode("bind", names=self._names, **asked))
        checking = None
        if self._http is Http.HTTP2:
            await control.send(protocol.encode(protocol.APP, **{protocol.HTTP2: True}))
        elif self._http is Http.AUTO and protocol.HTTP2 in welcome.get("features", ()):
            checking = asyncio.create_task(self._check(control, welcome.get("name")))
        try:
            return await self._messages(control, mux)
        finally:
            if mux is not None:
                # Its streams only stop, and nothing shows why.
                mux.end("the connection to the server closed")  # pragma: no mutate
            if checking is not None:
                checking.cancel()
                # Gathered, so a cancel of this session itself still ends it.
                await asyncio.gather(checking, return_exceptions=True)

    async def _check(self, control: ClientConnection, called: object) -> None:
        """Finds whether the app speaks HTTP/2, once it listens, and tells the server when it does.

        The check goes by the name the server goes by, as its welcome says; an older one says none, and is wildburrow.
        """
        if self._speaks is None:
            name = called if isinstance(called, str) and protocol.NAME_PATTERN.fullmatch(called) else protocol.NAME
            path = self._check_path or check_path(name)
            found = await listening(self._local_host, self._port, self._recheck, path, agent(name))
            self._speaks = found
            self._out(says(found, self._local_host, self._port, path))
        if self._speaks:
            # A session that ends first gathers the failure.
            await control.send(protocol.encode(protocol.APP, **{protocol.HTTP2: True}))

    async def _messages(self, control: ClientConnection, mux: Mux | None) -> int | None:
        async for raw in control:
            if isinstance(raw, bytes) and mux is not None:
                mux.feed(raw)
                continue
            message = protocol.heard(raw)
            match message["type"]:
                case "status":
                    self._out(str(message["message"]))
                case "bound":
                    self._out(f"{protocol.READY}{message['url']}")
                case "rejected":
                    self._out(f"rejected: {message['reason']}")
                    return 1
                # Only a client that asked for a lock is told about one.
                case "locked":
                    assert self._lock is not None  # noqa: S101
                    self._lock.locked(message, self._out)
                case "lock-state":
                    assert self._lock is not None  # noqa: S101
                    self._lock.state = message["state"]
                case "open":
                    self._spawn(self._stream(control, str(message["id"])))
        return None

    def _spawn(self, stream: Awaitable[None]) -> None:
        task = asyncio.ensure_future(stream)
        self._streams.add(task)
        task.add_done_callback(self._streams.discard)

    async def _carry(self, mux: Mux, stream: Stream) -> None:
        """Connects a stream the server opened over the control connection to the app."""
        try:
            local = await asyncio.open_connection(self._local_host, self._port)
        except OSError:
            await mux.refuse(stream)
            return
        await mux.accept(stream)
        await relay(local, (stream, stream), linger=LINGER)

    async def _stream(self, control: ClientConnection, stream_id: str) -> None:
        try:
            local = await asyncio.open_connection(self._local_host, self._port)
        except OSError:
            with contextlib.suppress(ConnectionClosed):
                await control.send(protocol.encode("open-failed", id=stream_id))
            return
        try:
            data = await self._connect(f"{self._base}{protocol.DATA_PATH}{stream_id}")
        except OSError, InvalidHandshake:
            local[1].close()
            return
        except asyncio.CancelledError:
            local[1].close()
            raise
        stream = protocol.WebSocketStream(data)
        await relay(local, (stream, stream), linger=LINGER)
        await data.close()


def run(
    config: ClientConfig,
    port: int,
    names: Sequence[str],
    local_host: str,
    ask: Callable[[str], str] = getpass.getpass,
    lock: LockRequest | None = None,
    index: bool | None = None,
    http: Http = Http.AUTO,
    check_path: str | None = None,
) -> int:
    out = lambda line: print(line, file=sys.stderr)  # noqa: E731
    stopping = Stopping(lambda sig, again: out(closing(sig, again)))
    client = Client(
        config, port, names, local_host, ask, out=out, lock=lock, index=index, stopping=stopping, http=http,
        check_path=check_path,
    )  # fmt: skip
    try:
        return asyncio.run(client.run())
    except KeyboardInterrupt:
        # ctrl+c at the password prompt, before the signals are handled.
        out("interrupted")
        return INTERRUPTED

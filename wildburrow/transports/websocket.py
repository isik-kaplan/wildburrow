import asyncio
import contextlib
import logging
import secrets
import weakref
from dataclasses import dataclass
from http import HTTPStatus
from typing import Any, ClassVar

import asyncssh
from websockets.asyncio.server import Server, ServerConnection, serve
from websockets.exceptions import ConnectionClosed
from websockets.http11 import Request, Response

from wildburrow import protocol
from wildburrow.core.context import ServerContext
from wildburrow.core.errors import BindRejected, TunnelUnavailable
from wildburrow.core.indexing import Indexing
from wildburrow.core.locks import Lock
from wildburrow.core.names import Name
from wildburrow.core.sessions import Session, same
from wildburrow.core.types import (
    Credential,
    Identity,
    PasswordCredential,
    Peer,
    SignedChallengeCredential,
    StreamReader,
    StreamWriter,
    TokenCredential,
)
from wildburrow.mux import Mux

log = logging.getLogger(__name__)
# Each command a session may send, and the type of the answer it gets.
ANSWERS = {
    "names": "names", protocol.SESSIONS: protocol.SESSIONS, "kick": "kicked", "logins": "logins", "link": "linked",
    "end-login": "ended-login", protocol.DENY: "denied", protocol.USERS: "users", "invite": "invited",
    "set-admin": "admin-set", "remove-user": "removed-user", protocol.TOKENS: protocol.TOKENS, "register": "registered",
}  # fmt: skip
# What a client from 0.5.0 says of itself in its hello.
CLIENT_FIELDS = ("version", "platform")
NEVER_INDEXED = "this server keeps every tunnel out of search engines, so it stays unindexed"

# A close reason has to fit a control frame.
MAX_REASON = 100
NONCE_BYTES = 32
STREAM_ID_BYTES = 24


def older_client(known: str | None, needed: str) -> str:
    told = f"wildburrow {known}" if known is not None else "an older wildburrow"
    return (
        f"note: this client runs {told} and the server {protocol.VERSION}; "
        f"upgrade the client to {needed} or later for everything the server offers"
    )


class Joined(Exception):
    """The connection set up an invite's login instead of logging in, and is done."""


@dataclass(frozen=True, slots=True)
class WebSocketSettings:
    host: str = "127.0.0.1"
    port: int = 0
    login_timeout: int = 30
    open_timeout: int = 10
    max_message_bytes: int = 1 << 20


class ProtocolError(Exception):
    pass


def _names(message: dict[str, Any]) -> list[str]:
    # A 0.1 client binds one name per message.
    if "name" in message:
        return [str(message["name"])]
    names = message["names"]
    if not isinstance(names, list) or not names:
        raise ValueError("names must be a list of names")
    return [str(name) for name in names]


def close_reason(exc: Exception) -> str:
    return str(exc)[:MAX_REASON] or type(exc).__name__


class _Root:
    def __init__(self, address: tuple[str, int], peers: dict[tuple[str, int], Peer]) -> None:
        self._address = address
        self._peers = peers

    async def open_stream(self, peer: Peer) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        try:
            reader, writer = await asyncio.open_connection(*self._address)
        except OSError as exc:
            raise TunnelUnavailable(str(exc)) from exc
        # By the whole address, not the port alone, which a connection from elsewhere could share. An IPv4 address is
        # a pair already, so taking three is the same there.
        self._peers[writer.get_extra_info("sockname")[:2]] = peer  # pragma: no mutate
        return reader, writer


class _Outbox:
    def __init__(self, connection: ServerConnection) -> None:
        self._queue: asyncio.Queue[str | None] = asyncio.Queue()
        self._task = asyncio.create_task(self._run(connection))

    def put(self, kind: str, **fields: object) -> None:
        self._queue.put_nowait(protocol.encode(kind, **fields))

    async def _run(self, connection: ServerConnection) -> None:
        with contextlib.suppress(ConnectionClosed):
            while (message := await self._queue.get()) is not None:
                await connection.send(message)

    async def flush_and_stop(self) -> None:
        self._queue.put_nowait(None)
        await self._task


class WebSocketTunnel:
    def __init__(self, transport: WebSocketTransport, outbox: _Outbox, session: Session, mux: Mux) -> None:
        self.identity = session.identity
        self.session: Session | None = session
        self.lock: Lock | None = None
        self.index: bool | None = None
        # Whether its client found its app speaks HTTP/2, which the edge then speaks to it.
        self.http2 = False
        # Whether its client asked for its streams over the control connection, which an older one doesn't.
        self.multiplexed = False
        self.records: list[int] = []
        self._transport = transport
        self._outbox = outbox
        self._mux = mux

    async def open_stream(self, peer: Peer) -> tuple[StreamReader, StreamWriter]:
        if self.multiplexed:
            stream = await self._mux.open(self._transport.settings.open_timeout)
            return stream, stream
        stream_id = secrets.token_urlsafe(STREAM_ID_BYTES)
        waiter: asyncio.Future[ServerConnection] = asyncio.get_running_loop().create_future()
        self._transport.pending[stream_id] = waiter
        self._outbox.put("open", id=stream_id, peer=peer.host)
        try:
            async with asyncio.timeout(self._transport.settings.open_timeout):
                ws = await waiter
        except TimeoutError:
            raise TunnelUnavailable("the client did not open a stream in time") from None
        finally:
            del self._transport.pending[stream_id]
        stream = protocol.WebSocketStream(ws)
        return stream, stream


class WebSocketTransport:
    Settings = WebSocketSettings
    methods: ClassVar[dict[str, type]] = {
        "key": SignedChallengeCredential,
        "password": PasswordCredential,
        "token": TokenCredential,
    }

    def __init__(self, settings: WebSocketSettings) -> None:
        self.settings = settings
        self.pending: dict[str, asyncio.Future[ServerConnection]] = {}
        # Visitors the edge sent here, by where their connection comes from, until it's routed.
        self._peers: dict[tuple[str, int], Peer] = {}
        # Each routed connection's visitor, kept only as long as the connection.
        self._routed: weakref.WeakKeyDictionary[ServerConnection, Peer] = weakref.WeakKeyDictionary()
        self._server: Server | None = None
        self._ending: set[asyncio.Task[None]] = set()

    def published(self) -> dict[str, int]:
        return {}

    async def start(self, ctx: ServerContext) -> None:
        self._ctx = ctx
        self._server = await serve(
            self._handle,
            self.settings.host,
            self.settings.port,
            process_request=self._route,
            max_size=self.settings.max_message_bytes,
            server_header=None,
        )
        ctx.root = _Root(self._server.sockets[0].getsockname()[:2], self._peers)

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    def _route(self, connection: ServerConnection, request: Request) -> Response | None:
        # Every request is routed, answered or not, so none leaves its visitor behind.
        address = connection.remote_address[:2]
        self._routed[connection] = self._peers.pop(address, None) or Peer(*address)
        if request.path == protocol.CONNECT_PATH or request.path.startswith(protocol.DATA_PATH):
            return None
        return connection.respond(HTTPStatus.NOT_FOUND, "not found\n")

    async def _handle(self, connection: ServerConnection) -> None:
        peer = self._routed[connection]
        path = connection.request.path  # type: ignore[union-attr]
        if path == protocol.CONNECT_PATH:
            await self._control(connection, peer)
            return
        waiter = self.pending.get(path.removeprefix(protocol.DATA_PATH))
        if waiter is None or waiter.done():
            await connection.close(protocol.CLOSE_UNKNOWN_STREAM, "unknown stream")
            return
        waiter.set_result(connection)
        await connection.wait_closed()

    async def _control(self, connection: ServerConnection, peer: Peer) -> None:
        try:
            async with asyncio.timeout(self.settings.login_timeout):
                identity, client = await self._login(connection, peer)
        except ConnectionClosed:
            return
        except Joined:
            await connection.close()
            return
        except (ProtocolError, ValueError, KeyError, TimeoutError) as exc:
            await connection.close(protocol.CLOSE_PROTOCOL_ERROR, close_reason(exc))
            return
        if identity is None:
            log.info("websocket login failed from %s", peer.host)
            await connection.close(protocol.CLOSE_AUTH_FAILED, "authentication failed")
            return
        outbox = _Outbox(connection)
        features = list(protocol.SINCE)
        outbox.put("welcome", identity=identity.name, features=features, name=self._ctx.name, version=protocol.VERSION)
        if (needed := protocol.lacking(client.get("version"))) is not None:
            # Every client prints a status, so one too old to know of this still shows it.
            outbox.put("status", message=older_client(client.get("version"), needed))
        session = self._ctx.open_session(
            identity, "websocket", peer, lambda reason: self._end(connection, reason), client
        )
        mux = Mux(connection.send)
        tunnel = WebSocketTunnel(self, outbox, session, mux)
        bound: list[Name] = []
        try:
            async for raw in connection:
                if isinstance(raw, bytes) and tunnel.multiplexed:
                    mux.feed(raw)
                    continue
                message = protocol.decode(raw)
                if message["type"] == "bind":
                    await self._bind(outbox, tunnel, message, bound)
                elif message["type"] in ANSWERS:
                    command = self._ctx.record.command(session, message["type"], message)
                    answer = await self._answer(session, message, command)
                    outbox.put(ANSWERS[message["type"]], **answer)
                    self._ctx.record.answered(command, recorded(answer))
                elif message["type"] == protocol.APP:
                    tunnel.http2 = bool(message[protocol.HTTP2])
                elif message["type"] == "open-failed":
                    waiter = self.pending.get(str(message["id"]))
                    if waiter is not None and not waiter.done():
                        waiter.set_exception(TunnelUnavailable("the client could not reach its local port"))
        except ConnectionClosed:
            pass
        except (ValueError, KeyError) as exc:
            await outbox.flush_and_stop()
            await connection.close(protocol.CLOSE_PROTOCOL_ERROR, close_reason(exc))
        finally:
            mux.end("the client went away")
            self._ctx.close_session(session)
            self._ctx.release(tunnel, bound)
            self._ctx.unlock(tunnel)
            await outbox.flush_and_stop()

    async def _answer(self, session: Session, message: dict[str, Any], command: int | None) -> dict[str, Any]:
        """What `session` is told in answer to one of its commands, recorded as `command`."""
        identity = session.identity
        match message["type"]:
            case "names":
                held = self._ctx.registry.holders().items()
                return {
                    "names": [{"name": str(name), "yours": same(holder.identity, identity)} for name, holder in held]
                }
            case protocol.SESSIONS:
                return {"sessions": self._ctx.listing(session), "reach": self._ctx.reach(session)}
            case "kick":
                return self._ctx.kick(session, message, command)
            case "logins":
                return {"tunnels": self._ctx.logins(identity)}
            case "link":
                return self._ctx.mint(identity, message, command)
            case "end-login":
                return self._ctx.end_login(identity, str(message["who"]))
            case protocol.USERS:
                return await self._ctx.user_listing(session)
            case "invite":
                return await self._ctx.invite(session, message, command)
            case "set-admin":
                return await self._ctx.set_admin(session, message, command)
            case "remove-user":
                return await self._ctx.remove_user(session, message, command)
            case protocol.TOKENS:
                return await self._ctx.token_listing(session)
            case "register":
                return self._ctx.register(session, message)
            case _:
                tokens = [str(token) for token in message.get("tokens", [])]
                return self._ctx.deny(session, tokens, command, [str(name) for name in message.get("names", [])])

    def _end(self, connection: ServerConnection, reason: str) -> None:
        task = asyncio.create_task(connection.close(protocol.CLOSE_ENDED, reason[:MAX_REASON]))
        # Only keeps the task from being collected before the close goes out.
        self._ending.add(task)  # pragma: no mutate
        task.add_done_callback(self._ending.discard)  # pragma: no mutate

    async def _bind(self, outbox: _Outbox, tunnel: WebSocketTunnel, message: dict[str, Any], bound: list[Name]) -> None:
        raws = _names(message)
        minted = None
        if protocol.MUX in message:
            tunnel.multiplexed = bool(message[protocol.MUX])
        if protocol.INDEX in message:
            tunnel.index = bool(message[protocol.INDEX])
            if tunnel.index and self._ctx.indexing is Indexing.NEVER:
                outbox.put("status", message=NEVER_INDEXED)
        try:
            if "lock" in message:
                changed = lambda state: outbox.put("lock-state", state=state)  # noqa: E731
                minted = self._ctx.lock(tunnel, raws, message["lock"], changed)
            names = await self._ctx.bind_all(raws, tunnel, lambda text: outbox.put("status", message=text))
        except BindRejected as exc:
            if minted is not None:
                self._ctx.unlock(tunnel)
                tunnel.lock = None
            outbox.put("rejected", names=raws, reason=str(exc))
            return
        for name in names:
            bound.append(name)
            log.info("%s bound %s over websocket", tunnel.identity.name, name)
            outbox.put("bound", name=str(name), url=self._ctx.url(name))
        if minted is not None:
            assert tunnel.lock is not None  # noqa: S101
            log.info("%s locked %s", tunnel.identity.name, ", ".join(map(str, names)))
            outbox.put("locked", links=minted, state=tunnel.lock.state())

    async def _login(self, connection: ServerConnection, peer: Peer) -> tuple[Identity | None, dict[str, Any]]:
        """Who the hello logs in as, and what the client says of itself in it."""
        hello = protocol.decode(await connection.recv())
        if hello["type"] == protocol.JOIN:
            await connection.send(protocol.encode("joined", **await self._ctx.join(hello, protocol.WEBSOCKET, peer)))
            raise Joined
        if hello["type"] != "hello":
            raise ProtocolError("expected hello")
        credential: Credential
        match hello["method"]:
            case "password":
                credential = PasswordCredential(str(hello["username"]), str(hello["password"]))
            case "token":
                credential = TokenCredential(str(hello["token"]))
            case "key":
                credential = await self._challenge(connection, str(hello["public_key"]))
            case method:
                raise ProtocolError(f"unknown method {method!r}")
        client = {key: str(hello[key]) for key in CLIENT_FIELDS if key in hello}
        return await self._ctx.authenticate(protocol.WEBSOCKET, credential, peer), client

    async def _challenge(self, connection: ServerConnection, key: str) -> SignedChallengeCredential:
        try:
            public_key = asyncssh.import_public_key(key).public_data
        except asyncssh.KeyImportError, ValueError:
            raise ProtocolError("unreadable public key") from None
        # token_urlsafe(None) would ask for the default of 32 bytes, so that mutant is the same program.
        nonce = secrets.token_urlsafe(NONCE_BYTES)  # pragma: no mutate
        message = protocol.challenge_message(self._ctx.domain, nonce)
        await connection.send(
            protocol.encode("challenge", message=message.decode(), namespace=protocol.SIGNATURE_NAMESPACE)
        )
        answer = protocol.decode(await connection.recv())
        if answer["type"] != "signature":
            raise ProtocolError("expected signature")
        return SignedChallengeCredential(public_key, message, str(answer["signature"]))


def recorded(answer: dict[str, Any]) -> dict[str, Any]:
    """`answer` as the record keeps it: a link's URL cut down to where it lands, and no invite's code, so the record
    can't open the one or use the other."""
    if "code" in answer:
        return {key: value for key, value in answer.items() if key != "code"}
    if "url" in answer:
        head, sep, _ = str(answer["url"]).partition("/link/")
        return {**answer, "url": head + sep}
    return answer

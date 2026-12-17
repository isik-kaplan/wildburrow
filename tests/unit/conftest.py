import io
import ipaddress
import os
import signal
import socket
from collections.abc import Iterator
from contextlib import ExitStack
from pathlib import Path

import pytest
from isik.cli.testing import questionary_io
from prompt_toolkit.data_structures import Size
from prompt_toolkit.input import PipeInput, create_pipe_input
from prompt_toolkit.output.plain_text import PlainTextOutput

from wildburrow.auth.base import Authenticator
from wildburrow.cli import ask
from wildburrow.client import discovery
from wildburrow.core.context import ServerContext


@pytest.fixture
def ctx(tmp_path: Path) -> ServerContext:
    return ServerContext("example.com", 5, tmp_path, Authenticator([]))


ENTER = "\r"
DOWN = "\x1b[B"
CTRL_C = "\x03"


class _Screen(PlainTextOutput):
    """Wide enough that no prompt wraps."""

    def get_size(self) -> Size:
        return Size(rows=40, columns=1000)


class Typist:
    """Types into the interactive prompts as if into a terminal, and reads back what they showed."""

    def __init__(self, stack: ExitStack) -> None:
        self.stack = stack
        self.screen = io.StringIO()

    def __call__(self, *keys: str) -> None:
        """Types `keys` into a new session that then ends, so a prompt asking for more fails rather than waits."""
        keyboard: PipeInput = self.stack.enter_context(create_pipe_input())
        keyboard.send_text("".join(keys))
        keyboard.close()
        screen = _Screen(self.screen)
        ask.IO.update(input=keyboard, output=screen)
        self.stack.enter_context(questionary_io(input=keyboard, output=screen))

    def showed(self, *lines: str) -> bool:
        """Whether these appeared, in this order: each prompt is left showing its question and then its answer."""
        text, start = self.screen.getvalue(), 0
        for line in lines:
            start = text.find(line + "\r\n", start)
            if start < 0:
                return False
        return True


@pytest.fixture
def typed(monkeypatch: pytest.MonkeyPatch) -> Iterator[Typist]:
    with ExitStack() as stack:
        monkeypatch.setattr(ask, "IO", {})
        monkeypatch.setattr(ask, "interactive", lambda: True)
        yield Typist(stack)


class StraySignal(Exception):
    """A signal a test sent that the code under test didn't handle."""


@pytest.fixture(autouse=True)
def stray_signals_fail() -> Iterator[None]:
    """A signal nothing handles fails its test rather than ending the run, as SIGTERM and SIGHUP would."""

    def stray(sig: int, frame: object) -> None:
        raise StraySignal(signal.Signals(sig).name)

    before = {sig: signal.signal(sig, stray) for sig in (signal.SIGTERM, signal.SIGHUP)}
    yield
    for sig, handler in before.items():
        signal.signal(sig, handler)


@pytest.fixture(autouse=True)
def questions_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ask, "OFF", set())
    monkeypatch.delenv(ask.NO_INPUT, raising=False)


@pytest.fixture
def no_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ask, "interactive", lambda: False)


@pytest.fixture(autouse=True)
def no_exec(monkeypatch: pytest.MonkeyPatch) -> None:
    """Nothing under test may replace the test process, least of all with sudo where it needs no password."""

    def execvp(file: str, args: list[str]) -> None:
        pytest.fail(f"tried to exec {args}")

    monkeypatch.setattr(os, "execvp", execvp)


@pytest.fixture(autouse=True)
def no_lookups(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test looks up a real host. A code change that would reach one fails its test: under mutation testing on
    macOS, a lookup in the forked test process aborts Python outright, with a crash report each time."""
    real = socket.getaddrinfo

    def getaddrinfo(host: str | bytes | None, *args: object, **kwargs: object) -> object:
        name = host.decode() if isinstance(host, bytes) else host
        if name not in (None, "", "localhost"):
            try:
                ipaddress.ip_address(name)
            except ValueError:
                raise socket.gaierror(socket.EAI_NONAME, f"tests may not look up {name!r}") from None
        return real(host, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)


class LoginServer:
    """What the server `wildburrow login` asks publishes: nothing at first, as an older server."""

    def __init__(self) -> None:
        self.published: discovery.Published | None = None
        self.asked: list[str] = []

    def fetch(self, base: str, known: object) -> discovery.Published | None:
        self.asked.append(base)
        return self.published


@pytest.fixture(autouse=True)
def login_server(monkeypatch: pytest.MonkeyPatch) -> LoginServer:
    server = LoginServer()
    monkeypatch.setattr(discovery, "fetch", server.fetch)
    return server

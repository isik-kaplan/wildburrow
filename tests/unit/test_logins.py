import json
import re
from pathlib import Path

import click
import pytest

from tests.unit import test_cli_locks as locks
from tests.unit.conftest import DOWN, ENTER, Typist
from wildburrow import cli, protocol
from wildburrow.cli import client, logins, saved
from wildburrow.client import discovery
from wildburrow.client.config import ClientConfig, Saved, config_path, load, read_toml, save

# The config file and home are a temporary folder's, never the real ones.
home = locks.home
quiet_env = locks.quiet_env
connected = locks.connected
logged_in = locks.logged_in
WEBSOCKET = ["--transport", "websocket", "--auth", "key"]
DOCUMENT = {
    "version": protocol.VERSION,
    "transports": {"ssh": {"auth": ["key", "password"], "port": 2222}, "websocket": {"auth": ["key", "token"]}},
    "defaults": {"transport": "websocket", "auth": "key"},
}


@pytest.fixture(autouse=True)
def no_client_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    for entry in saved.SAVED.values():
        monkeypatch.delenv(entry.env_name, raising=False)
    monkeypatch.delenv(saved.LOGIN_ENV, raising=False)


def stored() -> Saved:
    return load(config_path(), print)


def two_logins() -> None:
    save(config_path(), Saved("a", {}, {"a": {"server": "a.example.com"}, "b": {"server": "b.example.com"}}))


def test_logins_are_named_for_their_server_and_the_first_is_the_default(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["login", "a.example.com", *WEBSOCKET]) == 0
    assert cli.main(["login", "b.example.com", *WEBSOCKET]) == 0
    out = capsys.readouterr().out
    assert f"saved login a for a.example.com in {config_path()}, the default\n" in out
    assert f"saved login b for b.example.com in {config_path()}; `wildburrow logins default b` makes it" in out
    assert cli.main(["logins"]) == 0
    assert capsys.readouterr().out == (
        "NAME         SERVER         TRANSPORT  AUTH\n"
        "a (default)  a.example.com  websocket  key\n"
        "b            b.example.com  websocket  key\n"
    )


def test_no_logins_says_how_to_save_one(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["logins"]) == 0
    assert capsys.readouterr().out == "no saved logins: `wildburrow login SERVER` saves one\n"


def test_logging_in_again_keeps_the_logins_name(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["login", "w.example.com", "--login", "work", *WEBSOCKET]) == 0
    assert cli.main(["login", "w.example.com", "--transport", "ssh", "--auth", "key", "--default"]) == 0
    assert list(stored().logins) == ["work"]
    assert stored().config("work").transport == "ssh"


def test_default_makes_a_new_login_the_default() -> None:
    two_logins()
    assert cli.main(["login", "c.example.com", *WEBSOCKET, "--default"]) == 0
    assert stored().default == "c"


def test_a_name_another_server_has_is_refused_without_a_terminal(
    capsys: pytest.CaptureFixture[str], no_terminal: None
) -> None:
    assert cli.main(["login", "tunnel.a.com", *WEBSOCKET]) == 0
    assert cli.main(["login", "tunnel.b.com", *WEBSOCKET]) == 2
    assert capsys.readouterr().err.endswith(
        "tunnel is already the login for tunnel.a.com: pass --login NAME to name this one\n"
    )


def test_a_name_another_server_has_is_asked_for_in_a_terminal(
    typed: Typist, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["login", "tunnel.a.com", *WEBSOCKET]) == 0
    typed("Bad", ENTER, "\b" * 3, "other", ENTER)
    assert cli.main(["login", "tunnel.b.com", *WEBSOCKET]) == 0
    assert stored().named("tunnel.b.com") == "other"
    assert "tunnel is already the login for tunnel.a.com\n" in capsys.readouterr().out
    assert typed.showed("? Name for this login other")


def test_a_login_asked_for_starts_from_the_one_it_names(typed: Typist) -> None:
    save(config_path(), Saved("a", {}, {"a": {"server": "a.example.com"}, "b": {"server": "b.example.com"}}))
    typed(ENTER, ENTER, ENTER, ENTER, ENTER)
    assert cli.main(["login", "--login", "b"]) == 0
    assert typed.showed("? Server b.example.com")
    typed("\b" * 13, "new.example.com", ENTER, ENTER, ENTER, ENTER, ENTER)
    assert cli.main(["login", "--login", "fresh"]) == 0
    assert stored().config("fresh").server == "new.example.com"


@pytest.mark.parametrize(("answer", "problem"), [("Bad", "lowercase letters, digits and dashes"), ("a", "taken"),
                                                  ("fine", None)])  # fmt: skip
def test_an_asked_name_has_to_be_free_and_a_name(answer: str, problem: str | None) -> None:
    assert client._free(Saved(logins={"a": {}}))(answer) == problem


@pytest.mark.parametrize("name", ["Work", "my_server", "-a"])
def test_a_login_name_has_to_be_a_name(name: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["login", "w.example.com", "--login", name, *WEBSOCKET]) == 2
    assert f"a login's name is lowercase letters, digits and dashes, like work; got {name!r}" in capsys.readouterr().err


def test_the_default_changes_by_name(capsys: pytest.CaptureFixture[str]) -> None:
    two_logins()
    assert cli.main(["logins", "default", "b"]) == 0
    assert capsys.readouterr().out == f"b is the default login, in {config_path()}\n"
    assert stored().default == "b"
    assert cli.main(["logins", "default", "c"]) == 2
    assert capsys.readouterr().err == "no saved login is called c; saved: a, b (`wildburrow logins` lists them)\n"


def test_a_rename_keeps_the_default_and_the_order(capsys: pytest.CaptureFixture[str]) -> None:
    two_logins()
    assert cli.main(["logins", "rename", "a", "first"]) == 0
    assert capsys.readouterr().out == f"renamed a to first in {config_path()}\n"
    assert (stored().default, list(stored().logins)) == ("first", ["first", "b"])
    assert cli.main(["logins", "rename", "b", "second"]) == 0
    assert stored().default == "first"


@pytest.mark.parametrize(
    ("args", "error"),
    [
        (["a", "b"], "b is already the login for b.example.com"),
        (["a", "B"], "a login's name is lowercase letters, digits and dashes, like work; got 'B'"),
        (["c", "d"], "no saved login is called c; saved: a, b (`wildburrow logins` lists them)"),
    ],
)
def test_a_rename_it_cant_make_is_refused(args: list[str], error: str, capsys: pytest.CaptureFixture[str]) -> None:
    two_logins()
    assert cli.main(["logins", "rename", *args]) == 2
    assert capsys.readouterr().err == f"{error}\n"
    assert list(stored().logins) == ["a", "b"]


def test_logout_forgets_a_login_by_name(capsys: pytest.CaptureFixture[str], no_terminal: None) -> None:
    two_logins()
    assert cli.main(["logout", "b"]) == 0
    assert capsys.readouterr().out == "forgot b (b.example.com)\n"
    assert (stored().default, list(stored().logins)) == ("a", ["a"])


def test_logout_of_the_default_makes_the_one_left_the_default(
    capsys: pytest.CaptureFixture[str], no_terminal: None
) -> None:
    two_logins()
    assert cli.main(["logout", "--login", "a"]) == 0
    assert capsys.readouterr().out == "b is the default now\nforgot a (a.example.com)\n"
    assert stored().default == "b"


def test_logout_of_the_default_asks_which_is_next(typed: Typist) -> None:
    save(config_path(), Saved("a", {}, {name: {"server": f"{name}.example.com"} for name in "abc"}))
    typed("y", DOWN, ENTER)
    assert cli.main(["logout"]) == 0
    assert stored().default == "c"
    assert typed.showed("? Which login is the default now? c")


def test_logout_of_the_default_without_a_terminal_wants_another_default_first(
    capsys: pytest.CaptureFixture[str], no_terminal: None
) -> None:
    save(config_path(), Saved("a", {}, {name: {"server": f"{name}.example.com"} for name in "abc"}))
    assert cli.main(["logout"]) == 2
    assert capsys.readouterr().err == (
        "that's the default login: make another the default first (`wildburrow logins default NAME`)\n"
    )
    assert list(stored().logins) == ["a", "b", "c"]


def test_logout_all_forgets_every_login_and_keeps_the_settings(
    capsys: pytest.CaptureFixture[str], no_terminal: None
) -> None:
    save(config_path(), Saved("a", {"http": "1"}, {"a": {"server": "a.example.com"}, "b": {"server": "b.example.com"}}))
    assert cli.main(["logout", "--all"]) == 0
    assert capsys.readouterr().out == "forgot a (a.example.com), b (b.example.com)\n"
    assert read_toml(config_path()) == {"format": 2, "settings": {"http": "1"}}
    assert cli.main(["logout", "--all"]) == 0
    assert capsys.readouterr().out == "not logged in\n"


def test_a_config_file_given_is_read_and_saved_instead(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    other = tmp_path / "team" / "wildburrow.toml"
    assert cli.main(["logins", "--config-file", str(other)]) == 2
    assert capsys.readouterr().err == f"--config-file: no file at {other}\n"
    assert cli.main(["login", "t.example.com", *WEBSOCKET, "--config-file", str(other)]) == 0
    assert not config_path().exists()
    assert cli.main(["config", "set", "http", "1", "--config-file", str(other)]) == 0
    capsys.readouterr()
    assert cli.main(["logins", "--config-file", str(other)]) == 0
    assert "t (default)  t.example.com" in capsys.readouterr().out
    assert read_toml(other)["settings"] == {"http": "1"}


def test_a_login_is_picked_by_option_or_variable(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    two_logins()

    def server(*args: str) -> str:
        assert cli.main(["config", *args]) == 0
        return re.search(r"^server +(\S+)", capsys.readouterr().out, re.M).group(1)  # type: ignore[union-attr]

    assert server() == "a.example.com"
    monkeypatch.setenv(saved.LOGIN_ENV, "b")
    assert server() == "b.example.com"
    assert server("--login", "a") == "a.example.com"
    monkeypatch.setenv(saved.LOGIN_ENV, "nope")
    assert cli.main(["config"]) == 2


def test_how_to_reach_a_server_is_saved_with_a_login(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["config", "set", "transport", "websocket"]) == 2
    assert capsys.readouterr().err == (
        "transport is saved with a login, and none is saved: run `wildburrow login` first\n"
    )
    two_logins()
    assert cli.main(["config", "set", "transport", "websocket", "--login", "b"]) == 0
    assert cli.main(["config", "set", "local_host", "127.0.0.2", "--login", "b"]) == 0
    assert stored().logins["b"] == {"server": "b.example.com", "transport": "websocket", "local_host": "127.0.0.2"}
    capsys.readouterr()
    assert cli.main(["config", "unset", "local_host", "--login", "b"]) == 0
    assert cli.main(["config", "unset", "local_host", "--login", "b"]) == 0
    assert capsys.readouterr().out == "forgot local_host for login b\nlocal_host isn't saved for login b\n"


def test_a_logins_server_cant_be_unset(capsys: pytest.CaptureFixture[str]) -> None:
    two_logins()
    assert cli.main(["config", "unset", "server"]) == 2
    assert capsys.readouterr().err == "a login is its server: `wildburrow logout` forgets the login\n"


def test_a_setting_read_before_any_option_takes_a_broken_file_as_nothing_saved() -> None:
    config_path().parent.mkdir(parents=True)
    config_path().write_text("format = 9\n")
    assert saved.setting("local_host") == "localhost"


def test_a_broken_file_fails_a_command_that_reads_it(capsys: pytest.CaptureFixture[str]) -> None:
    config_path().parent.mkdir(parents=True)
    config_path().write_text("format = 9\n")
    assert cli.main(["logins"]) == 2
    assert "was written by a newer wildburrow (format 9; this one reads 2): upgrade it" in capsys.readouterr().err


@pytest.fixture
def published(monkeypatch: pytest.MonkeyPatch) -> dict[str, object]:
    answers: dict[str, object] = {}

    def read(base: str) -> bytes | None:
        found = answers.get(base, DOCUMENT)
        return found if found is None or isinstance(found, bytes) else json.dumps(found).encode()

    monkeypatch.setattr(discovery, "read", read)
    return answers


def test_info_says_what_the_server_runs(published: dict[str, object], capsys: pytest.CaptureFixture[str]) -> None:
    two_logins()
    assert cli.main(["info", "--login", "b"]) == 0
    assert capsys.readouterr().out == (
        "server     b.example.com\n"
        f"version    {protocol.VERSION} (this client: {protocol.VERSION})\n"
        "logins     ssh on port 2222: key, password; websocket: key, token\n"
        "suggested  websocket with key\n"
    )
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize(
    ("version", "note"),
    [
        ("0.10.0", "the server is behind this client: upgrade it to 0.11.0 or later for everything this client offers"),
        ("99.0.0", "this client is behind the server: upgrade it to 99.0.0"),
    ],
)
def test_info_says_which_side_is_behind(
    version: str, note: str, published: dict[str, object], capsys: pytest.CaptureFixture[str]
) -> None:
    two_logins()
    published["https://a.example.com"] = {**DOCUMENT, "version": version}
    assert cli.main(["info"]) == 0
    assert capsys.readouterr().err == f"note: {note}\n"


@pytest.mark.parametrize(
    ("answer", "error"),
    [
        (None, "a.example.com doesn't say what it runs: it's before 0.2.0, unreachable, or not wildburrow"),
        (b"not json", "a.example.com doesn't say what it runs: it's before 0.2.0, unreachable, or not wildburrow"),
        ([1, 2], "a.example.com doesn't say what it runs: it's before 0.2.0, unreachable, or not wildburrow"),
        ({"version": "1", "transports": [1]}, "a.example.com says what it runs in a form this client can't read"),
        ({"version": "1", "transports": {"x": 1}}, "a.example.com says what it runs in a form this client can't read"),
    ],
)
def test_info_says_when_the_server_doesnt_tell(
    answer: object, error: str, published: dict[str, object], capsys: pytest.CaptureFixture[str]
) -> None:
    two_logins()
    published["https://a.example.com"] = answer
    assert cli.main(["info"]) == 1
    assert capsys.readouterr().err == f"{error}\n"


def test_info_reads_a_document_without_its_optional_parts(
    published: dict[str, object], capsys: pytest.CaptureFixture[str]
) -> None:
    two_logins()
    published["https://a.example.com"] = {}
    assert cli.main(["info"]) == 0
    assert capsys.readouterr().out.splitlines()[1:] == [
        f"version    unknown (this client: {protocol.VERSION})",
        "logins     -",
        "suggested  None with None",
    ]
    published["https://a.example.com"] = {"transports": {"websocket": {}}}
    assert cli.main(["info"]) == 0
    assert capsys.readouterr().out.splitlines()[2:] == [
        "logins     websocket:",
        "suggested  None with None",
    ]


def test_logins_check_asks_every_server(published: dict[str, object], capsys: pytest.CaptureFixture[str]) -> None:
    two_logins()
    save(config_path(), Saved("a", {}, {name: {"server": f"{name}.example.com"} for name in "abc"}))
    published["https://a.example.com"] = {**DOCUMENT, "version": "99.0.0"}
    published["https://b.example.com"] = None
    published["https://c.example.com"] = {}
    assert cli.main(["logins", "--check"]) == 0
    captured = capsys.readouterr()
    assert captured.out == (
        "NAME         SERVER         TRANSPORT  AUTH  VERSION\n"
        "a (default)  a.example.com  ssh        key   99.0.0\n"
        "b            b.example.com  ssh        key   unknown\n"
        "c            c.example.com  ssh        key   unknown\n"
    )
    assert captured.err == (
        "a: this client is behind the server: upgrade it to 99.0.0\n"
        "c: the server is behind this client: upgrade it to 0.11.0 or later for everything this client offers\n"
    )


def test_a_url_is_asked_instead_of_the_server(published: dict[str, object]) -> None:
    save(config_path(), Saved("a", {}, {"a": {"server": "a.example.com", "url": "http://127.0.0.1:8080"}}))
    published["http://127.0.0.1:8080"] = {**DOCUMENT, "version": "7.7.7"}
    assert logins.published(stored().config("a")) == {**DOCUMENT, "version": "7.7.7"}
    assert logins.published(ClientConfig("b.example.com")) == DOCUMENT


def test_an_old_file_is_converted_by_the_first_command_and_said_on_stderr(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config_path().parent.mkdir(parents=True)
    config_path().write_text('server = "tunnel.example.com"\n')
    other = tmp_path / "other.toml"
    other.write_text('server = "box.example.com"\n')
    assert cli.main(["logins"]) == 0
    captured = capsys.readouterr()
    assert captured.err.startswith("your saved login for tunnel.example.com is now named tunnel,")
    assert captured.out.startswith("NAME")
    assert cli.main(["logins", "--config-file", str(other)]) == 0
    captured = capsys.readouterr()
    assert captured.err.startswith("your saved login for box.example.com is now named box,")
    assert "box (default)" in captured.out


def test_an_unknown_login_with_none_saved_says_none(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["config", "--login", "x"]) == 2
    assert capsys.readouterr().err == "no saved login is called x; saved: none (`wildburrow logins` lists them)\n"


def test_a_saved_switch_is_listed_as_text(capsys: pytest.CaptureFixture[str]) -> None:
    two_logins()
    assert cli.main(["config", "set", "reconnect", "off"]) == 0
    capsys.readouterr()
    assert cli.main(["config"]) == 0
    assert re.search(r"^reconnect +false +settings$", capsys.readouterr().out, re.M)


def test_how_to_reach_a_server_is_unset_from_the_login(capsys: pytest.CaptureFixture[str]) -> None:
    save(config_path(), Saved("a", {}, {"a": {"server": "a.example.com", "transport": "websocket"}}))
    assert cli.main(["config", "unset", "transport"]) == 0
    assert capsys.readouterr().out == "forgot transport for login a\n"


def test_a_logins_own_setting_reaches_its_tunnel(connected: locks.Connected) -> None:
    by_token = {"transport": "websocket", "auth": "token", "token": "t"}
    save(config_path(), Saved("a", {}, {name: {"server": f"{name}.example.com", **by_token} for name in "ab"}))
    assert cli.main(["config", "set", "local_host", "127.0.0.9", "--login", "b"]) == 0
    assert locks.run("--login", "b") == 0
    assert connected.calls[-1][3] == "127.0.0.9"
    assert locks.run() == 0
    assert connected.calls[-1][3] == "localhost"


def test_a_new_login_takes_the_shared_settings_and_a_login_again_keeps_its_own() -> None:
    assert cli.main(["config", "set", "retry-max", "60"]) == 0
    assert cli.main(["login", "a.example.com", *WEBSOCKET]) == 0
    assert stored().logins["a"] == {"server": "a.example.com", "transport": "websocket"}
    assert stored().config("a").retry_max == 60
    assert cli.main(["config", "set", "retry-delay", "5", "--login", "a"]) == 0
    assert cli.main(["login", "a.example.com", "--transport", "websocket", "--auth", "token", "--token", "new"]) == 0
    assert stored().logins["a"]["retry_delay"] == 5.0


def test_a_login_asked_for_another_server_takes_nothing_of_the_default(typed: Typist) -> None:
    save(config_path(), Saved("work", {}, {"work": {"server": "w.example.com", "url": "https://edge.w", "token": "s",
                                                    "user": "me"}}))  # fmt: skip
    typed("\b" * 13, "home.example.com", ENTER, ENTER, ENTER, ENTER, ENTER)
    assert cli.main(["login"]) == 0
    assert stored().config("home") == ClientConfig("home.example.com", identity=stored().config("home").identity)


def test_a_server_given_uses_its_own_saved_login() -> None:
    save(config_path(), Saved("a", {}, {"a": {"server": "a.example.com", "token": "A"},
                                        "b": {"server": "b.example.com", "token": "B"}}))  # fmt: skip
    with click.Context(cli.cli):
        assert client.server_config("b.example.com").token == "B"
        assert client.server_config("c.example.com").token == ""


def test_the_variable_names_the_login_login_saves(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(saved.LOGIN_ENV, "work")
    assert cli.main(["login", "tunnel.example.com", *WEBSOCKET]) == 0
    assert list(stored().logins) == ["work"]


def test_a_document_nested_too_deep_is_no_document(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(discovery, "read", lambda base: b"[" * 100_000)
    assert logins.published(ClientConfig("a.example.com")) is None


def test_a_login_asked_for_a_saved_server_starts_from_its_login(typed: Typist) -> None:
    save(config_path(), Saved("work", {}, {"work": {"server": "w.example.com"},
                                           "home": {"server": "h.example.com", "url": "https://edge.h"}}))  # fmt: skip
    typed("\b" * 13, "h.example.com", ENTER, ENTER, ENTER, ENTER, ENTER)
    assert cli.main(["login"]) == 0
    assert stored().config("home").url == "https://edge.h"


def test_the_same_version_is_behind_neither() -> None:
    assert logins.behind(protocol.VERSION) is None


def test_info_spells_out_what_a_terminal_would_act_on(
    published: dict[str, object], capsys: pytest.CaptureFixture[str]
) -> None:
    two_logins()
    published["https://a.example.com"] = {**DOCUMENT, "version": "1.0\x1b]52;c;QQ==\x07"}
    assert cli.main(["info"]) == 0
    assert "1.0\\x1b]52;c;QQ==\\x07 (this client" in capsys.readouterr().out


def test_text_shown_from_a_server_keeps_what_prints_as_it_is() -> None:
    sent = {"a\\b": ["it's \\ fine", 1, None, {"k": "\x1b"}]}
    assert protocol.shown(sent) == {"a\\b": ["it's \\ fine", 1, None, {"k": "\\x1b"}]}

import os
import re
import stat
from pathlib import Path

import pytest

from tests.logins import read_config, write_config
from tests.unit import test_cli_locks as locks
from tests.unit.conftest import ENTER, Typist
from tests.unit.test_cli_locks import Connected, run
from wildburrow import cli
from wildburrow.cli import saved
from wildburrow.client.config import ClientConfig, config_path, read_toml, write_toml

home = locks.home
quiet_env = locks.quiet_env
logged_in = locks.logged_in
connected = locks.connected


@pytest.fixture(autouse=True)
def no_client_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    for entry in saved.SAVED.values():
        monkeypatch.delenv(entry.env_name, raising=False)


def rows(out: str) -> dict[str, tuple[str, str]]:
    found = {}
    for line in out.splitlines()[1:]:
        name, value, source = re.split(r"  +", line.strip())
        found[name] = (value, source)
    return found


def test_config_lists_every_setting_and_where_it_comes_from(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    write_config(config_path(), ClientConfig("s.example.com", token="secret"))
    assert cli.main(["config", "set", "lock_path", "/in"]) == 0
    assert cli.main(["config", "set", "retry_max", "5", "--login", "s"]) == 0
    capsys.readouterr()
    monkeypatch.setenv("WILDBURROW_CLIENT_LOCAL_HOST", "127.0.0.2")
    assert cli.main(["config"]) == 0
    listed = rows(capsys.readouterr().out)
    assert set(listed) == set(saved.SAVED)
    assert listed["server"] == ("s.example.com", "login s")
    assert listed["token"] == ("(set)", "login s")
    assert listed["retry_max"] == ("5.0", "login s")
    assert listed["lock_path"] == ("/in", "settings")
    assert listed["local_host"] == ("127.0.0.2", "WILDBURROW_CLIENT_LOCAL_HOST")
    assert listed["lock_cookie"] == ("the server's", "default")
    assert listed["url"] == ("-", "default")
    assert listed["lock_page"] == ("the server's", "default")
    assert listed["reconnect"] == ("on", "default")


def test_config_lists_defaults_under_headings(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["config"]) == 0
    out = capsys.readouterr().out
    assert re.split(r"  +", out.splitlines()[0]) == ["NAME", "VALUE", "FROM"]
    listed = rows(out)
    assert listed["server"] == ("-", "default")
    assert listed["token"] == ("-", "default")
    assert listed["local_host"] == ("localhost", "default")


def test_config_set_saves_and_unset_forgets(capsys: pytest.CaptureFixture[str]) -> None:
    write_config(config_path(), ClientConfig("s.example.com"))
    assert cli.main(["config", "set", "local-host", "127.0.0.2"]) == 0
    assert capsys.readouterr().out == f"saved local_host in {config_path()}\n"
    assert cli.main(["config", "set", "ssh_port", "2200"]) == 0
    # How to reach the server is the login's alone.
    assert capsys.readouterr().out == f"saved ssh_port for login s in {config_path()}\n"
    assert cli.main(["config", "set", "lock_confirm_links", "no"]) == 0
    saved_now = read_toml(config_path())
    assert saved_now["settings"] == {"local_host": "127.0.0.2", "lock_confirm_links": "no"}
    assert saved_now["logins"]["s"]["ssh_port"] == 2200
    assert read_config(config_path()) == ClientConfig("s.example.com", ssh_port=2200)
    assert cli.main(["config", "unset", "local_host"]) == 0
    assert cli.main(["config", "unset", "local_host"]) == 0
    assert "local_host" not in read_toml(config_path())["settings"]
    assert capsys.readouterr().out.splitlines()[-2:] == ["forgot local_host", "local_host isn't saved"]


def test_unsetting_the_last_setting_removes_the_file() -> None:
    assert cli.main(["config", "set", "local_host", "127.0.0.2"]) == 0
    assert read_config(config_path()) is None
    assert cli.main(["config", "unset", "local_host"]) == 0
    assert not config_path().exists()


@pytest.mark.parametrize(
    ("args", "error"),
    [
        (["set", "colour", "red"], "no client setting is called colour; `wildburrow config` lists them"),
        (["unset", "colour"], "no client setting is called colour; `wildburrow config` lists them"),
        (["set", "ssh_port", "lots"], "ssh_port: expected a whole number, got 'lots'"),
        (["set", "transport", "pigeon"], "transport: expected one of ssh, websocket, got 'pigeon'"),
    ],
)
def test_config_refuses_what_it_cant_save(args: list[str], error: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["config", *args]) == 2
    assert capsys.readouterr().err == f"{error}\n"
    assert not config_path().exists()


def test_an_option_beats_a_variable_beats_what_is_saved(connected: Connected, monkeypatch: pytest.MonkeyPatch) -> None:
    def local_host() -> str:
        return connected.calls.pop()[3]

    assert run() == 0
    assert local_host() == "localhost"
    assert cli.main(["config", "set", "local_host", "127.0.0.2"]) == 0
    assert run() == 0
    assert local_host() == "127.0.0.2"
    monkeypatch.setenv("WILDBURROW_CLIENT_LOCAL_HOST", "127.0.0.3")
    assert run() == 0
    assert local_host() == "127.0.0.3"
    assert run("--local-host", "127.0.0.4") == 0
    assert local_host() == "127.0.0.4"


def test_saved_lock_settings_apply_to_a_locked_tunnel(connected: Connected) -> None:
    assert cli.main(["config", "set", "lock_path", "/in"]) == 0
    assert run("--link") == 0
    assert connected.lock.settings == {"path": "/in"}


def test_a_saved_value_is_what_a_question_starts_from(typed: Typist, connected: Connected) -> None:
    assert cli.main(["config", "set", "local_host", "127.0.0.2"]) == 0
    typed("3000", ENTER, "app", ENTER, ENTER, "y", ENTER)
    assert cli.main(["connect"]) == 0
    assert connected.calls[0][3] == "127.0.0.2"
    assert typed.showed("? Where the local port listens 127.0.0.2")


def test_a_setting_no_option_reaches_is_read_variable_first(monkeypatch: pytest.MonkeyPatch) -> None:
    assert saved.setting("local_host") == "localhost"
    write_toml(config_path(), {"local_host": "127.0.0.3", "link_uses": "lots"})
    assert (saved.setting("local_host"), saved.setting("link_uses")) == ("127.0.0.3", 1)
    monkeypatch.setenv("WILDBURROW_CLIENT_LOCAL_HOST", "127.0.0.2")
    assert saved.setting("local_host") == "127.0.0.2"


def test_a_login_keeps_what_config_saved() -> None:
    assert cli.main(["config", "set", "local_host", "127.0.0.2"]) == 0
    write_config(config_path(), ClientConfig("s.example.com"))
    assert read_toml(config_path())["settings"]["local_host"] == "127.0.0.2"


def test_a_write_stopped_halfway_leaves_the_old_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "config.toml"
    write_toml(path, {"server": "old"})

    def stopped(source: str, target: Path) -> None:
        # Beside the file it replaces, since a rename can't cross file systems.
        assert Path(source).parent == tmp_path
        assert Path(source).name.startswith(".config.toml.")
        raise KeyboardInterrupt

    monkeypatch.setattr(os, "replace", stopped)
    with pytest.raises(KeyboardInterrupt):
        write_toml(path, {"server": "new"})
    assert read_toml(path) == {"server": "old"}
    assert [entry.name for entry in tmp_path.iterdir()] == ["config.toml"]


def test_a_linked_config_is_written_through_the_link(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "dotfiles").mkdir()
    real = tmp_path / "dotfiles" / "config.toml"
    real.write_text('server = "old"\n')
    link = tmp_path / "config.toml"
    link.symlink_to(real)
    swapped: list[Path] = []
    swap = os.replace

    def replace(source: str, target: Path) -> None:
        swapped.append(Path(source).parent)
        swap(source, target)

    monkeypatch.setattr(os, "replace", replace)
    write_toml(link, {"server": "new"})
    assert swapped == [real.parent]
    assert link.is_symlink()
    assert read_toml(real) == {"server": "new"}
    assert stat.S_IMODE(real.stat().st_mode) == 0o600

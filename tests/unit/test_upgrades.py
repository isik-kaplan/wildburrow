import re
import tomllib
from pathlib import Path

import pytest

from wildburrow.client import upgrades
from wildburrow.client.config import ClientConfig, ConfigError, Saved, load, name_for, read_toml, save, write_toml

FLAT = {
    "server": "tunnel.example.com", "ssh_port": 2222, "user": "", "transport": "websocket", "auth": "key",
    "identity": "/k", "token": "", "url": "", "reconnect": True, "retry_delay": 1.0, "retry_max": 10.0,
    "local_host": "127.0.0.2",
}  # fmt: skip
NOTE = (
    "your saved login for tunnel.example.com is now named tunnel, as logins can be saved for several servers; "
    "`wildburrow logins rename tunnel NEW` renames it"
)


def test_a_flat_file_becomes_a_named_default_login_and_shared_settings() -> None:
    assert upgrades.upgrade(FLAT) == (
        {
            "format": 2,
            "default": "tunnel",
            "logins": {"tunnel": {"server": "tunnel.example.com", "transport": "websocket", "identity": "/k",
                                  "retry_max": 10.0}},
            "settings": {"local_host": "127.0.0.2"},
        },
        [NOTE],
    )  # fmt: skip


def test_settings_saved_without_a_login_apply_to_every_login() -> None:
    old = {"retry_max": 5.0, "ssh_port": 2200, "reconnect": True, "http": "1"}
    assert upgrades.upgrade(old) == ({"format": 2, "settings": {"http": "1", "retry_max": 5.0}}, [])


def test_a_flat_file_with_nothing_but_defaults_saves_nothing_more() -> None:
    assert upgrades.upgrade({"reconnect": True}) == ({"format": 2}, [])


def test_a_current_file_is_left_alone() -> None:
    assert upgrades.upgrade({"format": upgrades.FORMAT, "default": "a"}) is None


@pytest.mark.parametrize(
    ("found", "said"),
    [
        (3, "was written by a newer wildburrow (format 3; this one reads 2): upgrade it"),
        ("2", "has a format this wildburrow can't read: '2'"),
        (0, "has a format this wildburrow can't read: 0"),
        (True, "has a format this wildburrow can't read: True"),
    ],
)
def test_a_format_it_cant_read_is_refused(found: object, said: str) -> None:
    with pytest.raises(upgrades.NewerFormat, match=f"^{re.escape(said)}$"):
        upgrades.upgrade({"format": found})


@pytest.mark.parametrize(
    ("server", "name"),
    [
        ("tunnel.example.com", "tunnel"),
        ("https://Work.example.com:8443/", "work"),
        ("http://box:8080", "box"),
        ("my-box", "my-box"),
        ("10.0.0.1", "default"),
        ("under_score.example.com", "default"),
        ("", "default"),
    ],
)
def test_a_login_is_named_for_its_servers_first_label(server: str, name: str) -> None:
    assert name_for(server) == name
    assert upgrades.upgrade({"server": server})[0]["default"] == name  # type: ignore[index]


def test_loading_an_old_file_converts_it_once_and_says_so(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    write_toml(path, FLAT)
    said: list[str] = []
    saved = load(path, said.append)
    assert said == [NOTE]
    assert saved.default == "tunnel"
    assert saved.config("tunnel") == ClientConfig(
        "tunnel.example.com", transport="websocket", identity="/k", retry_max=10.0
    )
    assert read_toml(path)["format"] == 2
    load(path, said.append)
    assert said == [NOTE]


def test_a_missing_file_is_nothing_saved(tmp_path: Path) -> None:
    assert load(tmp_path / "none.toml", print) == Saved()
    assert not (tmp_path / "none.toml").exists()


def test_a_newer_file_is_refused_and_left_as_it_was(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text("format = 9\n")
    with pytest.raises(ConfigError, match=r"config.toml was written by a newer wildburrow \(format 9"):
        load(path, print)
    assert path.read_text() == "format = 9\n"


def test_a_file_that_isnt_toml_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text("server = \n")
    with pytest.raises(ConfigError, match=re.escape("config.toml isn't valid TOML: ")):
        load(path, print)


def test_shared_settings_apply_under_a_logins_own() -> None:
    saved = Saved(
        "a",
        {"retry_max": 5.0, "reconnect": False, "token": "not shared", "http": "1"},
        {"a": {"server": "a.example.com", "retry_max": 7.0, "local_host": "x"}},
    )
    assert saved.config("a") == ClientConfig("a.example.com", reconnect=False, retry_max=7.0)
    assert saved.config(None) == ClientConfig("", reconnect=False, retry_max=5.0)


def test_saving_a_login_keeps_its_own_settings_and_only_what_differs() -> None:
    saved = Saved(settings={"retry_max": 5.0}, logins={"a": {"server": "old", "local_host": "x", "auth": "token"}})
    saved.save_login("a", ClientConfig("a.example.com", transport="websocket", retry_max=5.0))
    assert saved.logins["a"] == {"server": "a.example.com", "transport": "websocket", "local_host": "x"}
    assert saved.default == "a"
    saved.save_login("b", ClientConfig("b.example.com"))
    assert (saved.default, saved.named("b.example.com"), saved.named("c.example.com")) == ("a", "b", None)


def test_a_saved_file_reads_back_the_same(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    saved = Saved(
        "a", {"local_host": "127.0.0.2"}, {"a": {"server": "a.example.com", "token": 'q"uote'}, "b": {"server": "b"}}
    )
    save(path, saved)
    assert load(path, print) == saved
    assert path.stat().st_mode & 0o777 == 0o600
    assert tomllib.loads(path.read_text())["logins"]["a"]["token"] == 'q"uote'


def test_a_key_that_isnt_bare_is_quoted(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    write_toml(path, {"a b": 1, "table": {"c.d": {"e": True}}})
    assert path.read_text() == '"a b" = 1\n\n[table."c.d"]\ne = true\n'
    assert read_toml(path) == {"a b": 1, "table": {"c.d": {"e": True}}}


def test_saving_nothing_removes_the_file(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    save(path, Saved(settings={"http": "1"}))
    assert read_toml(path) == {"format": 2, "settings": {"http": "1"}}
    save(path, Saved())
    assert not path.exists()
    save(path, Saved())


def test_steps_run_in_order_from_the_files_format(monkeypatch: pytest.MonkeyPatch) -> None:
    def second(data: dict) -> tuple[dict, list[str]]:
        return {**data, "format": 3, "second": True}, ["two"]

    def first(data: dict) -> tuple[dict, list[str]]:
        return {**data, "format": 2, "first": True}, ["one"]

    monkeypatch.setattr(upgrades, "STEPS", [first, second])
    monkeypatch.setattr(upgrades, "FORMAT", 3)
    assert upgrades.upgrade({}) == ({"format": 3, "first": True, "second": True}, ["one", "two"])
    assert upgrades.upgrade({"format": 2}) == ({"format": 3, "second": True}, ["two"])


def test_a_file_with_tables_but_no_format_is_refused_not_flattened() -> None:
    with pytest.raises(upgrades.NewerFormat) as raised:
        upgrades.upgrade({"default": "work", "logins": {"work": {"server": "w"}}})
    assert str(raised.value) == "has tables but no format line, which wildburrow always writes: put it back"


@pytest.mark.parametrize(
    "text",
    ['format = 2\nsettings = "x"\n', "format = 2\nlogins = 1\n", 'format = 2\n[logins]\na = "b"\n',
     "format = 2\ndefault = 3\n"],
)  # fmt: skip
def test_a_file_not_laid_out_as_written_is_refused(tmp_path: Path, text: str) -> None:
    path = tmp_path / "config.toml"
    path.write_text(text)
    with pytest.raises(ConfigError, match="isn't laid out as wildburrow writes it"):
        load(path, print)


def test_logins_without_a_default_save_none(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    save(path, Saved(None, {}, {"a": {"server": "a"}}))
    assert read_toml(path) == {"format": 2, "logins": {"a": {"server": "a"}}}

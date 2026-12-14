import getpass
import json
import os
import re
import tempfile
import tomllib
from collections.abc import Callable
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any

from wildburrow.client import upgrades

# json escapes astral characters as surrogate pairs, which TOML rejects, and leaves DEL raw, which TOML also rejects.
TOML_STRING = json.JSONEncoder(ensure_ascii=False)
TOML_ESCAPES = {0x7F: "\\u007f"}


def config_path() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config"
    return Path(base) / "wildburrow" / "config.toml"


@dataclass(frozen=True, slots=True)
class ClientConfig:
    server: str
    ssh_port: int = 2222
    user: str = ""
    transport: str = "ssh"
    auth: str = "key"
    identity: str = ""
    token: str = ""
    url: str = ""
    reconnect: bool = True
    retry_delay: float = 1.0
    retry_max: float = 30.0

    @property
    def username(self) -> str:
        return username(self.user)


def username(user: str) -> str:
    return user or getpass.getuser()


# A login's fields, typed in the file as here; any other client setting is saved as the text a variable would hold.
LOGIN = frozenset(field.name for field in fields(ClientConfig))
# How to reach a server and log in to it, which only a login holds; the rest can be saved for all logins or one.
REACH = frozenset({"server", "ssh_port", "user", "transport", "auth", "identity", "token", "url"})
NAME = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*")
BARE_KEY = re.compile(r"[A-Za-z0-9_-]+")


class ConfigError(Exception):
    pass


def name_for(server: str) -> str:
    """A login's name when none is given: the first label of its server's host, as in tunnel for tunnel.example.com."""
    label = server.removeprefix("https://").removeprefix("http://").split(".")[0].split(":")[0].lower()
    return label if NAME.fullmatch(label) and not label.isdigit() else "default"


@dataclass(slots=True)
class Saved:
    """A config file: the logins saved by name, the default one's name, and the settings every login shares."""

    default: str | None = None
    settings: dict[str, Any] = field(default_factory=dict)
    logins: dict[str, dict[str, Any]] = field(default_factory=dict)

    def config(self, name: str | None) -> ClientConfig:
        """Login `name`, over the settings every login shares; with no name, just those."""
        shared = {key: value for key, value in self.settings.items() if key in LOGIN - REACH}
        own = {key: value for key, value in self.logins[name].items() if key in LOGIN} if name else {}
        return ClientConfig(**{"server": "", **shared, **own})

    def save_login(self, name: str, config: ClientConfig) -> None:
        """Saves `config` as login `name`: whatever differs from the shared settings, and the settings it had."""
        shared = self.config(None)
        kept = {key: value for key, value in self.logins.get(name, {}).items() if key not in LOGIN}
        differs = {key: value for key, value in asdict(config).items() if value != getattr(shared, key)}
        self.logins[name] = {"server": config.server, **differs, **kept}
        self.default = self.default or name

    def named(self, server: str) -> str | None:
        """The login saved for `server`, if there's one."""
        return next((name for name, login in self.logins.items() if login.get("server") == server), None)


def read_toml(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        with path.open("rb") as file:
            return tomllib.load(file)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path} isn't valid TOML: {exc}") from None


def write_toml(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    lines = "".join(_table(data, ()))
    # Written beside it and swapped in, so a command stopped halfway leaves the old file whole, not an empty one.
    target = path.resolve()
    fd, temporary = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.")
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(lines.encode())
        os.replace(temporary, target)
    except BaseException:
        os.unlink(temporary)
        raise


def _table(data: dict[str, Any], heading: tuple[str, ...]) -> list[str]:
    """`data` as TOML, its plain values before the tables in it, each table under its dotted heading."""
    lines = [f"{_key(key)} = {_toml_value(value)}\n" for key, value in data.items() if not isinstance(value, dict)]
    if heading and lines:
        lines.insert(0, f"\n[{'.'.join(map(_key, heading))}]\n")
    for key, value in data.items():
        if isinstance(value, dict):
            lines += _table(value, (*heading, key))
    return lines


def _key(key: str) -> str:
    return key if BARE_KEY.fullmatch(key) else _toml_value(key)


def load(path: Path, say: Callable[[str], None]) -> Saved:
    """The file at `path`, brought up to this format first, saying what that changed; empty when there is none."""
    data = read_toml(path)
    if not data:
        return Saved()
    try:
        upgraded = upgrades.upgrade(data)
    except upgrades.NewerFormat as exc:
        raise ConfigError(f"{path} {exc}") from None
    if upgraded is not None:
        data, notes = upgraded
        write_toml(path, data)
        for note in notes:
            say(note)
    default, settings, logins = data.get("default"), data.get("settings", {}), data.get("logins", {})
    tables = [settings, logins, *logins.values()] if isinstance(logins, dict) else [logins]
    if not isinstance(default, str | None) or not all(isinstance(table, dict) for table in tables):
        raise ConfigError(f"{path} isn't laid out as wildburrow writes it: fix it by hand, or log in again")
    return Saved(default, dict(settings), dict(logins))


def save(path: Path, saved: Saved) -> None:
    """Writes `saved` to `path`; with nothing left in it, removes the file."""
    data: dict[str, Any] = {"format": upgrades.FORMAT}
    if saved.logins and saved.default:
        data["default"] = saved.default
    data |= {"settings": saved.settings, "logins": saved.logins}
    if not saved.logins and not saved.settings:
        path.unlink(missing_ok=True)
    else:
        write_toml(path, data)


def _toml_value(value: str | int | float | bool) -> str:
    return TOML_STRING.encode(value).translate(TOML_ESCAPES)

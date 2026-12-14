"""The saved login, as the tests before named logins knew it: one login, the default."""

from pathlib import Path

from wildburrow.client.config import REACH, ClientConfig, Saved, load, name_for, save


def _quiet(note: str) -> None:
    pass


def read_config(path: Path) -> ClientConfig | None:
    """The default login, None when there's none."""
    saved = load(path, _quiet)
    return saved.config(saved.default) if saved.default else None


def save_setting(path: Path, name: str, value: object) -> None:
    """Saves `value` as `config set` would: in the default login when it's how to reach a server, else for all."""
    saved = load(path, _quiet)
    (saved.logins[saved.default] if name in REACH else saved.settings)[name] = value
    save(path, saved)


def write_config(path: Path, config: ClientConfig) -> None:
    """Saves `config` as the only login, and so the default, keeping every other setting saved."""
    saved = load(path, _quiet)
    fresh = Saved(settings=saved.settings)
    fresh.save_login(name_for(config.server), config)
    save(path, fresh)

"""Client settings saved in config.toml: below options, variables and answers, above the built-in defaults.

A run reads one file, the usual one or the one --config-file names, and one login in it: the one --login names, or the
default. A login holds how to reach its server and may hold its own value for any other setting, over the value
saved for every login under [settings].
"""

import os
from pathlib import Path
from typing import Any

import click
from isik.common.settings import NoQuestion, Setting
from isik.common.settings.conversion import Invalid, convert
from isik.common.settings.resolution import display_default, walk

from wildburrow.cli.errors import Failure
from wildburrow.cli.output import table
from wildburrow.cli.settings import CLIENT_PREFIX, Notices, Tunnel
from wildburrow.client.config import LOGIN, NAME, REACH, ClientConfig, ConfigError, Saved, config_path, load, save

SHARED = "settings"
# Every client setting a variable can give, by the name it's saved under: its variable without the prefix.
SAVED = {
    entry.env_name.removeprefix(CLIENT_PREFIX).lower(): entry
    for entry in [*walk(Tunnel, {}), *walk(Notices, {})]
    if isinstance(entry.declaration, Setting) and entry.env_name
}
# Where --config-file and --login leave what they were given, for every command the run nests.
FILE_GIVEN = "wildburrow.config_file"
LOGIN_GIVEN = "wildburrow.login"
LOGIN_ENV = f"{CLIENT_PREFIX}LOGIN"
# Why --login and --config-file are never asked for, as every other option of a command is when it can be.
UNASKED = {
    "login": NoQuestion(reason="with none named, the default login is used; `wildburrow logins default` picks it"),
    "config_file": NoQuestion(reason="a file for one run is named on its command line, or the usual one is read"),
}


def _given(key: str) -> Any:
    return click.get_current_context().meta.get(key)


def _keep(ctx: click.Context, param: click.Parameter, value: str | None) -> None:
    if value is not None:
        ctx.meta[FILE_GIVEN if param.name == "config_file" else LOGIN_GIVEN] = value


# One of each serves every command: an option keeps nothing of a run but in the run's context.
LOGIN_OPTION = click.Option(
    ["--login"], metavar="NAME", expose_value=False, callback=_keep,
    help=f"the saved login to use, also {LOGIN_ENV} (default: the one `wildburrow logins` marks)",
)  # fmt: skip
FILE_OPTION = click.Option(
    ["--config-file"], metavar="PATH", expose_value=False, callback=_keep,
    help="read and save this file instead of the usual config.toml, for this run only",
)  # fmt: skip


def selecting(command: click.Command, login: bool) -> None:
    """Gives `command`, and every command under it, --config-file, and --login unless it lists every login."""
    # Run while the commands are imported, before any mutant is chosen, as `options` is.
    added = [LOGIN_OPTION, FILE_OPTION] if login else [FILE_OPTION]  # pragma: no mutate
    command.params += added  # pragma: no mutate
    # A command with settings rebuilds its options from these on every run.
    if (binding := getattr(command, "isik_binding", None)) is not None:  # pragma: no mutate
        binding.base_params += added  # pragma: no mutate
    for sub in getattr(command, "commands", {}).values():  # pragma: no mutate
        selecting(sub, login)  # pragma: no mutate


def path() -> Path:
    given = _given(FILE_GIVEN)
    return config_path() if given is None else Path(given).expanduser()


def stored(creating: bool = False) -> Saved:
    """The file this run reads; a file --config-file names has to be there, unless this run is `creating` it."""
    file = path()
    if _given(FILE_GIVEN) is not None and not creating and not file.exists():
        raise Failure(f"--config-file: no file at {file}", 2)
    try:
        return load(file, lambda note: click.echo(note, err=True))
    except ConfigError as exc:
        raise Failure(str(exc), 2) from None


def store(saved: Saved) -> Path:
    file = path()
    save(file, saved)
    return file


def named() -> str | None:
    """The login this run names, by --login or its variable."""
    return _given(LOGIN_GIVEN) or os.environ.get(LOGIN_ENV)


def chosen(saved: Saved, name: str | None = None) -> str | None:
    """The login this run uses: `name`, else the one it names, else the default; None with none saved."""
    name = name or named() or saved.default or None
    if name is not None and name not in saved.logins:
        logins = ", ".join(saved.logins) or "none"
        raise Failure(f"no saved login is called {name}; saved: {logins} (`wildburrow logins` lists them)", 2)
    return name


def checked_name(name: str) -> str:
    if not NAME.fullmatch(name):
        raise Failure(f"a login's name is lowercase letters, digits and dashes, like work; got {name!r}", 2)
    return name


def login_config() -> ClientConfig | None:
    """The login this run uses, None when there's none saved."""
    saved = stored()
    name = chosen(saved)
    return None if name is None else saved.config(name)


def _text(value: Any) -> str:
    return str(value).lower() if isinstance(value, bool) else str(value)


def _values(saved: Saved, name: str | None) -> dict[str, tuple[Any, str]]:
    """Each saved setting's value for login `name`, and where it's saved: in the login, or for every login."""
    found = {key: (value, SHARED) for key, value in saved.settings.items() if key not in REACH}
    if name is not None:
        found |= {key: (value, f"login {name}") for key, value in saved.logins[name].items()}
    return found


def current() -> dict[str, str]:
    """What's saved, by variable, for the settings a login doesn't hold: those come in as the saved login."""
    saved = stored()
    values = _values(saved, chosen(saved))
    found = {key: value for key, (value, _where) in values.items() if key in SAVED and key not in LOGIN}
    return {SAVED[key].env_name: _text(value) for key, value in found.items()}


def setting(name: str) -> Any:
    """A client setting's value from its variable, else the usual config file, else its default.

    For what's read before any command's options, so --config-file and --login can't have been given yet.
    """
    entry = SAVED[name]
    raw = os.environ.get(entry.env_name)
    if raw is None:
        try:
            saved = load(config_path(), lambda note: click.echo(note, err=True))
        except ConfigError:
            saved = Saved()
        raw = saved.settings.get(name)
    try:
        return entry.declaration.default if raw is None else convert(entry.declaration, str(raw))
    except Invalid:
        return entry.declaration.default


def _named(name: str) -> tuple[str, Any]:
    key = name.replace("-", "_").lower()
    if key not in SAVED:
        raise Failure(f"no client setting is called {name}; `wildburrow config` lists them", 2)
    return key, SAVED[key]


@click.group("config", invoke_without_command=True)
@click.pass_context
def config(ctx: click.Context) -> int | None:
    """List every client setting, its value and where it comes from; or change what's saved.

    A login's own values come first, then those saved for every login. How to reach a server is only ever a login's;
    any other setting is saved for every login, or for one with --login.
    """
    return _config(ctx)


def _config(ctx: click.Context) -> int | None:
    if ctx.invoked_subcommand is None:
        return _list()
    return None


def _list() -> int:
    saved = stored()
    values = _values(saved, chosen(saved))
    rows = [("NAME", "VALUE", "FROM")]
    for name, entry in SAVED.items():
        setting = entry.declaration
        if entry.env_name in os.environ:
            value, source = os.environ[entry.env_name], entry.env_name
        elif name in values:
            value, source = _text(values[name][0]), values[name][1]
        else:
            value, source = display_default(setting) or "", "default"
        if setting.secret and source != "default":
            value = "(set)"
        rows.append((name, value or "-", source))
    table(rows)
    return 0


def _target(saved: Saved, key: str) -> tuple[dict[str, Any], str]:
    """Where `key` is saved: a login, when it's one's alone or --login names one; else with every login's."""
    if key not in REACH and named() is None:
        return saved.settings, ""
    name = chosen(saved)
    if name is None:
        raise Failure(f"{key} is saved with a login, and none is saved: run `wildburrow login` first", 2)
    return saved.logins[name], f" for login {name}"


@config.command("set")
@click.argument("name")
@click.argument("value")
def set_setting(name: str, value: str) -> int:
    """Save VALUE for the client setting NAME, below its option and variable."""
    return _set(name, value)


def _set(name: str, value: str) -> int:
    key, entry = _named(name)
    try:
        typed = convert(entry.declaration, value)
    except Invalid as exc:
        raise Failure(f"{key}: {exc}, got {value!r}", 2) from None
    saved = stored()
    values, whose = _target(saved, key)
    # A login's settings keep their types, as login writes them; the rest keep the text, as a variable would.
    values[key] = typed if key in LOGIN else value
    click.echo(f"saved {key}{whose} in {store(saved)}")
    return 0


@config.command("unset")
@click.argument("name")
def unset_setting(name: str) -> int:
    """Forget the saved value of the client setting NAME."""
    return _unset(name)


def _unset(name: str) -> int:
    key, _entry = _named(name)
    if key == "server":
        raise Failure("a login is its server: `wildburrow logout` forgets the login", 2)
    saved = stored()
    values, whose = _target(saved, key)
    if key not in values:
        click.echo(f"{key} isn't saved{whose}")
        return 0
    del values[key]
    store(saved)
    click.echo(f"forgot {key}{whose}")
    return 0

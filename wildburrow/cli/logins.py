"""The logins saved in the config file, by name, and what each one's server runs."""

import json
from typing import Any

import click
from isik.common.settings import NoEnv, NoQuestion, Setting, Settings

from wildburrow import protocol
from wildburrow.cli import client, saved
from wildburrow.cli.errors import Failure
from wildburrow.cli.output import table
from wildburrow.cli.settings import CLIENT_PREFIX, Remote, never, options
from wildburrow.client import discovery
from wildburrow.client.config import ClientConfig


def published(config: ClientConfig) -> dict[str, Any] | None:
    """What the server publishes about itself, or None from one before 0.2.0, or one that can't be reached."""
    data = discovery.read(config.url or f"https://{config.server}")
    try:
        document = None if data is None else protocol.shown(json.loads(data))
    except ValueError, RecursionError:
        return None
    return document if isinstance(document, dict) else None


def behind(version: str) -> str | None:
    """Which of this client and a server running `version` is behind the other, and what to upgrade it to."""
    if (needed := protocol.lacking(version)) is not None:
        return f"the server is behind this client: upgrade it to {needed} or later for everything this client offers"
    if protocol.release(version) > protocol.release(protocol.VERSION):
        return f"this client is behind the server: upgrade it to {version}"
    return None


def _described(document: dict[str, Any]) -> list[tuple[str, str]]:
    """How the server takes logins, by transport, and the way it suggests."""
    taken = []
    for name, found in document.get("transports", {}).items():
        port = f" on port {found['port']}" if found.get("port") else ""
        taken.append(f"{name}{port}: {', '.join(map(str, found.get('auth', [])))}")
    defaults = document.get("defaults", {})
    suggested = f"{defaults.get('transport')} with {defaults.get('auth')}"
    return [("logins", "; ".join(taken) or "-"), ("suggested", suggested)]


class Logins(Settings, prefix=CLIENT_PREFIX):
    versions = Setting(
        bool, "ask each server which wildburrow it runs too", option="--check", default=False, negatable=False,
        env=NoEnv(reason="asking every server takes a while, so it's asked for when wanted, not set for good"),
        question=NoQuestion(reason="logins asks nothing; --check is the one thing it could do more"),
    )  # fmt: skip


@options(Logins, interactive=never)
@click.group("logins", invoke_without_command=True)
@click.pass_context
def logins(ctx: click.Context, settings: Logins) -> int | None:
    """List the saved logins, marking the default.

    Each one's name, its server and how it logs in; with --check, which wildburrow the server runs too.
    """
    return _logins(ctx, settings.versions)


def _logins(ctx: click.Context, check: bool) -> int | None:
    if ctx.invoked_subcommand is not None:
        return None
    stored = saved.stored()
    if not stored.logins:
        click.echo("no saved logins: `wildburrow login SERVER` saves one")
        return 0
    rows = [("NAME", "SERVER", "TRANSPORT", "AUTH", *(["VERSION"] if check else []))]
    notes = []
    for name in stored.logins:
        config = stored.config(name)
        row = (f"{name} (default)" if name == stored.default else name, config.server, config.transport, config.auth)
        if check:
            document = published(config)
            version = "unknown" if document is None else str(document.get("version", "unknown"))
            row = (*row, version)
            if document is not None and (note := behind(version)):
                notes.append(f"{name}: {note}")
        rows.append(row)
    table(rows)
    for note in notes:
        click.echo(note, err=True)
    return 0


@logins.command("default")
@click.argument("name")
def make_default(name: str) -> int:
    """Make login NAME the one commands use unless told another."""
    return _make_default(name)


def _make_default(name: str) -> int:
    stored = saved.stored()
    # Refuses a name no login has.
    saved.chosen(stored, name)
    stored.default = name
    click.echo(f"{name} is the default login, in {saved.store(stored)}")
    return 0


@logins.command("rename")
@click.argument("old")
@click.argument("new")
def rename(old: str, new: str) -> int:
    """Rename login OLD to NEW, which stays the default if it was."""
    return _rename(old, new)


def _rename(old: str, new: str) -> int:
    stored = saved.stored()
    saved.chosen(stored, old)
    saved.checked_name(new)
    if new in stored.logins:
        raise Failure(f"{new} is already the login for {stored.logins[new]['server']}", 2)
    stored.logins = {new if name == old else name: login for name, login in stored.logins.items()}
    if stored.default == old:
        stored.default = new
    click.echo(f"renamed {old} to {new} in {saved.store(stored)}")
    return 0


@options(Remote, interactive=never, current=saved.current)
@click.command("info")
def info(settings: Remote) -> int:
    """Say which wildburrow the server runs.

    And how it takes logins, and whether this client or the server is behind the other.
    """
    return _info(client.reach(settings))


def _info(config: ClientConfig) -> int:
    document = published(config)
    if document is None:
        raise Failure(f"{config.server} doesn't say what it runs: it's before 0.2.0, unreachable, or not wildburrow")
    version = str(document.get("version", "unknown"))
    try:
        rows = _described(document)
    except AttributeError, TypeError:
        raise Failure(f"{config.server} says what it runs in a form this client can't read") from None
    table([("server", config.server), ("version", f"{version} (this client: {protocol.VERSION})"), *rows])
    if note := behind(version):
        click.echo(f"note: {note}", err=True)
    return 0

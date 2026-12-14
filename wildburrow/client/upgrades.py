"""Brings a config file an older wildburrow wrote up to the format this one reads, one step at a time.

Each step takes the file one format further and knows only the format it starts from, so a step never changes once
released; a new format adds a step. A file says its format in `format`, and one without it is the first.
"""

import re
from collections.abc import Callable
from typing import Any

type Step = Callable[[dict[str, Any]], tuple[dict[str, Any], list[str]]]

# A format-1 file held one login at its top, beside settings saved with `wildburrow config set`; written in full,
# defaults included.
FLAT_LOGIN = {
    "server": "", "ssh_port": 2222, "user": "", "transport": "ssh", "auth": "key", "identity": "", "token": "",
    "url": "", "reconnect": True, "retry_delay": 1.0, "retry_max": 30.0,
}  # fmt: skip
RECONNECTING = ("reconnect", "retry_delay", "retry_max")


class NewerFormat(Exception):
    pass


def _name(server: str) -> str:
    """The first label of the server's host, as in tunnel for tunnel.example.com; default when it can't be a name."""
    label = server.removeprefix("https://").removeprefix("http://").split(".")[0].split(":")[0].lower()
    return label if re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", label) and not label.isdigit() else "default"


def _named(data: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Format 1 to 2: the login gets a name and becomes the default, and settings move under [settings]."""
    upgraded: dict[str, Any] = {"format": 2}
    notes = []
    settings = {key: value for key, value in data.items() if key not in FLAT_LOGIN}
    changed = {key: value for key, value in data.items() if key in FLAT_LOGIN and value != FLAT_LOGIN[key]}
    if "server" not in data:
        # Without a server only how to reconnect meant anything, and it now applies to every login.
        settings |= {key: value for key, value in changed.items() if key in RECONNECTING}
    else:
        name = _name(str(data["server"]))
        upgraded |= {"default": name, "logins": {name: {"server": data["server"], **changed}}}
        notes.append(
            f"your saved login for {data['server']} is now named {name}, as logins can be saved for several servers; "
            f"`wildburrow logins rename {name} NEW` renames it"
        )
    if settings:
        upgraded["settings"] = settings
    return upgraded, notes


STEPS: list[Step] = [_named]
FORMAT = len(STEPS) + 1


def upgrade(data: dict[str, Any]) -> tuple[dict[str, Any], list[str]] | None:
    """`data` in this format, with a line for each thing worth saying about the change; None when it already is."""
    found = data.get("format", 1)
    if type(found) is not int or found < 1:
        raise NewerFormat(f"has a format this wildburrow can't read: {found!r}")
    if "format" not in data and any(isinstance(value, dict) for value in data.values()):
        # No format ever had tables before it said its format: this one lost the line.
        raise NewerFormat("has tables but no format line, which wildburrow always writes: put it back")
    if found > FORMAT:
        raise NewerFormat(f"was written by a newer wildburrow (format {found}; this one reads {FORMAT}): upgrade it")
    if found == FORMAT:
        return None
    notes: list[str] = []
    for step in STEPS[found - 1 :]:
        data, said = step(data)
        notes += said
    return data, notes

"""`KEY="value"` lines, in the subset of systemd's EnvironmentFile syntax that it and `serve --env-file` both read.

A quoted value runs to its closing quote, over as many lines as it spans: systemd 249 and later read it that way.
"""

import os
from collections.abc import Mapping
from pathlib import Path

# The characters systemd unescapes inside double quotes.
ESCAPED = '\\"$`'


class EnvFileError(Exception):
    pass


def quote(value: str) -> str:
    return '"' + "".join("\\" + char if char in ESCAPED else char for char in value) + '"'


def _unquote(raw: str) -> str:
    if len(raw) < 2 or raw[0] != '"' or raw[-1] != '"':
        return raw
    chars, escaped = [], False
    for char in raw[1:-1]:
        if escaped or char != "\\":
            chars.append(char)
        escaped = not escaped and char == "\\"
    return "".join(chars)


def _closed(raw: str) -> bool:
    """Whether a quoted value ends here: with a quote no backslash escapes."""
    inside = raw[1:-1]
    escapes = inside[len(inside.rstrip("\\")) :]
    return len(raw) > 1 and raw.endswith('"') and len(escapes) % 2 == 0


def parse(text: str) -> dict[str, str]:
    values = {}
    # A line ends at a newline alone, as systemd's do inside quotes; what's around a key or a quoted value is trimmed.
    lines = enumerate(text.split("\n"), 1)
    for number, line in lines:
        if not (bare := line.strip()) or bare.startswith("#"):
            continue
        key, sep, raw = line.partition("=")
        if not sep or not key.strip():
            raise EnvFileError(f"line {number}: expected KEY=VALUE")
        raw = raw.lstrip()
        while raw.startswith('"') and not _closed(raw.rstrip()):
            if (following := next(lines, None)) is None:
                raise EnvFileError(f"line {number}: a quote that never ends")
            raw += "\n" + following[1]
        values[key.strip()] = _unquote(raw.rstrip())
    return values


def read(path: Path) -> dict[str, str]:
    try:
        return parse(path.read_text())
    except OSError as exc:
        raise EnvFileError(str(exc)) from None
    except EnvFileError as exc:
        raise EnvFileError(f"{path}: {exc}") from None


def write(path: Path, values: Mapping[str, str], mode: int) -> None:
    text = "".join(f"{key}={quote(value)}\n" for key, value in values.items())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as file:
        file.write(text)
    path.chmod(mode)

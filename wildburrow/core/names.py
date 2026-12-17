import re
from dataclasses import dataclass

from wildburrow.core.errors import BindRejected

LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
MAX_FQDN_LENGTH = 253


class InvalidName(BindRejected):
    pass


@dataclass(frozen=True, slots=True)
class Name:
    labels: tuple[str, ...]
    wildcard: bool = False

    def __str__(self) -> str:
        return ".".join(("*", *self.labels) if self.wildcard else self.labels)

    def fqdn(self, domain: str) -> str:
        return f"{self}.{domain}"


def parse_name(raw: str, domain: str, max_depth: int) -> Name:
    if not raw.isascii():
        raise InvalidName(f"{raw!r}: must be ascii")
    parts = raw.lower().split(".")
    wildcard = parts[0] == "*"
    labels = tuple(parts[1:] if wildcard else parts)
    if not labels:
        raise InvalidName(f"{raw!r}: a wildcard needs at least one label after '*.'")
    if len(labels) + wildcard > max_depth:
        raise InvalidName(f"{raw!r}: deeper than the allowed {max_depth} labels")
    for label in labels:
        if label == "*":
            raise InvalidName(f"{raw!r}: '*' is only allowed as the leftmost label")
        if not LABEL.fullmatch(label):
            raise InvalidName(f"{raw!r}: {label!r} must be 1-63 of a-z, 0-9 and '-', not starting or ending with '-'")
    name = Name(labels, wildcard)
    if len(name.fqdn(domain)) > MAX_FQDN_LENGTH:
        raise InvalidName(f"{raw!r}: longer than {MAX_FQDN_LENGTH} characters with the domain")
    return name


ANY = "any"


def parse_patterns(raw: str) -> tuple[str, ...] | None:
    """The names a token may claim: `any`, or comma-separated names, where `*` in a label stands for anything within it
    and a `**` label for one or more labels."""
    if raw.strip().lower() == ANY:
        return None
    patterns = tuple(dict.fromkeys(item.strip().lower() for item in raw.split(",") if item.strip()))
    if not patterns:
        raise InvalidName(f"no names given: pass the names it may claim, or {ANY}")
    for pattern in patterns:
        if not all(_is_pattern_label(label) for label in pattern.split(".")):
            raise InvalidName(
                f"{pattern!r}: labels are 1-63 of a-z, 0-9 and '-', with '*' for anything within one, or '**' for any"
                " number of them"
            )
    return patterns


def _is_pattern_label(label: str) -> bool:
    # Any letter stands in for a `*`, to check what is around it.
    return label == "**" or ("**" not in label and LABEL.fullmatch(label.replace("*", "a")) is not None)


def allows(patterns: tuple[str, ...] | None, name: Name) -> bool:
    return patterns is None or any(re.fullmatch(_regex(pattern), str(name)) for pattern in patterns)


# `re` keeps what it compiled, so a pattern is compiled once however often it's checked.
def _regex(pattern: str) -> str:
    return r"\.".join(map(_label_regex, pattern.split(".")))


def _label_regex(label: str) -> str:
    # A whole `*` label also takes the `*` of a wildcard name; one within a label only what a label is made of, so
    # `api-*` can't claim every name at its level by binding `*`.
    if label == "**":
        return r"[^.]+(?:\.[^.]+)*"
    if label == "*":
        return r"[^.]+"
    return "[a-z0-9-]*".join(map(re.escape, label.split("*")))


def host_labels(host: str, domain: str) -> tuple[str, ...] | None:
    host = host.lower()
    suffix = f".{domain}"
    if not host.endswith(suffix):
        return None
    labels = tuple(host[: -len(suffix)].split("."))
    if not all(LABEL.fullmatch(label) for label in labels):
        return None
    return labels

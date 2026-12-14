import pytest

from wildburrow import protocol

NEWEST = max(protocol.SINCE.values(), key=protocol.release)


@pytest.mark.parametrize(
    ("text", "numbers"),
    [("0.11.0", (0, 11, 0)), ("1.2", (1, 2)), ("0.12.0.dev3+g1a2b", (0, 12, 0)), ("10.0.1rc1", (10, 0, 1)), ("x", ())],
)
def test_a_release_compares_by_its_numbers(text: str, numbers: tuple[int, ...]) -> None:
    assert protocol.release(text) == numbers


def test_releases_compare_as_numbers_not_text() -> None:
    assert protocol.release("0.10.0") > protocol.release("0.9.9")


@pytest.mark.parametrize(
    ("known", "needed"),
    [
        (protocol.VERSION, None),
        ("99.0.0", None),
        (NEWEST, None),
        ("0.10.9", "0.11.0"),
        ("0.9.0", "0.11.0"),
        ("0.4.9", NEWEST),
        (None, NEWEST),
        (7, NEWEST),
        ("unknown", NEWEST),
    ],
)
def test_a_peer_lacks_the_features_of_releases_after_its_own(known: object, needed: str | None) -> None:
    assert protocol.lacking(known) == needed

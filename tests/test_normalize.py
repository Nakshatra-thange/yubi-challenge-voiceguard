import pytest

from voiceguard.normalize import alpha_view, digit_view, fold, parse_spoken_number


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("four one one one", "4111"),
        ("double five triple two nine", "552229"),
        ("ek do teen char paanch", "12345"),
        ("4111-1111 1111 1111", "4111111111111111"),
        ("call 98765 43210 now", "call 9876543210 now"),
        ("oh nine eight", "098"),
    ],
)
def test_digit_view_collapses_spoken_and_spaced_digits(raw, expected):
    assert digit_view(fold(raw)) == expected


@pytest.mark.parametrize("raw", ["I do want it", "one moment please", "double check that", "rate is 8.5%"])
def test_digit_view_leaves_isolated_words_alone(raw):
    assert digit_view(fold(raw)) == fold(raw)


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("Guаrаnteed", "guaranteed"),
        ("r1sk-fr33", "risk free"),
        ("g.u.a.r.a.n.t.e.e.d returns!", "guaranteed returns"),
        ("ris​k free", "risk free"),
        ("I'm a bot", "im a bot"),
        ("100% safe", "100% safe"),
        ("rate 10.5% p.a.", "rate 10.5% p a"),
        ("ＧＵＡＲＡＮＴＥＥＤ", "guaranteed"),
    ],
)
def test_alpha_view_defeats_obfuscation(raw, expected):
    assert alpha_view(fold(raw)) == expected


def test_trailing_symbols_are_not_leet_decoded():
    assert alpha_view(fold("returns! profit$ @home")) == "returns profit home"


@pytest.mark.parametrize(
    "tokens, value",
    [
        ("twelve point five percent", 12.5),
        ("twenty four percent", 24.0),
        ("eight point three five percent", 8.35),
        ("seven", 7.0),
    ],
)
def test_parse_spoken_number(tokens, value):
    got, _ = parse_spoken_number(tokens.split(), 0)
    assert got == value


def test_parse_spoken_number_rejects_non_numbers():
    assert parse_spoken_number(["hello"], 0) == (None, 0)

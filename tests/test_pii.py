import pytest

from voiceguard.pii import (
    find_pii,
    is_aadhaar,
    is_card,
    luhn_check_digit,
    luhn_valid,
    redact,
    verhoeff_check_digit,
    verhoeff_valid,
)


def test_luhn_known_vectors():
    assert luhn_valid("4111111111111111")
    assert luhn_valid("5555555555554444")
    assert not luhn_valid("4111111111111112")
    assert luhn_check_digit("411111111111111") == "1"


def test_verhoeff_known_vectors():
    assert verhoeff_check_digit("236") == "3"
    assert verhoeff_valid("2363")
    assert not verhoeff_valid("2364")


def test_verhoeff_detects_every_single_digit_error():
    base = "23456789012"
    full = base + verhoeff_check_digit(base)
    for i in range(len(full)):
        for d in "0123456789":
            if d != full[i]:
                assert not verhoeff_valid(full[:i] + d + full[i + 1:])


def test_verhoeff_detects_adjacent_transpositions():
    base = "98765432101"
    full = base + verhoeff_check_digit(base)
    for i in range(len(full) - 1):
        if full[i] != full[i + 1]:
            swapped = full[:i] + full[i + 1] + full[i] + full[i + 2:]
            assert not verhoeff_valid(swapped)


def test_identifier_classifiers():
    aadhaar = "23456789012" + verhoeff_check_digit("23456789012")
    assert is_aadhaar(aadhaar)
    assert not is_aadhaar("1" + aadhaar[1:])
    assert is_card("4111111111111111")
    assert not is_card("9111111111111111")


@pytest.mark.parametrize(
    "text, kinds",
    [
        ("card four one one one one one one one one one one one one one one one", ["card"]),
        ("card 4111 1111 1111 1111", ["card"]),
        ("card ending 1111", []),
        ("reference 4111 1111 1111 1112", []),
        ("PAN ABCPD1234E", ["pan"]),
        ("PAN code ABCZD1234E", []),
    ],
)
def test_find_pii(text, kinds):
    assert find_pii(text) == kinds


def test_redaction_masks_spoken_and_written_numbers():
    out = redact("Card four one one one 1111-1111 1111, PAN abcpd1234e, mail a@b.co, otp 482917")
    assert "4111111111111111" not in out
    assert "111111111111" not in out
    assert "abcpd1234e" not in out
    assert "a@b.co" not in out
    assert "482917" not in out
    assert out.endswith("[email], otp ######")


def test_redaction_is_idempotent():
    once = redact("card 4111 1111 1111 1111 and aadhaar 2345 6789 0124")
    assert redact(once) == once


def test_redaction_truncates_long_evidence():
    assert len(redact("word " * 500, limit=50)) == 50

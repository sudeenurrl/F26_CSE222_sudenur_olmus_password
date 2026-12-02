"""Local, aggregate-only heuristics for analyzing saved password entries.

Strength classifications are estimates, not guarantees of security. A password
is weak if it has fewer than 8 characters, contains (case-insensitively, after
removing punctuation) one of ``password``, ``passw0rd``, ``qwerty``,
``letmein``, ``welcome``, ``admin``, ``iloveyou``, ``monkey``, or ``dragon``;
contains a run of 4 or more identical characters; or contains 4 consecutive
ascending or descending ASCII letters/digits (including common keyboard-row
sequences such as ``asdf`` and ``zxcv``). Other passwords are strong only when
they have at least 12 characters and include at least 3 of lowercase letters,
uppercase letters, digits, and non-alphanumeric characters; remaining
passwords are moderate.

The score averages strength points (weak=0, moderate=50, strong=100), then
subtracts 20 points multiplied by the fraction of entries using a reused
password. The result is rounded to the nearest integer and bounded to 0–100.
An empty collection has no score (``None``), rather than a misleading 100.
Only aggregate counts and the score are returned; this module does not log or
persist input records.
"""

import re
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from application.password_entry_service import PasswordEntry


_COMMON_PATTERNS = (
    "password",
    "passw0rd",
    "qwerty",
    "letmein",
    "welcome",
    "admin",
    "iloveyou",
    "monkey",
    "dragon",
)
_KEYBOARD_SEQUENCES = (
    "qwerty",
    "asdf",
    "zxcv",
    "poiuy",
    "fdsa",
    "vcxz",
)
_SEQUENCE_LENGTH = 4
_REPEATED_CHARACTER_RUN = re.compile(r"(.)\1{3,}", re.IGNORECASE)


@dataclass(frozen=True)
class PasswordSecuritySummary:
    """Aggregate security metrics that contain no saved-entry values."""

    total_passwords: int
    weak_passwords: int
    moderate_passwords: int
    strong_passwords: int
    reused_password_groups: int
    passwords_in_reuse: int
    passwords_to_improve: int
    security_score: int | None


def analyze_password_entries(
    entries: Iterable[PasswordEntry | Mapping[str, object]],
) -> PasswordSecuritySummary:
    """Analyze decrypted entries and return aggregate-only security metrics.

    Password reuse is exact and case-sensitive. An entry should be improved if
    its password is weak or moderate, or if its exact value is used by another
    entry. Invalid entry shapes are rejected with an error that reveals no data.
    """
    passwords = [_entry_password(entry) for entry in entries]
    total_passwords = len(passwords)
    if not passwords:
        return PasswordSecuritySummary(0, 0, 0, 0, 0, 0, 0, None)

    classifications = [_classify_password(password) for password in passwords]
    reuse_counts = Counter(passwords)
    reused_values = {
        password for password, count in reuse_counts.items() if count > 1
    }
    passwords_in_reuse = sum(
        count for count in reuse_counts.values() if count > 1
    )
    weak_passwords = classifications.count("weak")
    moderate_passwords = classifications.count("moderate")
    strong_passwords = classifications.count("strong")
    passwords_to_improve = sum(
        classification != "strong" or password in reused_values
        for password, classification in zip(passwords, classifications)
    )

    strength_points = (
        weak_passwords * 0
        + moderate_passwords * 50
        + strong_passwords * 100
    ) / total_passwords
    reuse_penalty = 20 * passwords_in_reuse / total_passwords
    security_score = round(max(0, min(100, strength_points - reuse_penalty)))

    return PasswordSecuritySummary(
        total_passwords=total_passwords,
        weak_passwords=weak_passwords,
        moderate_passwords=moderate_passwords,
        strong_passwords=strong_passwords,
        reused_password_groups=len(reused_values),
        passwords_in_reuse=passwords_in_reuse,
        passwords_to_improve=passwords_to_improve,
        security_score=security_score,
    )


def _entry_password(entry: PasswordEntry | Mapping[str, object]) -> str:
    if isinstance(entry, PasswordEntry):
        password = entry.password
    elif isinstance(entry, Mapping):
        password = entry.get("password")
    else:
        password = None

    if not isinstance(password, str) or not password.strip():
        raise ValueError("Password entries must contain a nonblank password.")
    return password


def _classify_password(password: str) -> str:
    normalized = re.sub(r"[^a-z0-9]", "", password.casefold())
    if (
        len(password) < 8
        or any(pattern in normalized for pattern in _COMMON_PATTERNS)
        or _REPEATED_CHARACTER_RUN.search(password) is not None
        or _has_predictable_sequence(normalized)
    ):
        return "weak"

    character_types = sum(
        (
            any(character.islower() for character in password),
            any(character.isupper() for character in password),
            any(character.isdigit() for character in password),
            any(not character.isalnum() for character in password),
        )
    )
    if len(password) >= 12 and character_types >= 3:
        return "strong"
    return "moderate"


def _has_predictable_sequence(password: str) -> bool:
    if any(sequence in password for sequence in _KEYBOARD_SEQUENCES):
        return True

    for start in range(len(password) - _SEQUENCE_LENGTH + 1):
        sequence = password[start : start + _SEQUENCE_LENGTH]
        if all(
            ord(right) - ord(left) == 1
            for left, right in zip(sequence, sequence[1:])
        ) or all(
            ord(right) - ord(left) == -1
            for left, right in zip(sequence, sequence[1:])
        ):
            return True
    return False

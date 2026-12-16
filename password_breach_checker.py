"""Password strength and breach checker.

Portfolio and lab project. This tool is for learning and demonstration,
not a production security product.

Privacy design:
- The password is read with getpass, so it is not echoed to the terminal.
- There is deliberately no command line argument for the password, because
  command line arguments can be visible in shell history and process lists.
- The password is never printed, logged, or saved by this program.
- The optional breach check uses the Have I Been Pwned range API with
  k-anonymity. The password is hashed locally with SHA-1 and only the
  first 5 characters of the hash are sent over the network. The full
  password and the full hash never leave this machine.

Use --offline to skip the network check entirely.
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import math
import string
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Sequence

__all__ = [
    "COMMON_PASSWORDS",
    "StrengthResult",
    "assess_password",
    "character_pool_size",
    "character_variety",
    "check_breach",
    "estimate_entropy_bits",
    "fetch_breach_range",
    "hash_password_sha1",
    "main",
    "parse_breach_response",
]

BREACH_API_URL = "https://api.pwnedpasswords.com/range/{prefix}"
USER_AGENT = "password-breach-checker-portfolio-lab/1.0"

# A small bundled list of very common passwords, used only as a local
# warning signal. It is intentionally small and is not exhaustive.
# Comparison is case-insensitive.
COMMON_PASSWORDS = frozenset(
    {
        "123456",
        "123456789",
        "12345678",
        "12345",
        "123123",
        "111111",
        "1234567",
        "sunshine",
        "qwerty",
        "iloveyou",
        "princess",
        "admin",
        "welcome",
        "monkey",
        "login",
        "abc123",
        "starwars",
        "dragon",
        "passw0rd",
        "master",
        "hello",
        "freedom",
        "whatever",
        "qazwsx",
        "trustno1",
        "football",
        "baseball",
        "superman",
        "batman",
        "password",
        "password1",
        "password123",
        "letmein",
        "charlie",
        "aa123456",
        "donald",
        "michael",
        "shadow",
        "ashley",
        "jessica",
        "pepper",
        "1234",
        "1234567890",
        "secret",
        "computer",
        "internet",
        "samsung",
        "killer",
        "hunter",
        "buster",
        "soccer",
        "tigger",
        "harley",
        "batman123",
        "andrew",
        "joshua",
        "daniel",
        "jordan",
        "mickey",
        "summer",
        "winter",
        "spring",
        "autumn",
        "changeme",
        "default",
        "guest",
        "test1234",
        "demo1234",
        "qwerty123",
        "1q2w3e4r",
        "zxcvbnm",
        "pokemon",
        "naruto",
        "lol123",
        "password1234",
        "p@ssw0rd",
        "p@ssword",
        "iloveyou1",
        "sunshine1",
        "princess1",
        "football1",
        "baseball1",
        "welcome1",
        "admin123",
        "root123",
        "toor",
        "pass123",
        "pass1234",
        "abcd1234",
        "a123456",
        "123qwe",
        "qwe123",
        "123321",
        "654321",
        "7777777",
        "88888888",
        "000000",
        "112233",
        "121212",
        "123654",
        "159357",
        "456789",
        "987654321",
    }
)

SCORE_LABELS = {
    0: "Very weak",
    1: "Weak",
    2: "Fair",
    3: "Strong",
    4: "Very strong",
}


@dataclass
class StrengthResult:
    """Result of the local strength assessment. Holds no password."""

    length: int
    variety: int
    is_common: bool
    entropy_bits: float
    score: int
    label: str
    tips: List[str] = field(default_factory=list)


def character_variety(password: str) -> int:
    """Count how many character classes appear in the password.

    Classes are lowercase letters, uppercase letters, digits, symbols,
    and spaces. The result is between 0 and 5.
    """
    classes = 0
    if any(char.islower() for char in password):
        classes += 1
    if any(char.isupper() for char in password):
        classes += 1
    if any(char.isdigit() for char in password):
        classes += 1
    if any(char in string.punctuation for char in password):
        classes += 1
    if any(char == " " for char in password):
        classes += 1
    return classes


def character_pool_size(password: str) -> int:
    """Estimate the size of the character pool the password draws from."""
    pool = 0
    if any(char.islower() for char in password):
        pool += 26
    if any(char.isupper() for char in password):
        pool += 26
    if any(char.isdigit() for char in password):
        pool += 10
    if any(char in string.punctuation for char in password):
        pool += len(string.punctuation)
    if any(char == " " for char in password):
        pool += 1
    # Any other characters, such as accented letters, still add a little.
    if any(
        not char.islower()
        and not char.isupper()
        and not char.isdigit()
        and char not in string.punctuation
        and char != " "
        for char in password
    ):
        pool += 10
    return pool


def estimate_entropy_bits(password: str) -> float:
    """Return a simple entropy estimate in bits.

    This uses the textbook formula length multiplied by log2 of the
    character pool size. It assumes every character was chosen at random
    from that pool, so it is only an estimate. Predictable patterns,
    dictionary words, names, and dates make a real password much weaker
    than this number suggests.
    """
    if not password:
        return 0.0
    pool = character_pool_size(password)
    if pool <= 1:
        return 0.0
    return len(password) * math.log2(pool)


def assess_password(password: str) -> StrengthResult:
    """Assess password strength locally. No network access is used."""
    length = len(password)
    variety = character_variety(password)
    is_common = password.lower() in COMMON_PASSWORDS
    entropy = estimate_entropy_bits(password)

    score = 0
    if length >= 8:
        score += 1
    if length >= 12:
        score += 1
    if variety >= 3:
        score += 1
    if entropy >= 60:
        score += 1

    # A known common password is weak no matter how it scores above,
    # because attackers try these first.
    if is_common:
        score = 0
    elif length < 8:
        score = min(score, 1)

    tips: List[str] = []
    if is_common:
        tips.append(
            "This is a very common password. Attackers try common "
            "passwords first, so choose something else."
        )
    if length < 12:
        tips.append(
            "Use at least 12 characters. Longer is generally better, "
            "and a passphrase of several unrelated words is easier to "
            "remember than a short complex password."
        )
    if variety < 3 and not is_common:
        tips.append(
            "Mix character types, for example lowercase and uppercase "
            "letters, digits, and symbols, or use a longer passphrase."
        )
    if length >= 12 and variety >= 3 and not is_common:
        tips.append(
            "Length and variety look reasonable. Still make sure this "
            "password is unique to one account."
        )
    tips.append(
        "Use a unique password for every account, ideally generated "
        "and stored by a reputable password manager."
    )
    tips.append(
        "Turn on multi-factor authentication where it is available."
    )

    return StrengthResult(
        length=length,
        variety=variety,
        is_common=is_common,
        entropy_bits=round(entropy, 1),
        score=score,
        label=SCORE_LABELS[score],
        tips=tips,
    )


def hash_password_sha1(password: str) -> str:
    """Return the uppercase SHA-1 hex digest of the password.

    SHA-1 is used here only because the breach range API is keyed by
    SHA-1 hash prefixes. It is not being used to store the password.
    """
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


def fetch_breach_range(prefix: str, timeout: float = 10.0) -> str:
    """Fetch breach range data for a 5 character hash prefix.

    This is the only function that touches the network, and it is kept
    separate so tests can replace it with a fake. It refuses anything
    that is not exactly 5 hexadecimal characters, so a full hash or a
    password can never be sent by mistake through this path.
    """
    if len(prefix) != 5 or any(
        char not in string.hexdigits for char in prefix
    ):
        raise ValueError("prefix must be exactly 5 hexadecimal characters")

    request = urllib.request.Request(
        BREACH_API_URL.format(prefix=prefix.upper()),
        headers={
            "User-Agent": USER_AGENT,
            # Ask the API to pad the response so its size does not leak
            # information about which prefix was requested.
            "Add-Padding": "true",
        },
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read().decode("utf-8", errors="replace")


def parse_breach_response(response_text: str, suffix: str) -> int:
    """Return the breach count for a hash suffix in a range response.

    Each line of the response has the form SUFFIX:COUNT. Lines that do
    not parse are ignored. A count of 0 means the entry is response
    padding, not a real breach record, so it is treated as not found.
    """
    target = suffix.strip().upper()
    for line in response_text.splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        candidate, _, count_text = line.partition(":")
        if candidate.strip().upper() != target:
            continue
        try:
            count = int(count_text.strip())
        except ValueError:
            return 0
        return count if count > 0 else 0
    return 0


def check_breach(
    password: str,
    fetch_func: Callable[[str], str] = fetch_breach_range,
) -> int:
    """Return how many times the password appears in the breach corpus.

    K-anonymity in practice: the password is hashed locally, only the
    first 5 characters of the hash are passed to fetch_func, and the
    matching suffix is looked up locally in the returned list. A return
    value of 0 means the password was not found in that corpus. It does
    not prove the password has never been exposed anywhere.
    """
    full_hash = hash_password_sha1(password)
    prefix = full_hash[:5]
    suffix = full_hash[5:]
    response_text = fetch_func(prefix)
    return parse_breach_response(response_text, suffix)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Check password strength locally and, unless --offline is "
            "used, check a breach corpus using k-anonymity. The "
            "password is typed at a hidden prompt. It is never taken "
            "as a command line argument."
        )
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="skip the network breach check and only assess strength locally",
    )
    return parser


def main(
    argv: Optional[Sequence[str]] = None,
    fetch_func: Callable[[str], str] = fetch_breach_range,
    password_reader: Callable[[str], str] = getpass.getpass,
) -> int:
    """Run the command line tool. Returns a process exit code."""
    args = build_parser().parse_args(argv)

    try:
        password = password_reader(
            "Enter the password to check (input is hidden): "
        )
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled. Nothing was checked or saved.")
        return 130

    if not password:
        print("No password entered. Nothing was checked or saved.")
        return 2

    try:
        result = assess_password(password)

        print()
        print("Local strength assessment")
        print("-------------------------")
        print(f"Length: {result.length} characters")
        print(f"Character variety: {result.variety} of 5 classes")
        print(
            "Common password list match: "
            + ("yes" if result.is_common else "no")
        )
        print(
            f"Estimated entropy: about {result.entropy_bits:.1f} bits "
            "(estimate only)"
        )
        print(f"Score: {result.score}/4 ({result.label})")
        print()
        print("Tips:")
        for tip in result.tips:
            print(f"- {tip}")
        print()

        if args.offline:
            print("Breach check skipped (offline mode).")
            return 0

        print("Checking the breach corpus using k-anonymity...")
        print("Only the first 5 characters of the local SHA-1 hash are sent.")
        try:
            count = check_breach(password, fetch_func=fetch_func)
        except (urllib.error.URLError, OSError, ValueError) as error:
            print(
                "The breach check could not be completed "
                f"({type(error).__name__}). The local result above "
                "still applies. Try again later, or use --offline."
            )
            return 1

        if count > 0:
            print(
                f"This password was found in the breach corpus "
                f"{count:,} time(s). Do not use it. If you use it "
                "anywhere, change it there and anywhere else it was "
                "reused."
            )
        else:
            print(
                "This password was not found in the breach corpus "
                "checked. That is a good sign, but it is not a "
                "guarantee that the password has never been exposed."
            )
        return 0
    finally:
        # Best effort tidy-up of the local reference. Python strings are
        # immutable, so this cannot guarantee the memory is wiped.
        password = ""


if __name__ == "__main__":
    sys.exit(main())

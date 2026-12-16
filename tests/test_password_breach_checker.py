"""Offline unit tests for password_breach_checker.

All passwords in this file are synthetic test values. No test touches
the network: the breach fetch function is replaced with a fake.
"""

import contextlib
import hashlib
import io
import math
import os
import sys
import unittest

sys.path.insert(
    0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)

import password_breach_checker as checker


def sha1_upper(text):
    return hashlib.sha1(text.encode("utf-8")).hexdigest().upper()


class StrengthTests(unittest.TestCase):
    def test_common_password_is_scored_weak(self):
        result = checker.assess_password("password123")
        self.assertTrue(result.is_common)
        self.assertEqual(result.score, 0)
        self.assertEqual(result.label, "Very weak")

    def test_common_password_check_is_case_insensitive(self):
        result = checker.assess_password("Password123")
        self.assertTrue(result.is_common)
        self.assertEqual(result.score, 0)

    def test_strong_passphrase_scores_better_than_common(self):
        common = checker.assess_password("password123")
        strong = checker.assess_password(
            "Purple-Mountain-42!correct-horse-battery"
        )
        self.assertFalse(strong.is_common)
        self.assertGreater(strong.score, common.score)
        self.assertGreaterEqual(strong.score, 3)
        self.assertGreater(strong.entropy_bits, common.entropy_bits)

    def test_short_password_is_capped(self):
        result = checker.assess_password("aB3!")
        self.assertLessEqual(result.score, 1)

    def test_result_does_not_hold_the_password(self):
        result = checker.assess_password("password123")
        self.assertNotIn("password123", repr(result))


class EntropyTests(unittest.TestCase):
    def test_empty_password_has_zero_entropy(self):
        self.assertEqual(checker.estimate_entropy_bits(""), 0.0)

    def test_entropy_formula_for_lowercase_only(self):
        # 4 characters drawn from a pool of 26 lowercase letters.
        expected = 4 * math.log2(26)
        self.assertAlmostEqual(
            checker.estimate_entropy_bits("abcd"), expected, places=6
        )

    def test_entropy_formula_for_mixed_classes(self):
        # Lowercase, uppercase, digits, and symbols: 26 + 26 + 10 + 32.
        expected = 4 * math.log2(94)
        self.assertAlmostEqual(
            checker.estimate_entropy_bits("aA1!"), expected, places=6
        )

    def test_longer_password_has_more_entropy(self):
        short = checker.estimate_entropy_bits("abcdefgh")
        longer = checker.estimate_entropy_bits("abcdefghijklmnop")
        self.assertGreater(longer, short)


class BreachCheckTests(unittest.TestCase):
    def test_breach_found_with_mocked_fetch(self):
        password = "password123"
        full_hash = sha1_upper(password)
        suffix = full_hash[5:]
        captured = {}

        def fake_fetch(prefix):
            captured["prefix"] = prefix
            return "ABCDEF0123456789ABCDEF0123456789ABC:7\n{}:12345\n".format(
                suffix
            )

        count = checker.check_breach(password, fetch_func=fake_fetch)
        self.assertEqual(count, 12345)

        # Only a 5 character prefix may be passed to the fetch function.
        self.assertEqual(len(captured["prefix"]), 5)
        self.assertEqual(captured["prefix"], full_hash[:5])
        self.assertNotEqual(captured["prefix"], full_hash)
        self.assertNotIn(password, captured["prefix"])

    def test_breach_not_found_with_mocked_fetch(self):
        captured = {}

        def fake_fetch(prefix):
            captured["prefix"] = prefix
            return "ABCDEF0123456789ABCDEF0123456789ABC:7\n" + "F" * 35 + ":3\n"

        count = checker.check_breach(
            "a-synthetic-test-passphrase-99", fetch_func=fake_fetch
        )
        self.assertEqual(count, 0)
        self.assertEqual(len(captured["prefix"]), 5)

    def test_parse_ignores_padding_and_malformed_lines(self):
        suffix = "A" * 35
        response = "\nnot-a-valid-line\n{}:0\n{}:notanumber\n".format(
            suffix, "B" * 35
        )
        self.assertEqual(checker.parse_breach_response(response, suffix), 0)

    def test_fetch_refuses_anything_but_a_5_character_prefix(self):
        # These raise before any network access is attempted.
        with self.assertRaises(ValueError):
            checker.fetch_breach_range("password123")
        with self.assertRaises(ValueError):
            checker.fetch_breach_range(sha1_upper("password123"))
        with self.assertRaises(ValueError):
            checker.fetch_breach_range("XYZ12")


class CliTests(unittest.TestCase):
    def test_offline_cli_never_echoes_the_password(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            exit_code = checker.main(
                ["--offline"],
                password_reader=lambda prompt: "password123",
            )
        text = output.getvalue()
        self.assertEqual(exit_code, 0)
        self.assertNotIn("password123", text)
        self.assertIn("Breach check skipped (offline mode).", text)
        self.assertIn("Very weak", text)

    def test_cli_has_no_password_argument(self):
        parser = checker.build_parser()
        option_strings = [
            option
            for action in parser._actions
            for option in action.option_strings
        ]
        self.assertIn("--offline", option_strings)
        for option in option_strings:
            self.assertNotIn("password", option)


if __name__ == "__main__":
    unittest.main()

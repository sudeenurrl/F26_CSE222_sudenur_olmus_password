"""Tests for local password analysis with fictional in-memory entries."""

import json
import unittest
from dataclasses import asdict

from application.password_entry_service import PasswordEntry
from application.security_analysis import analyze_password_entries


class PasswordSecurityAnalysisTests(unittest.TestCase):
    def test_classifies_weak_password_patterns(self):
        weak_passwords = (
            "12345678",
            "Password123!",
            "Aaaa!bcD9xyz",
            "x-1234-Lm!",
        )
        for index, password in enumerate(weak_passwords):
            with self.subTest(password_number=index):
                summary = analyze_password_entries(
                    [PasswordEntry("Fictional account", "fictional-user", password)]
                )
                self.assertEqual(summary.weak_passwords, 1)
                self.assertEqual(summary.moderate_passwords, 0)
                self.assertEqual(summary.strong_passwords, 0)
                self.assertEqual(summary.security_score, 0)

    def test_classifies_a_password_with_sufficient_length_as_moderate(self):
        summary = analyze_password_entries(
            [PasswordEntry("Account A", "fictional-user", "SummerLake9")]
        )

        self.assertEqual(summary.moderate_passwords, 1)
        self.assertEqual(summary.strong_passwords, 0)
        self.assertEqual(summary.passwords_to_improve, 1)
        self.assertEqual(summary.security_score, 50)

    def test_classifies_long_mixed_password_as_strong(self):
        summary = analyze_password_entries(
            [PasswordEntry("Account A", "fictional-user", "Violet!Harbor72")]
        )

        self.assertEqual(summary.strong_passwords, 1)
        self.assertEqual(summary.passwords_to_improve, 0)
        self.assertEqual(summary.security_score, 100)

    def test_identifies_exact_password_reuse_and_improvement_count(self):
        summary = analyze_password_entries(
            [
                PasswordEntry("Account A", "fictional-user-a", "Violet!Harbor72"),
                PasswordEntry("Account B", "fictional-user-b", "Violet!Harbor72"),
                PasswordEntry("Account C", "fictional-user-c", "SummerLake9"),
            ]
        )

        self.assertEqual(summary.reused_password_groups, 1)
        self.assertEqual(summary.passwords_in_reuse, 2)
        self.assertEqual(summary.passwords_to_improve, 3)
        self.assertEqual(summary.security_score, 70)

    def test_empty_collection_has_no_perfect_score(self):
        summary = analyze_password_entries([])

        self.assertEqual(summary.total_passwords, 0)
        self.assertEqual(summary.passwords_to_improve, 0)
        self.assertIsNone(summary.security_score)

    def test_scores_stay_within_bounds_at_both_boundaries(self):
        all_weak = analyze_password_entries(
            [PasswordEntry("Account A", "fictional-user", "12345678")]
        )
        all_strong = analyze_password_entries(
            [PasswordEntry("Account A", "fictional-user", "Violet!Harbor72")]
        )

        self.assertEqual(all_weak.security_score, 0)
        self.assertEqual(all_strong.security_score, 100)
        for score in (all_weak.security_score, all_strong.security_score):
            self.assertGreaterEqual(score, 0)
            self.assertLessEqual(score, 100)

    def test_summary_contains_only_aggregate_security_metrics(self):
        secret_values = (
            "fictional-description-secret",
            "fictional-username-secret",
            "fictional-password-secret",
            "fictional-hash-secret",
            "fictional-encryption-key-secret",
        )
        records = [
            {
                "description": secret_values[0],
                "username": secret_values[1],
                "password": secret_values[2],
                "password_hash": secret_values[3],
                "encryption_key": secret_values[4],
            }
        ]
        summary = analyze_password_entries(records)
        serialized_summary = json.dumps(asdict(summary))

        self.assertEqual(
            set(asdict(summary)),
            {
                "total_passwords",
                "weak_passwords",
                "moderate_passwords",
                "strong_passwords",
                "reused_password_groups",
                "passwords_in_reuse",
                "passwords_to_improve",
                "security_score",
            },
        )
        for secret_value in secret_values:
            self.assertNotIn(secret_value, serialized_summary)
        self.assertEqual(records[0]["password"], secret_values[2])

    def test_rejects_invalid_password_records_without_revealing_values(self):
        with self.assertRaisesRegex(ValueError, "nonblank password"):
            analyze_password_entries(
                [{"description": "fictional-secret", "password": "  "}]
            )


if __name__ == "__main__":
    unittest.main()

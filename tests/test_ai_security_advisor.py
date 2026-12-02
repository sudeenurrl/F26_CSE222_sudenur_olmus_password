"""Tests for the aggregate-only NVIDIA NIM security advisor."""

import json
import os
import unittest
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError, URLError

from application.ai_security_advisor import (
    NVIDIA_NIM_ENDPOINT,
    NVIDIA_NIM_MODEL,
    SecurityAdviceResult,
    get_security_advice,
)
from application.password_entry_service import PasswordEntry
from application.security_analysis import analyze_password_entries


def _response(content):
    response = MagicMock()
    response.getcode.return_value = 200
    response.read.return_value = json.dumps(
        {"choices": [{"message": {"content": content}}]}
    ).encode("utf-8")
    response.__enter__.return_value = response
    return response


class AISecurityAdvisorTests(unittest.TestCase):
    def setUp(self):
        self.summary = analyze_password_entries(
            [
                PasswordEntry(
                    "private-description",
                    "private-username",
                    "private-password",
                ),
                PasswordEntry(
                    "private-description-2",
                    "private-username-2",
                    "private-password",
                ),
            ]
        )
        self.environment = patch.dict(os.environ, {"NVIDIA_API_KEY": "test-key"})
        self.environment.start()
        self.addCleanup(self.environment.stop)

    def test_sends_only_allowlisted_aggregate_metrics_after_consent(self):
        response = _response(
            "1. Replace weak passwords with unique passphrases.\n"
            "2. Enable multifactor authentication."
        )
        with patch(
            "application.ai_security_advisor.urllib.request.urlopen",
            return_value=response,
        ) as urlopen:
            result = get_security_advice(self.summary, user_consent=True)

        self.assertEqual(result.source_label, "AI Security Recommendations")
        self.assertEqual(result.status, "success")
        self.assertEqual(
            result.recommendations,
            (
                "Replace weak passwords with unique passphrases.",
                "Enable multifactor authentication.",
            ),
        )
        request = urlopen.call_args.args[0]
        self.assertEqual(request.full_url, NVIDIA_NIM_ENDPOINT)
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.get_header("Authorization"), "Bearer test-key")
        payload = json.loads(request.data)
        self.assertEqual(payload["model"], NVIDIA_NIM_MODEL)
        metric_text = payload["messages"][1]["content"]
        for secret in (
            "private-description",
            "private-username",
            "private-password",
        ):
            self.assertNotIn(secret, metric_text)
        metrics = json.loads(metric_text.split(":\n", 1)[1])
        self.assertEqual(
            set(metrics),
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

    def test_does_not_make_a_request_without_explicit_consent(self):
        with patch(
            "application.ai_security_advisor.urllib.request.urlopen"
        ) as urlopen:
            result = get_security_advice(self.summary)

        urlopen.assert_not_called()
        self.assertEqual(result.source_label, "Local Security Recommendations")
        self.assertEqual(result.status, "consent_required")

    def test_missing_api_key_uses_local_recommendations(self):
        with patch.dict(os.environ, {}, clear=True), patch(
            "application.ai_security_advisor.urllib.request.urlopen"
        ) as urlopen:
            result = get_security_advice(self.summary, user_consent=True)

        urlopen.assert_not_called()
        self.assertEqual(result.status, "missing_api_key")
        self.assertTrue(result.recommendations)
        self.assertEqual(result.source_label, "Local Security Recommendations")

    def test_timeout_uses_local_recommendations(self):
        with patch(
            "application.ai_security_advisor.urllib.request.urlopen",
            side_effect=TimeoutError,
        ):
            result = get_security_advice(self.summary, user_consent=True)

        self.assertEqual(result.status, "timeout")
        self.assertEqual(result.source_label, "Local Security Recommendations")

    def test_network_failure_uses_local_recommendations(self):
        with patch(
            "application.ai_security_advisor.urllib.request.urlopen",
            side_effect=URLError("network unavailable"),
        ):
            result = get_security_advice(self.summary, user_consent=True)

        self.assertEqual(result.status, "network_error")
        self.assertEqual(result.source_label, "Local Security Recommendations")

    def test_rate_limit_uses_local_recommendations(self):
        error = HTTPError(NVIDIA_NIM_ENDPOINT, 429, "limited", {}, None)
        with patch(
            "application.ai_security_advisor.urllib.request.urlopen",
            side_effect=error,
        ):
            result = get_security_advice(self.summary, user_consent=True)

        self.assertEqual(result.status, "rate_limited")
        self.assertEqual(result.source_label, "Local Security Recommendations")

    def test_authentication_errors_use_local_recommendations(self):
        for status_code in (401, 403):
            with self.subTest(status_code=status_code):
                error = HTTPError(
                    NVIDIA_NIM_ENDPOINT, status_code, "unauthorized", {}, None
                )
                with patch(
                    "application.ai_security_advisor.urllib.request.urlopen",
                    side_effect=error,
                ):
                    result = get_security_advice(
                        self.summary, user_consent=True
                    )

                self.assertEqual(result.status, "authentication_error")
                self.assertEqual(
                    result.source_label, "Local Security Recommendations"
                )

    def test_other_http_errors_use_local_recommendations(self):
        error = HTTPError(NVIDIA_NIM_ENDPOINT, 500, "server error", {}, None)
        with patch(
            "application.ai_security_advisor.urllib.request.urlopen",
            side_effect=error,
        ):
            result = get_security_advice(self.summary, user_consent=True)

        self.assertEqual(result.status, "http_error")

    def test_invalid_json_and_invalid_response_shapes_fall_back_locally(self):
        malformed_responses = (b"not-json", b'{"choices": []}')
        for body in malformed_responses:
            with self.subTest(body=body):
                response = MagicMock()
                response.getcode.return_value = 200
                response.read.return_value = body
                response.__enter__.return_value = response
                with patch(
                    "application.ai_security_advisor.urllib.request.urlopen",
                    return_value=response,
                ):
                    result = get_security_advice(
                        self.summary, user_consent=True
                    )

                self.assertEqual(result.status, "invalid_response")
                self.assertEqual(
                    result.source_label, "Local Security Recommendations"
                )

    def test_empty_or_excessive_recommendations_fall_back_locally(self):
        for content in (" \n ", "\n".join(f"{i}. advice" for i in range(7))):
            with self.subTest(content=content):
                with patch(
                    "application.ai_security_advisor.urllib.request.urlopen",
                    return_value=_response(content),
                ):
                    result = get_security_advice(
                        self.summary, user_consent=True
                    )

                self.assertEqual(result.status, "invalid_response")

    def test_local_recommendations_are_specific_to_the_summary(self):
        result = get_security_advice(self.summary)

        self.assertIsInstance(result, SecurityAdviceResult)
        joined = " ".join(result.recommendations)
        self.assertIn("weak", joined)
        self.assertIn("reused", joined)

    def test_empty_collection_has_a_local_recommendation(self):
        result = get_security_advice(analyze_password_entries([]))

        self.assertEqual(result.source_label, "Local Security Recommendations")
        self.assertIn("Save password entries", result.recommendations[0])

    def test_rejects_non_summary_input(self):
        with self.assertRaises(TypeError):
            get_security_advice({"total_passwords": 0})


if __name__ == "__main__":
    unittest.main()

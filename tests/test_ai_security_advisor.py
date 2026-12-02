"""Tests for the aggregate-only NVIDIA NIM security advisor."""

import json
import os
import ssl
import unittest
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError, URLError

from application.ai_security_advisor import (
    NVIDIA_NIM_ENDPOINT,
    NVIDIA_NIM_MODEL,
    REQUEST_TIMEOUT_SECONDS,
    SecurityAdviceResult,
    get_security_advice,
)
from application.password_entry_service import PasswordEntry
from application.security_analysis import analyze_password_entries


def _response(content, *, reasoning_content=None, finish_reason="stop"):
    response = MagicMock()
    response.getcode.return_value = 200
    message = {"content": content}
    if reasoning_content is not None:
        message["reasoning_content"] = reasoning_content
    response.read.return_value = json.dumps(
        {
            "choices": [
                {"message": message, "finish_reason": finish_reason}
            ]
        }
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
            NVIDIA_NIM_MODEL, "nvidia/nemotron-3.5-bolt-e4b"
        )
        self.assertEqual(
            result.recommendations,
            (
                "Replace weak passwords with unique passphrases.",
                "Enable multifactor authentication.",
            ),
        )
        request = urlopen.call_args.args[0]
        self.assertEqual(
            urlopen.call_args.kwargs["timeout"], REQUEST_TIMEOUT_SECONDS
        )
        self.assertEqual(REQUEST_TIMEOUT_SECONDS, 60)
        self.assertEqual(request.full_url, NVIDIA_NIM_ENDPOINT)
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.get_header("Authorization"), "Bearer test-key")
        payload = json.loads(request.data)
        self.assertEqual(payload["model"], NVIDIA_NIM_MODEL)
        self.assertEqual(payload["max_tokens"], 600)
        self.assertIs(payload["stream"], False)
        self.assertIs(
            payload["chat_template_kwargs"]["enable_thinking"], False
        )
        self.assertEqual(
            request.get_header("Content-type"), "application/json"
        )
        self.assertIn(
            "never exceed 300 words",
            payload["messages"][0]["content"],
        )
        self.assertIn(
            "3-5 concise",
            payload["messages"][0]["content"],
        )
        self.assertIn(
            "do not include an introduction",
            payload["messages"][0]["content"],
        )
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

    def test_extracts_documented_text_parts_and_ignores_reasoning_content(self):
        response = _response(
            [
                {"type": "text", "text": "1. Replace weak passwords."},
                {"type": "text", "text": "2. Use unique passwords."},
            ],
            reasoning_content="Private model reasoning is not advice.",
        )
        with patch(
            "application.ai_security_advisor.urllib.request.urlopen",
            return_value=response,
        ):
            result = get_security_advice(self.summary, user_consent=True)

        self.assertEqual(result.status, "success")
        self.assertEqual(
            result.recommendations,
            ("Replace weak passwords.", "Use unique passwords."),
        )
        self.assertEqual(result.http_status, 200)
        self.assertIn("content_type=array", result.diagnostic)
        self.assertIn("reasoning_chars=38", result.diagnostic)
        self.assertNotIn(
            "Replace weak passwords.", result.diagnostic
        )
        self.assertNotIn("Private model reasoning", result.diagnostic)

    def test_empty_content_reports_safe_structure_and_reasoning_diagnostics(self):
        reasoning = "Private reasoning text must not be surfaced."
        with patch(
            "application.ai_security_advisor.urllib.request.urlopen",
            return_value=_response(
                None,
                reasoning_content=reasoning,
                finish_reason="stop",
            ),
        ):
            result = get_security_advice(self.summary, user_consent=True)

        self.assertEqual(result.status, "invalid_response")
        self.assertEqual(result.http_status, 200)
        self.assertIn("response_structure=choices[0].message", result.diagnostic)
        self.assertIn("finish_reason=stop", result.diagnostic)
        self.assertIn("content_type=null", result.diagnostic)
        self.assertIn("content_chars=0", result.diagnostic)
        self.assertIn(
            f"reasoning_chars={len(reasoning)}", result.diagnostic
        )
        self.assertIn("issue=content_empty", result.diagnostic)
        self.assertNotIn(reasoning, result.diagnostic)

    def test_length_finish_reason_uses_local_fallback_with_safe_diagnostic(self):
        with patch(
            "application.ai_security_advisor.urllib.request.urlopen",
            return_value=_response(
                "1. Incomplete recommendation",
                finish_reason="length",
            ),
        ):
            result = get_security_advice(self.summary, user_consent=True)

        self.assertEqual(result.status, "invalid_response")
        self.assertIn("finish_reason=length", result.diagnostic)
        self.assertIn("content_chars=28", result.diagnostic)
        self.assertIn("issue=completion_truncated", result.diagnostic)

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

    def test_url_error_classifies_certificate_verification_failure(self):
        certificate_error = ssl.SSLCertVerificationError(
            1, "certificate verify failed"
        )
        with patch(
            "application.ai_security_advisor.urllib.request.urlopen",
            side_effect=URLError(certificate_error),
        ):
            result = get_security_advice(self.summary, user_consent=True)

        self.assertEqual(result.status, "ssl_certificate_error")
        self.assertEqual(
            result.diagnostic, "TLS certificate verification failed"
        )

    def test_url_error_classifies_tls_handshake_failure(self):
        tls_error = ssl.SSLError("TLS handshake failed")
        with patch(
            "application.ai_security_advisor.urllib.request.urlopen",
            side_effect=URLError(tls_error),
        ):
            result = get_security_advice(self.summary, user_consent=True)

        self.assertEqual(result.status, "tls_error")
        self.assertEqual(result.diagnostic, "TLS handshake failed")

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
                self.assertEqual(result.http_status, status_code)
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

        self.assertEqual(result.status, "service_error")
        self.assertEqual(result.http_status, 500)

    def test_http_errors_are_classified_with_exact_status(self):
        cases = ((402, "payment_required"), (404, "model_not_found"), (422, "invalid_request"))
        for status_code, expected_status in cases:
            with self.subTest(status_code=status_code):
                error = HTTPError(
                    NVIDIA_NIM_ENDPOINT, status_code, "request failed", {}, None
                )
                with patch(
                    "application.ai_security_advisor.urllib.request.urlopen",
                    side_effect=error,
                ):
                    result = get_security_advice(
                        self.summary, user_consent=True
                    )

                self.assertEqual(result.status, expected_status)
                self.assertEqual(result.http_status, status_code)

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

    def test_empty_recommendation_text_falls_back_locally(self):
        with patch(
            "application.ai_security_advisor.urllib.request.urlopen",
            return_value=_response(" \n "),
        ):
            result = get_security_advice(self.summary, user_consent=True)

        self.assertEqual(result.status, "invalid_response")

    def test_excess_markdown_items_keep_five_complete_recommendations(self):
        content = "\n".join(
            (
                "## Security Recommendations",
                "",
                "Here are some suggestions to improve your security.",
                "1. Use a password manager to create",
                "   strong unique passphrases.",
                "2) **Enable MFA** on important accounts.",
                "- Replace passwords reused across services.",
                "* Keep recovery details current.",
                "+ Review saved passwords regularly.",
                "6. Remove outdated credentials.",
                "7. Check account activity.",
            )
        )
        with patch(
            "application.ai_security_advisor.urllib.request.urlopen",
            return_value=_response(content),
        ):
            result = get_security_advice(self.summary, user_consent=True)

        self.assertEqual(result.status, "success")
        self.assertEqual(
            result.source_label, "AI Security Recommendations"
        )
        self.assertEqual(
            result.recommendations,
            (
                "Use a password manager to create strong unique passphrases.",
                "Enable MFA on important accounts.",
                "Replace passwords reused across services.",
                "Keep recovery details current.",
                "Review saved passwords regularly.",
            ),
        )

    def test_recommendations_are_capped_at_300_words(self):
        content = "\n".join(
            f"{index}. " + "action " * 60 for index in range(1, 6)
        )
        with patch(
            "application.ai_security_advisor.urllib.request.urlopen",
            return_value=_response(content),
        ):
            result = get_security_advice(self.summary, user_consent=True)

        self.assertEqual(result.status, "success")
        self.assertEqual(
            sum(len(recommendation.split()) for recommendation in result.recommendations),
            300,
        )

        content += "\n6. action"
        with patch(
            "application.ai_security_advisor.urllib.request.urlopen",
            return_value=_response(content),
        ):
            result = get_security_advice(self.summary, user_consent=True)

        self.assertEqual(result.status, "success")
        self.assertEqual(
            sum(
                len(recommendation.split())
                for recommendation in result.recommendations
            ),
            300,
        )

    def test_word_limit_keeps_only_whole_recommendations(self):
        first = " ".join(["advice"] * 299 + ["complete."])
        second = " ".join(["another"] * 10)
        content = f"1. {first}\n2. {second}"
        with patch(
            "application.ai_security_advisor.urllib.request.urlopen",
            return_value=_response(content),
        ):
            result = get_security_advice(self.summary, user_consent=True)

        self.assertEqual(result.status, "success")
        self.assertEqual(result.recommendations, (first,))
        self.assertEqual(len(result.recommendations[0].split()), 300)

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

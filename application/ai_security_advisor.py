"""Optional aggregate-only security advice using NVIDIA NIM."""

import http.client
import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass

from application.security_analysis import PasswordSecuritySummary


NVIDIA_NIM_ENDPOINT = "https://integrate.api.nvidia.com/v1/chat/completions"
NVIDIA_NIM_MODEL = "mistralai/mistral-large-4-1t-a52b"
REQUEST_TIMEOUT_SECONDS = 15
_MAX_RECOMMENDATION_LENGTH = 1000
_MAX_RECOMMENDATIONS = 6
_RECOMMENDATION_PREFIX = re.compile(r"^\s*(?:[-*]\s*|\d+[.)]\s*)")
_METRIC_NAMES = (
    "total_passwords",
    "weak_passwords",
    "moderate_passwords",
    "strong_passwords",
    "reused_password_groups",
    "passwords_in_reuse",
    "passwords_to_improve",
    "security_score",
)


@dataclass(frozen=True)
class SecurityAdviceResult:
    """Recommendations and provenance for an AI or local security review."""

    recommendations: tuple[str, ...]
    source_label: str
    status: str


def get_security_advice(
    summary: PasswordSecuritySummary, user_consent: bool = False
) -> SecurityAdviceResult:
    """Return AI advice only with explicit consent; otherwise use local advice.

    Only the explicitly listed aggregate metrics from ``summary`` are included
    in the NVIDIA NIM request. Entry records and their values are never accepted
    by this function or added to the request.
    """
    metrics = _validated_metrics(summary)
    if user_consent is not True:
        return _local_result(metrics, "consent_required")

    api_key = os.environ.get("NVIDIA_API_KEY")
    if not api_key or not api_key.strip():
        return _local_result(metrics, "missing_api_key")

    try:
        request = _build_request(metrics, api_key.strip())
    except ValueError:
        return _local_result(metrics, "invalid_configuration")

    try:
        with urllib.request.urlopen(
            request, timeout=REQUEST_TIMEOUT_SECONDS
        ) as response:
            status_code = response.getcode()
            if status_code < 200 or status_code >= 300:
                return _local_result(metrics, "http_error")
            response_body = response.read()
        recommendations = _parse_recommendations(response_body)
    except urllib.error.HTTPError as error:
        error.close()
        if error.code == 429:
            return _local_result(metrics, "rate_limited")
        if error.code in (401, 403):
            return _local_result(metrics, "authentication_error")
        if error.code in (408, 504):
            return _local_result(metrics, "timeout")
        return _local_result(metrics, "http_error")
    except TimeoutError:
        return _local_result(metrics, "timeout")
    except urllib.error.URLError as error:
        if isinstance(error.reason, TimeoutError):
            return _local_result(metrics, "timeout")
        return _local_result(metrics, "network_error")
    except (OSError, http.client.HTTPException):
        return _local_result(metrics, "network_error")
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError):
        return _local_result(metrics, "invalid_response")

    return SecurityAdviceResult(
        recommendations=recommendations,
        source_label="AI Security Recommendations",
        status="success",
    )


def _validated_metrics(summary: PasswordSecuritySummary) -> dict[str, int | None]:
    """Validate and copy only the approved numeric summary fields."""
    if not isinstance(summary, PasswordSecuritySummary):
        raise TypeError("A PasswordSecuritySummary is required.")

    metrics = {name: getattr(summary, name) for name in _METRIC_NAMES}
    for name in _METRIC_NAMES[:-1]:
        if type(metrics[name]) is not int or metrics[name] < 0:
            raise ValueError("The security summary contains invalid metrics.")

    score = metrics["security_score"]
    if score is not None and (
        type(score) is not int or not 0 <= score <= 100
    ):
        raise ValueError("The security summary contains an invalid score.")

    total = metrics["total_passwords"]
    if (
        metrics["weak_passwords"]
        + metrics["moderate_passwords"]
        + metrics["strong_passwords"]
        != total
        or metrics["passwords_in_reuse"] > total
        or metrics["passwords_to_improve"] > total
        or metrics["reused_password_groups"] > metrics["passwords_in_reuse"]
        or (total == 0) != (score is None)
    ):
        raise ValueError("The security summary contains inconsistent metrics.")

    return metrics


def _build_request(
    metrics: dict[str, int | None], api_key: str
) -> urllib.request.Request:
    """Construct a request containing only approved aggregate values."""
    body = json.dumps(
        {
            "model": NVIDIA_NIM_MODEL,
            "temperature": 0.2,
            "max_tokens": 500,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are a password-security advisor. Give up to five "
                        "concise, personalized, actionable recommendations "
                        "based only on the aggregate numeric metrics provided. "
                        "Do not request or infer passwords, usernames, account "
                        "descriptions, encryption keys, or individual records. "
                        "Use numbered recommendations."
                    ),
                },
                {
                    "role": "user",
                    "content": (
                        "Provide security recommendations for these aggregate "
                        "password-security metrics:\n"
                        + json.dumps(metrics, sort_keys=True)
                    ),
                },
            ],
        }
    ).encode("utf-8")
    return urllib.request.Request(
        NVIDIA_NIM_ENDPOINT,
        data=body,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )


def _parse_recommendations(response_body: bytes) -> tuple[str, ...]:
    response_data = json.loads(response_body)
    try:
        content = response_data["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as error:
        raise ValueError("The AI response has an invalid shape.") from error

    if not isinstance(content, str) or not content.strip() or len(content) > 5000:
        raise ValueError("The AI response has invalid recommendation text.")

    recommendations = []
    for line in content.splitlines():
        recommendation = _RECOMMENDATION_PREFIX.sub("", line).strip()
        if not recommendation:
            continue
        if len(recommendation) > _MAX_RECOMMENDATION_LENGTH:
            raise ValueError("An AI recommendation is too long.")
        recommendations.append(recommendation)
        if len(recommendations) > _MAX_RECOMMENDATIONS:
            raise ValueError("The AI returned too many recommendations.")

    if not recommendations:
        raise ValueError("The AI returned no recommendations.")
    return tuple(recommendations)


def _local_result(
    metrics: dict[str, int | None], status: str
) -> SecurityAdviceResult:
    """Create personalized, actionable advice without a network request."""
    recommendations = []
    if metrics["total_passwords"] == 0:
        recommendations.append(
            "Save password entries to run a security review of your collection."
        )
    else:
        if metrics["weak_passwords"]:
            recommendations.append(
                f"Replace the {metrics['weak_passwords']} weak "
                "password(s) with long, unique passphrases."
            )
        if metrics["moderate_passwords"]:
            recommendations.append(
                f"Strengthen the {metrics['moderate_passwords']} moderate "
                "password(s) using longer, less predictable combinations."
            )
        if metrics["reused_password_groups"]:
            recommendations.append(
                f"Change passwords in the {metrics['reused_password_groups']} "
                "reused group(s) so every account has a unique password."
            )
        if metrics["passwords_to_improve"] and not (
            metrics["weak_passwords"] or metrics["moderate_passwords"]
        ):
            recommendations.append(
                f"Review the {metrics['passwords_to_improve']} password(s) "
                "flagged for improvement, especially any reused passwords."
            )
        score = metrics["security_score"]
        if score is not None and score < 80:
            recommendations.append(
                "Prioritize the flagged entries and review the collection "
                f"again to improve its current security score of {score}/100."
            )
        if not recommendations:
            recommendations.append(
                "Keep using unique passwords and review your collection "
                "periodically."
            )

    return SecurityAdviceResult(
        recommendations=tuple(recommendations),
        source_label="Local Security Recommendations",
        status=status,
    )

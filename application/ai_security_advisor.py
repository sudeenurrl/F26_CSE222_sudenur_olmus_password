"""Optional aggregate-only security advice using NVIDIA NIM."""

import http.client
import json
import os
import re
import socket
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass

from application.security_analysis import PasswordSecuritySummary


NVIDIA_NIM_ENDPOINT = "https://integrate.api.nvidia.com/v1/chat/completions"
NVIDIA_NIM_MODEL = "nvidia/nemotron-3.5-bolt-e4b"
REQUEST_TIMEOUT_SECONDS = 60
_MAX_RECOMMENDATIONS = 5
_MAX_RECOMMENDATION_WORDS = 300
_RECOMMENDATION_PREFIX = re.compile(
    r"^\s*(?:(?:\d{1,3}[.)])|(?:recommendation\s+#?\d+[:.)]?)|[-*+•])(?:\s+(.*))?$",
    re.IGNORECASE,
)
_MARKDOWN_HEADING_PREFIX = re.compile(r"^\s{0,3}#{1,6}\s+")
_RECOMMENDATION_HEADING = re.compile(
    r"^(?:(?:ai|advisor|key|password|security)\s+)*(?:recommendations?|actions?|action plan|recommended actions?)[:.]?$",
    re.IGNORECASE,
)
_INTRODUCTION_PREFIX = re.compile(
    r"^(?:here(?:'s| are)\b|below are\b|the following\b|based on\b)",
    re.IGNORECASE,
)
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
    http_status: int | None = None
    diagnostic: str | None = None


class _InvalidAIResponse(ValueError):
    """A malformed or incomplete response with safe diagnostic metadata."""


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

    status_code = None
    try:
        with urllib.request.urlopen(
            request, timeout=REQUEST_TIMEOUT_SECONDS
        ) as response:
            status_code = response.getcode()
            if status_code < 200 or status_code >= 300:
                return _http_failure(metrics, status_code)
            response_body = response.read()
        recommendations, diagnostic = _parse_recommendations(
            response_body
        )
    except urllib.error.HTTPError as error:
        error.close()
        return _http_failure(metrics, error.code)
    except _InvalidAIResponse as error:
        return _local_result(
            metrics,
            "invalid_response",
            http_status=status_code,
            diagnostic=str(error),
        )
    except ssl.SSLCertVerificationError:
        return _local_result(
            metrics,
            "ssl_certificate_error",
            diagnostic="TLS certificate verification failed",
        )
    except ssl.SSLError:
        return _local_result(
            metrics,
            "tls_error",
            diagnostic="TLS handshake failed",
        )
    except TimeoutError:
        return _local_result(metrics, "timeout")
    except urllib.error.URLError as error:
        status, diagnostic = _classify_network_error(error.reason)
        return _local_result(metrics, status, diagnostic=diagnostic)
    except http.client.HTTPException as error:
        return _local_result(
            metrics,
            "protocol_error",
            diagnostic=type(error).__name__,
        )
    except OSError as error:
        status, diagnostic = _classify_network_error(error)
        return _local_result(metrics, status, diagnostic=diagnostic)
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError):
        return _local_result(metrics, "invalid_response")

    return SecurityAdviceResult(
        recommendations=recommendations,
        source_label="AI Security Recommendations",
        status="success",
        http_status=status_code,
        diagnostic=diagnostic,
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
            "max_tokens": 600,
            "stream": False,
            "chat_template_kwargs": {"enable_thinking": False},
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are a password-security advisor. Give 3-5 "
                        "concise, personalized, actionable recommendations "
                        "based only on the aggregate numeric metrics provided. "
                        "Return a numbered list, start directly with the first "
                        "recommendation, and do not include an introduction, "
                        "preamble, or heading. Aim for approximately 200-250 "
                        "words total and never exceed 300 words. "
                        "Do not request or infer passwords, usernames, account "
                        "descriptions, encryption keys, or individual records. "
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


def _parse_recommendations(
    response_body: bytes,
) -> tuple[tuple[str, ...], str]:
    try:
        response_data = json.loads(response_body)
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError) as error:
        raise _InvalidAIResponse(
            "response_structure=invalid_json; finish_reason=unavailable; "
            "message_fields=unavailable; content_type=unavailable; "
            "content_chars=0; reasoning_chars=0; issue=invalid_json"
        ) from error

    if not isinstance(response_data, dict):
        raise _InvalidAIResponse(
            "response_structure=unexpected_root; finish_reason=unavailable; "
            "message_fields=unavailable; content_type=unavailable; "
            "content_chars=0; reasoning_chars=0; issue=invalid_structure"
        )

    choices = response_data.get("choices")
    if not isinstance(choices, list) or not choices:
        raise _InvalidAIResponse(
            "response_structure=choices_missing; finish_reason=unavailable; "
            "message_fields=unavailable; content_type=unavailable; "
            "content_chars=0; reasoning_chars=0; issue=invalid_structure"
        )

    choice = choices[0]
    if not isinstance(choice, dict):
        raise _InvalidAIResponse(
            "response_structure=choices[0]_invalid; "
            "finish_reason=unavailable; message_fields=unavailable; "
            "content_type=unavailable; content_chars=0; reasoning_chars=0; "
            "issue=invalid_structure"
        )

    message = choice.get("message")
    if not isinstance(message, dict):
        diagnostic = _response_diagnostic(
            "choices[0].message_missing",
            choice.get("finish_reason"),
            None,
            None,
        )
        raise _InvalidAIResponse(f"{diagnostic}; issue=invalid_structure")

    content = message.get("content")
    reasoning_content = message.get("reasoning_content")
    diagnostic = _response_diagnostic(
        "choices[0].message",
        choice.get("finish_reason"),
        message,
        content,
        reasoning_content,
    )

    if choice.get("finish_reason") == "length":
        raise _InvalidAIResponse(
            f"{diagnostic}; issue=completion_truncated"
        )

    if isinstance(content, str):
        recommendation_text = content
    elif isinstance(content, list):
        text_parts = []
        for part in content:
            if (
                not isinstance(part, dict)
                or part.get("type") != "text"
                or not isinstance(part.get("text"), str)
            ):
                raise _InvalidAIResponse(
                    f"{diagnostic}; issue=invalid_content_parts"
                )
            text_parts.append(part["text"])
        recommendation_text = "\n".join(text_parts)
    elif content is None:
        recommendation_text = ""
    else:
        raise _InvalidAIResponse(
            f"{diagnostic}; issue=invalid_content_type"
        )

    if not recommendation_text.strip():
        raise _InvalidAIResponse(f"{diagnostic}; issue=content_empty")
    if len(recommendation_text) > 5000:
        raise _InvalidAIResponse(
            f"{diagnostic}; issue=content_too_long"
        )

    recommendation_items = _recommendation_items(recommendation_text)
    if not recommendation_items:
        raise _InvalidAIResponse(
            f"{diagnostic}; issue=no_recommendations"
        )

    recommendations = []
    word_count = 0
    for recommendation in recommendation_items:
        if len(recommendations) == _MAX_RECOMMENDATIONS:
            break
        recommendation_words = len(recommendation.split())
        if word_count + recommendation_words > _MAX_RECOMMENDATION_WORDS:
            if not recommendations:
                raise _InvalidAIResponse(
                    f"{diagnostic}; issue=word_limit_exceeded"
                )
            break
        recommendations.append(recommendation)
        word_count += recommendation_words
    if not recommendations:
        raise _InvalidAIResponse(f"{diagnostic}; issue=no_recommendations")
    return tuple(recommendations), diagnostic


def _recommendation_items(text: str) -> list[str]:
    items = []
    current_item = None
    has_marked_items = False

    for original_line in text.splitlines():
        line = original_line.strip()
        if not line:
            continue

        markdown_heading = bool(_MARKDOWN_HEADING_PREFIX.match(line))
        line = _MARKDOWN_HEADING_PREFIX.sub("", line).strip()
        line = re.sub(r"(\*\*|__)(.+?)\1", r"\2", line).strip()
        match = _RECOMMENDATION_PREFIX.match(line)
        if match:
            if current_item is not None:
                items.append(" ".join(current_item).strip())
            current_item = [(match.group(1) or "").strip()]
            has_marked_items = True
        elif markdown_heading or _RECOMMENDATION_HEADING.fullmatch(line):
            continue
        elif current_item is not None:
            current_item.append(line)

    if current_item is not None:
        items.append(" ".join(current_item).strip())
    if has_marked_items:
        return [item for item in items if item]

    paragraphs = re.split(r"\n\s*\n", text)
    items = []
    for paragraph in paragraphs:
        lines = []
        for original_line in paragraph.splitlines():
            line = _MARKDOWN_HEADING_PREFIX.sub(
                "", original_line.strip()
            ).strip()
            line = re.sub(r"(\*\*|__)(.+?)\1", r"\2", line).strip()
            if (
                not line
                or _RECOMMENDATION_HEADING.fullmatch(line)
                or _INTRODUCTION_PREFIX.match(line)
            ):
                continue
            lines.append(line)
        item = " ".join(lines).strip()
        if item:
            items.append(item)
    return items


def _response_diagnostic(
    response_structure: str,
    finish_reason: object,
    message: dict | None,
    content: object,
    reasoning_content: object = None,
) -> str:
    finish_reasons = {"stop", "length", "tool_calls"}
    finish_label = (
        finish_reason
        if isinstance(finish_reason, str) and finish_reason in finish_reasons
        else "none" if finish_reason is None else "other"
    )
    if isinstance(content, str):
        content_type = "string"
        content_chars = len(content)
    elif isinstance(content, list):
        content_type = "array"
        content_chars = sum(
            len(part.get("text", ""))
            for part in content
            if isinstance(part, dict) and isinstance(part.get("text"), str)
        )
    elif content is None:
        content_type = "null"
        content_chars = 0
    else:
        content_type = "other"
        content_chars = 0

    message_fields = (
        ",".join(
            field
            for field in (
                "role",
                "content",
                "reasoning_content",
                "tool_calls",
            )
            if field in message
        )
        if message is not None
        else "unavailable"
    )
    reasoning_chars = (
        len(reasoning_content)
        if isinstance(reasoning_content, str)
        else 0
    )
    return (
        f"response_structure={response_structure}; "
        f"finish_reason={finish_label}; message_fields={message_fields}; "
        f"content_type={content_type}; content_chars={content_chars}; "
        f"reasoning_chars={reasoning_chars}"
    )


def _http_failure(
    metrics: dict[str, int | None], status_code: int
) -> SecurityAdviceResult:
    if status_code in (401, 403):
        status = "authentication_error"
    elif status_code == 402:
        status = "payment_required"
    elif status_code == 404:
        status = "model_not_found"
    elif status_code in (400, 422):
        status = "invalid_request"
    elif status_code == 429:
        status = "rate_limited"
    elif status_code in (408, 504):
        status = "timeout"
    elif status_code >= 500:
        status = "service_error"
    else:
        status = "http_error"
    return _local_result(metrics, status, http_status=status_code)


def _classify_network_error(reason: object) -> tuple[str, str]:
    if isinstance(reason, ssl.SSLCertVerificationError):
        return "ssl_certificate_error", "TLS certificate verification failed"
    if isinstance(reason, ssl.SSLError):
        return "tls_error", "TLS handshake failed"
    if isinstance(reason, TimeoutError):
        return "timeout", "Connection timed out"
    if isinstance(reason, socket.gaierror):
        return "dns_error", "DNS lookup failed"
    if isinstance(reason, ConnectionError):
        return "connection_error", "TCP connection failed"
    if isinstance(reason, str):
        lowered_reason = reason.lower()
        if "timed out" in lowered_reason or "timeout" in lowered_reason:
            return "timeout", "Connection timed out"
        if "certificate verify failed" in lowered_reason:
            return "ssl_certificate_error", "TLS certificate verification failed"
        if "tunnel" in lowered_reason or "proxy" in lowered_reason:
            return "proxy_error", "Proxy connection failed"
    return "network_error", type(reason).__name__


def _local_result(
    metrics: dict[str, int | None],
    status: str,
    http_status: int | None = None,
    diagnostic: str | None = None,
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
        http_status=http_status,
        diagnostic=diagnostic,
    )

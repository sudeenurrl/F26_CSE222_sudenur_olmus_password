# Application Layer

This layer contains the application logic and use-case coordination.

## AI Security Advisor backend

`ai_security_advisor.get_security_advice()` accepts the aggregate
`PasswordSecuritySummary` returned by `security_analysis.analyze_password_entries`.
It makes no network request unless the caller explicitly passes
`user_consent=True`. When enabled, it sends only the summary's allowlisted
numeric metrics to NVIDIA NIM; saved entries, passwords, usernames,
descriptions, and encryption keys are never included.

Set `NVIDIA_API_KEY` in the application's environment to enable AI advice.
The backend uses the NVIDIA NIM chat-completions endpoint and model configured
in `ai_security_advisor.py`, and uses local, clearly labeled recommendations
when consent is absent, configuration is missing, or the AI service fails.
Automated tests mock the HTTP response and do not make real API calls.

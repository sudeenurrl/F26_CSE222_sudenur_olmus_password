# Application Layer

The application layer validates accounts and password entries, manages local
storage, analyzes password-security aggregates, and coordinates optional AI
recommendations.

## Accounts

`account_service.py` validates account creation and login. Usernames are
trimmed and unique without regard to case. Account passwords must contain at
least nine characters, including uppercase and lowercase letters and a digit.
The service stores a random salt and a PBKDF2-HMAC-SHA256 hash in
`data/accounts.json`; it does not store the account password in plaintext.

## Password-entry storage

`password_entry_service.py` validates and stores descriptions, usernames, and
passwords in `data/password_entries.json`. Descriptions must be nonblank and
unique after trimming and case-folding. Saves use a temporary file and verify
the encrypted result before replacing the existing file.

`password_entry_crypto.py` implements the project's custom, versioned
authenticated-encryption demonstration. It uses an HMAC-SHA256-derived XOR
keystream and an HMAC-SHA256 authentication tag. The service generates a
32-byte key and stores it separately as `data/password_entries.key` with
restrictive POSIX permissions where supported. Legacy plaintext JSON-array
entries are read and migrated to the encrypted format on the next save or
deletion. The key must remain available to decrypt existing entries.

This construction is for educational purposes only. It is not a reviewed
cryptographic standard and is not intended for production use.

## Local password analysis

`security_analysis.py` returns aggregate counts for weak, moderate, and strong
passwords, exact-value reuse, and entries flagged for improvement. It assigns
strength points of 0, 50, and 100 to weak, moderate, and strong entries, then
subtracts 20 multiplied by the fraction of entries using reused passwords. The
rounded score is bounded to 0–100; an empty collection has no score. The
analyzer does not persist or log the supplied entries.

## NVIDIA NIM Security Advisor

`ai_security_advisor.get_security_advice()` accepts the aggregate
`PasswordSecuritySummary` from `security_analysis.analyze_password_entries`.
It makes no network request without explicit user consent. With consent, it
sends only these numeric metrics to NVIDIA NIM:

- Total, weak, moderate, and strong password counts.
- Reused-password group count and number of entries in reused groups.
- Number of passwords flagged for improvement.
- The 0–100 security score, or no score for an empty collection.

The backend never accepts or sends individual records, saved passwords,
usernames, descriptions, or encryption keys. Configure `NVIDIA_API_KEY` in
the process environment to enable the optional request. The client uses
NVIDIA's `https://integrate.api.nvidia.com/v1/chat/completions` endpoint and
the `nvidia/nemotron-3.5-bolt-e4b` model (Nemotron 3.5 Bolt E4B), with a
60-second timeout and a maximum of 300 words in parsed recommendations.
NVIDIA API Trial Terms and quotas apply.

When consent is absent, configuration is missing, or the request or response
fails, the service returns clearly labeled local recommendations. Automated
tests mock API responses and do not make live requests.

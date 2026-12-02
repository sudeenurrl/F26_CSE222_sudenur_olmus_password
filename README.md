# CSE222 Password Manager — Milestone 5

A Python desktop password manager built with Tkinter. The project combines
local account authentication, encrypted password-entry storage, a graphical
interface with purple shield branding, and an optional AI Security Advisor.

## Features

### Accounts and login

- Create accounts with a trimmed, case-insensitively unique username.
- Require a password of at least nine characters containing an uppercase
  letter, a lowercase letter, and a digit; confirm it before account creation.
- Store account passwords as salted PBKDF2-HMAC-SHA256 hashes in
  `data/accounts.json` (150,000 iterations), not as plaintext.
- Verify credentials at login and clear the password field after a failed
  attempt.

### Password entries

- Save a description, username, and password after validating that every field
  is nonblank. Descriptions must be unique, ignoring case and surrounding
  whitespace.
- Search by description, ignoring case and surrounding whitespace; a match
  displays the description, username, and masked password in a read-only result
  area.
- Open **Display All** to see entries sorted by description, with passwords
  masked in the table.
- Delete a matched entry after a confirmation prompt.
- Reuse an existing Display All window. Its table refreshes after a successful
  save or deletion.

### Local storage and encryption

- Save encrypted password entries in `data/password_entries.json`.
- Generate and store the 32-byte encryption key separately in
  `data/password_entries.key`. On POSIX systems, the key file is created with
  restrictive file permissions.
- Encrypt fields using the project's HMAC-SHA256-derived XOR keystream and
  authenticate the encrypted document with an HMAC-SHA256 tag.
- Read supported legacy plaintext JSON-array data and migrate it to the
  encrypted format on the next save or deletion.
- Validate saved data and write through a temporary file; encrypted files are
  read back and verified before replacing the existing file.

### Security analysis and AI advice

- Analyze saved passwords locally for weak, moderate, and strong classifications,
  exact-value reuse, and entries flagged for improvement.
- Calculate a heuristic 0–100 security score. An empty collection has no score.
- Open the AI Security Advisor dashboard for the score, aggregate counts, and
  clearly labeled local recommendations.
- Optionally request recommendations from NVIDIA NIM using
  **Nemotron 3.5 Bolt E4B**. Set `NVIDIA_API_KEY` in the environment before
  launching to enable the optional request. NVIDIA API Trial Terms and service
  quotas apply.
- Require explicit consent before sending the following aggregate metrics:
  total, weak, moderate, and strong password counts; reused-password group and
  entry counts; passwords-to-improve count; and the security score.
- Never send saved passwords, usernames, descriptions, encryption keys, or
  individual credential records. Requests use HTTPS with certificate
  verification and run in a background worker so the GUI remains responsive.
- Show local recommendations if consent is declined, the key is unavailable,
  or the API request or response fails.

### Graphical interface

The application provides account creation and login dialogs, a post-login
password-entry screen, Search and Display All windows, and the AI Security
Advisor dashboard. The login and advisor screens reuse the project's purple
shield-and-lock branding. **Log Out** closes the advisor if it is open and
returns to the opening screen.

## Run the application

Use Python 3.10 or newer with Tkinter available. From the project directory:

```sh
python3 main.py
```

The opening screen provides account creation, login, and cancellation. The
application opens the login dialog on startup; canceling it returns to the
opening screen. The project uses Python's standard library and does not require
third-party packages.

To enable AI recommendations, configure `NVIDIA_API_KEY` in the environment
before starting the application. Do not put the key in source files or commit
it to version control.

## Run the automated tests

```sh
/usr/local/bin/python3 -B -m unittest discover -s tests -v
```

The test suite uses temporary storage and mocked API responses. It does not
make live NVIDIA API requests or access real saved credentials.

## Project structure

```text
main.py                              Application entry point
application/account_service.py       Account validation and authentication
application/password_entry_service.py  Encrypted local entry storage
application/password_entry_crypto.py  Educational encryption implementation
application/security_analysis.py     Local strength, reuse, and score analysis
application/ai_security_advisor.py   Optional aggregate-only NVIDIA NIM client
gui/main_window.py                   Opening and post-login screens
gui/security_advisor_gui.py          AI Security Advisor dashboard
gui/account_gui.py                   Account creation dialog
gui/login_gui.py                     Login dialog
data/                                Local account, entry, and key files
tests/                               Automated tests
```

## Limitations and security notes

- The password-entry encryption in `password_entry_crypto.py` is a custom
  educational construction, not a reviewed standard. Its HMAC-derived
  keystream and authentication design are not intended for production use and
  should not be relied on to protect valuable credentials.
- The encryption key is stored locally beside the encrypted entry file. Losing
  the key makes the saved entries unreadable; anyone who obtains both files may
  be able to access the entries. Backups and device security remain the user's
  responsibility.
- Password-strength classifications and the security score are heuristics, not
  guarantees that a password or account is secure.
- Local account and entry storage is intended for one running application
  instance at a time.

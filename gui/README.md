# Interface Layer (GUI)

The GUI is implemented with Python's standard-library Tkinter and ttk widgets.
It includes the account, login, password-entry, search, Display All, and AI
Security Advisor windows.

## Account and password-entry screens

The opening screen lets users create an account, log in, or cancel. Account
creation confirms the password and reports validation errors. The post-login
screen saves nonblank descriptions, usernames, and passwords through the
application storage service.

Search finds an entry by description and displays the matching description,
username, and masked password; the match ignores case and surrounding
whitespace. The Delete control is enabled for a match and requires confirmation
before removal. Display All shows entries sorted by description with passwords
masked. The window is reused when already open, and its table refreshes after a
successful save or deletion.

## Branding and AI Security Advisor

The login and post-login screens use the project's purple shield-and-lock
branding. `security_advisor_gui.py` reuses the purple logo in a dedicated
charcoal-and-purple dashboard. It analyzes saved entries locally and displays
the security score, password-strength and reuse counts, and recommendations.

The dashboard requests explicit consent before any aggregate metrics are sent
to NVIDIA NIM's Nemotron 3.5 Bolt E4B endpoint. It never sends passwords,
usernames, descriptions, encryption keys, or individual credential records.
AI requests run in a background worker; all Tkinter updates remain on the main
thread. Local recommendations are clearly labeled and remain available when
consent is declined, `NVIDIA_API_KEY` is missing, or the API is unavailable.

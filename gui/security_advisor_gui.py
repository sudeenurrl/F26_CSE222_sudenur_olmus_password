"""Tkinter dashboard for local and optional AI password-security advice."""

import logging
import os
import queue
from pathlib import Path
import threading
import tkinter as tk
from tkinter import messagebox, ttk

from application.ai_security_advisor import (
    SecurityAdviceResult,
    get_security_advice,
)
from application.password_entry_service import (
    PasswordEntryStorage,
    PasswordEntryStorageError,
)
from application.security_analysis import (
    PasswordSecuritySummary,
    analyze_password_entries,
)


PASSWORD_MANAGER_ADVISOR_LOGO = (
    Path(__file__).resolve().parent.parent
    / "assets"
    / "password_manager_logo_login.png"
)
MAIN_BACKGROUND = "#1e1e1e"
CARD_BACKGROUND = "#292929"
PRIMARY_TEXT = "#ffffff"
SECONDARY_TEXT = "#bdbdbd"
SELECTION_PURPLE = "#7c3aed"
LAVENDER_ACCENT = "#a78bfa"
POLL_INTERVAL_MS = 100
_ADVISOR_STATUS_MESSAGES = {
    "missing_api_key": "NVIDIA_API_KEY is not configured. Showing local recommendations.",
    "invalid_configuration": "NVIDIA API configuration is invalid",
    "authentication_error": "NVIDIA NIM rejected the configured API key",
    "payment_required": "NVIDIA API reports insufficient credits",
    "model_not_found": "NVIDIA NIM could not find the model or endpoint",
    "invalid_request": "NVIDIA NIM rejected the request format",
    "rate_limited": "NVIDIA NIM rate limit exceeded",
    "timeout": "NVIDIA NIM request timed out",
    "ssl_certificate_error": "TLS certificate verification failed",
    "tls_error": "TLS handshake failed",
    "dns_error": "DNS lookup failed",
    "connection_error": "TCP connection failed",
    "proxy_error": "Proxy connection failed",
    "protocol_error": "Invalid HTTP response",
    "network_error": "NVIDIA NIM could not be reached",
    "service_error": "NVIDIA NIM service error",
    "http_error": "NVIDIA NIM returned an HTTP error",
    "invalid_response": "NVIDIA NIM returned an invalid response",
}


class SecurityAdvisorGUI(tk.Toplevel):
    """Display aggregate security statistics and optional AI recommendations."""

    def __init__(self, parent, on_close=None):
        super().__init__(parent)
        self.parent = parent
        self.on_close = on_close
        self._closed = False
        self._summary = None
        self._local_result = None
        self._request_in_progress = False
        self._request_id = 0
        self._result_queue = queue.Queue()
        self._poll_after_id = None

        self.title("AI Security Advisor")
        self.geometry("860x700")
        self.minsize(800, 660)
        self.configure(background=MAIN_BACKGROUND)
        self.transient(parent)
        self.protocol("WM_DELETE_WINDOW", self.close)

        self._build_interface()
        self._refresh_analysis()
        self._poll_after_id = self.after(
            POLL_INTERVAL_MS, self._poll_ai_results
        )

    def _build_interface(self):
        """Create the branded dashboard using explicit dark-theme colors."""
        content = tk.Frame(
            self, background=MAIN_BACKGROUND, padx=24, pady=18
        )
        content.pack(expand=True, fill="both")
        content.columnconfigure(0, weight=1)

        header = tk.Frame(content, background=MAIN_BACKGROUND)
        header.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        self._logo_image = self._load_logo()
        if self._logo_image is not None:
            tk.Label(
                header,
                image=self._logo_image,
                background=MAIN_BACKGROUND,
                borderwidth=0,
            ).pack(side="left", padx=(0, 16))

        heading = tk.Frame(header, background=MAIN_BACKGROUND)
        heading.pack(side="left", anchor="center")
        tk.Label(
            heading,
            text="AI Security Advisor",
            font=("Arial", 25, "bold"),
            foreground=PRIMARY_TEXT,
            background=MAIN_BACKGROUND,
        ).pack(anchor="w")
        tk.Label(
            heading,
            text="Powered by NVIDIA NIM · Nemotron 3.5 Bolt E4B",
            font=("Arial", 11),
            foreground=LAVENDER_ACCENT,
            background=MAIN_BACKGROUND,
        ).pack(anchor="w", pady=(4, 0))

        self.total_label = tk.Label(
            content,
            text="Analyzed passwords: 0",
            font=("Arial", 11, "bold"),
            foreground=SECONDARY_TEXT,
            background=MAIN_BACKGROUND,
        )
        self.total_label.grid(row=1, column=0, sticky="w", pady=(0, 8))

        summary = tk.Frame(content, background=MAIN_BACKGROUND)
        summary.grid(row=2, column=0, sticky="ew", pady=(0, 16))
        summary.columnconfigure(1, weight=1)
        self.score_canvas = tk.Canvas(
            summary,
            width=172,
            height=172,
            background=MAIN_BACKGROUND,
            highlightthickness=0,
            borderwidth=0,
        )
        self.score_canvas.grid(row=0, column=0, rowspan=2, padx=(0, 18))

        statistics = tk.Frame(summary, background=MAIN_BACKGROUND)
        statistics.grid(row=0, column=1, sticky="nsew")
        for index in range(2):
            statistics.columnconfigure(index, weight=1, uniform="advisor_stat")
            statistics.rowconfigure(index, weight=1, uniform="advisor_stat")
        self.stat_labels = {}
        for index, (key, title) in enumerate(
            (
                ("weak_passwords", "WEAK"),
                ("moderate_passwords", "MODERATE"),
                ("strong_passwords", "STRONG"),
                ("passwords_in_reuse", "REUSED PASSWORDS"),
            )
        ):
            card = tk.Frame(
                statistics,
                background=CARD_BACKGROUND,
                padx=16,
                pady=12,
                highlightthickness=1,
                highlightbackground="#3b3348",
            )
            card.grid(
                row=index // 2,
                column=index % 2,
                sticky="nsew",
                padx=(0, 10) if index % 2 == 0 else (0, 0),
                pady=(0, 10) if index < 2 else (0, 0),
            )
            tk.Label(
                card,
                text=title,
                font=("Arial", 9, "bold"),
                foreground=LAVENDER_ACCENT,
                background=CARD_BACKGROUND,
            ).pack(anchor="w")
            value = tk.Label(
                card,
                text="0",
                font=("Arial", 23, "bold"),
                foreground=PRIMARY_TEXT,
                background=CARD_BACKGROUND,
            )
            value.pack(anchor="w", pady=(4, 0))
            self.stat_labels[key] = value

        section_header = tk.Frame(content, background=MAIN_BACKGROUND)
        section_header.grid(row=3, column=0, sticky="ew", pady=(0, 8))
        section_header.columnconfigure(0, weight=1)
        tk.Label(
            section_header,
            text="Security Recommendations",
            font=("Arial", 15, "bold"),
            foreground=PRIMARY_TEXT,
            background=MAIN_BACKGROUND,
        ).grid(row=0, column=0, sticky="w")
        self.source_label = tk.Label(
            section_header,
            text="Local Security Recommendations",
            font=("Arial", 9, "bold"),
            foreground=LAVENDER_ACCENT,
            background=MAIN_BACKGROUND,
        )
        self.source_label.grid(row=0, column=1, sticky="e")

        recommendation_frame = tk.Frame(
            content,
            background=CARD_BACKGROUND,
            highlightthickness=1,
            highlightbackground="#3b3348",
        )
        recommendation_frame.grid(
            row=4, column=0, sticky="nsew", pady=(0, 14)
        )
        content.rowconfigure(4, weight=1)
        recommendation_frame.rowconfigure(0, weight=1)
        recommendation_frame.columnconfigure(0, weight=1)
        self.recommendation_text = tk.Text(
            recommendation_frame,
            height=8,
            wrap="word",
            state="disabled",
            background=CARD_BACKGROUND,
            foreground=PRIMARY_TEXT,
            insertbackground=PRIMARY_TEXT,
            selectbackground=SELECTION_PURPLE,
            selectforeground=PRIMARY_TEXT,
            font=("Arial", 11),
            relief="flat",
            padx=14,
            pady=12,
        )
        self.recommendation_text.grid(row=0, column=0, sticky="nsew")
        self.recommendation_scrollbar = ttk.Scrollbar(
            recommendation_frame,
            orient="vertical",
            command=self.recommendation_text.yview,
        )
        self.recommendation_text.configure(
            yscrollcommand=self.recommendation_scrollbar.set
        )
        self.recommendation_scrollbar.grid(row=0, column=1, sticky="ns")

        controls = tk.Frame(content, background=MAIN_BACKGROUND)
        controls.grid(row=5, column=0, sticky="ew")
        controls.columnconfigure(0, weight=1)
        self.generate_button = ttk.Button(
            controls,
            text="Generate AI Recommendations",
            command=self._generate_ai_recommendations,
            width=30,
            state="disabled",
        )
        self.generate_button.grid(row=0, column=0, sticky="w")
        ttk.Button(
            controls, text="Refresh Analysis", command=self._refresh_analysis
        ).grid(row=0, column=1, padx=(10, 8))
        ttk.Button(controls, text="Close", command=self.close).grid(
            row=0, column=2
        )

        tk.Label(
            content,
            text="Your actual passwords never leave your device.",
            font=("Arial", 9),
            foreground=SECONDARY_TEXT,
            background=MAIN_BACKGROUND,
        ).grid(row=6, column=0, sticky="w", pady=(12, 0))

    @staticmethod
    def _load_logo():
        """Load the pre-antialiased purple shield asset at its native resolution."""
        try:
            return tk.PhotoImage(file=str(PASSWORD_MANAGER_ADVISOR_LOGO))
        except (OSError, tk.TclError) as error:
            logging.getLogger(__name__).warning(
                "Could not load AI Security Advisor logo from %s: %s",
                PASSWORD_MANAGER_ADVISOR_LOGO,
                error,
            )
            return None

    def _render_summary(self, summary: PasswordSecuritySummary | None):
        """Update the score visualization and count cards from local analysis."""
        if summary is None:
            self.total_label.configure(text="Analyzed passwords: unavailable")
            for label in self.stat_labels.values():
                label.configure(text="—")
            score = None
        else:
            self.total_label.configure(
                text=f"Analyzed passwords: {summary.total_passwords}"
            )
            for key, label in self.stat_labels.items():
                label.configure(text=str(getattr(summary, key)))
            score = summary.security_score

        canvas = self.score_canvas
        canvas.delete("all")
        canvas.create_oval(
            20,
            20,
            152,
            152,
            outline="#3b3348",
            width=10,
        )
        if score is not None and score > 0:
            canvas.create_arc(
                20,
                20,
                152,
                152,
                start=90,
                extent=-359.9 if score == 100 else -(score * 3.6),
                style="arc",
                outline=SELECTION_PURPLE,
                width=10,
            )
        canvas.create_text(
            86,
            75,
            text="—" if score is None else str(score),
            fill=PRIMARY_TEXT,
            font=("Arial", 30, "bold"),
        )
        canvas.create_text(
            86,
            108,
            text="No data" if score is None else "Security score",
            fill=SECONDARY_TEXT,
            font=("Arial", 9),
        )

    def _refresh_analysis(self):
        """Reload saved entries and refresh all statistics and local advice."""
        if self._closed:
            return
        self._request_id += 1
        try:
            entries = PasswordEntryStorage().entries
            summary = analyze_password_entries(entries)
            local_result = get_security_advice(summary)
        except (PasswordEntryStorageError, ValueError) as error:
            self._summary = None
            self._local_result = None
            self._render_summary(None)
            self._display_recommendations(
                "Analysis unavailable",
                (f"Saved password entries could not be analyzed: {error}",),
            )
            self._update_generate_button()
            return

        self._summary = summary
        self._local_result = local_result
        self._render_summary(summary)
        self._display_result(local_result)
        self._update_generate_button()

    def _generate_ai_recommendations(self):
        """Request consent, then run the advisor away from the GUI thread."""
        if self._closed or self._request_in_progress or self._summary is None:
            return
        if not os.environ.get("NVIDIA_API_KEY", "").strip():
            result = get_security_advice(self._summary, user_consent=True)
            self._display_result(result)
            return

        consent = messagebox.askyesno(
            "Share aggregate security metrics?",
            "To generate AI recommendations, the following aggregate metrics "
            "will be sent to NVIDIA NIM: total password count, weak/moderate/"
            "strong counts, reused-password group and entry counts, count of "
            "passwords flagged for improvement, and the 0–100 security score "
            "(or no score for an empty collection).\n\n"
            "Actual passwords, usernames, descriptions, encryption keys, and "
            "individual credential records are never sent. Do you consent?",
            parent=self,
        )
        if not consent:
            local_recommendations = (
                self._local_result.recommendations
                if self._local_result is not None
                else ()
            )
            self._display_recommendations(
                "Local Security Recommendations",
                ("No metrics were sent because consent was not granted.",)
                + local_recommendations,
            )
            return

        self._request_in_progress = True
        self._request_id += 1
        request_id = self._request_id
        summary = self._summary
        self._update_generate_button()
        self._display_recommendations(
            "AI Security Recommendations",
            ("Generating recommendations with NVIDIA NIM…",),
        )
        self.update_idletasks()
        threading.Thread(
            target=self._request_ai_advice,
            args=(request_id, summary),
            name="security-advisor-request",
            daemon=True,
        ).start()

    def _request_ai_advice(
        self, request_id: int, summary: PasswordSecuritySummary
    ):
        """Run the network request in a worker and publish only to the queue."""
        result = get_security_advice(summary, user_consent=True)
        self._result_queue.put((request_id, result))

    def _poll_ai_results(self):
        """Apply completed worker results on Tk's main thread only."""
        self._poll_after_id = None
        while True:
            try:
                request_id, result = self._result_queue.get_nowait()
            except queue.Empty:
                break
            if self._closed:
                continue
            if request_id != self._request_id:
                if self._request_in_progress:
                    self._request_in_progress = False
                    self._update_generate_button()
                continue
            self._request_in_progress = False
            self._display_result(result)
            self._update_generate_button()

        if not self._closed:
            self._poll_after_id = self.after(
                POLL_INTERVAL_MS, self._poll_ai_results
            )

    def _display_result(self, result: SecurityAdviceResult):
        recommendations = result.recommendations
        status_message = _ADVISOR_STATUS_MESSAGES.get(result.status)
        if status_message:
            if result.http_status is not None:
                status_message += f" (HTTP {result.http_status})"
            if result.diagnostic and result.diagnostic not in status_message:
                status_message += f": {result.diagnostic}"
            recommendations = (
                f"{status_message}. Showing local recommendations.",
            ) + recommendations
        self._display_recommendations(
            result.source_label, recommendations
        )

    def _display_recommendations(self, source_label: str, recommendations):
        """Replace read-only recommendation text and its provenance label."""
        self.source_label.configure(text=source_label)
        self.recommendation_text.configure(state="normal")
        self.recommendation_text.delete("1.0", "end")
        self.recommendation_text.insert(
            "1.0",
            "\n\n".join(
                f"{index}. {recommendation}"
                for index, recommendation in enumerate(recommendations, 1)
            ),
        )
        self.recommendation_text.configure(state="disabled")

    def _update_generate_button(self):
        enabled = not self._closed and self._summary is not None
        if self._request_in_progress:
            enabled = False
        self.generate_button.configure(state="normal" if enabled else "disabled")

    def close(self):
        """Invalidate outstanding work and close this window safely."""
        if self._closed:
            return
        self._closed = True
        self._request_id += 1
        if self._poll_after_id is not None:
            try:
                self.after_cancel(self._poll_after_id)
            except tk.TclError:
                pass
            self._poll_after_id = None
        self.destroy()
        if self.on_close is not None:
            self.on_close(self)

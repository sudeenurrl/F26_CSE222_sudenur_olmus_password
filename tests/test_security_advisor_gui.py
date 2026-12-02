"""Tests for the AI Security Advisor dashboard without opening Tk windows."""

import queue
import os
import unittest
from types import MethodType, SimpleNamespace
from unittest.mock import Mock, patch
import tkinter as tk

from application.ai_security_advisor import SecurityAdviceResult
from application.password_entry_service import (
    PasswordEntry,
    PasswordEntryStorageError,
)
from application.security_analysis import analyze_password_entries
from gui import main_window, security_advisor_gui
from gui.main_window import MainWindow
from gui.security_advisor_gui import SecurityAdvisorGUI


def _sample_entries():
    return [
        PasswordEntry("Fictional weak", "fake-user-1", "password"),
        PasswordEntry("Fictional moderate", "fake-user-2", "SummerLake9"),
        PasswordEntry("Fictional strong", "fake-user-3", "Violet!Harbor72"),
        PasswordEntry("Fictional reused", "fake-user-4", "Violet!Harbor72"),
    ]


def _dashboard_stub(**overrides):
    attributes = {
        "_closed": False,
        "_summary": analyze_password_entries(_sample_entries()),
        "_request_in_progress": False,
        "_request_id": 0,
        "_local_result": SecurityAdviceResult(
            ("Use unique passwords.",),
            "Local Security Recommendations",
            "consent_required",
        ),
        "_result_queue": queue.Queue(),
        "_poll_after_id": "poll-id",
        "_render_summary": Mock(),
        "_display_result": Mock(),
        "_display_recommendations": Mock(),
        "_update_generate_button": Mock(),
        "generate_button": Mock(),
        "destroy": Mock(),
        "after_cancel": Mock(),
        "after": Mock(return_value="next-poll"),
        "on_close": Mock(),
    }
    attributes.update(overrides)
    dashboard = SimpleNamespace(**attributes)
    for method_name in (
        "_generate_ai_recommendations",
        "_poll_ai_results",
        "_request_ai_advice",
        "_refresh_analysis",
        "close",
    ):
        if not hasattr(dashboard, method_name):
            setattr(
                dashboard,
                method_name,
                MethodType(getattr(SecurityAdvisorGUI, method_name), dashboard),
            )
    return dashboard


class SecurityAdvisorGUITests(unittest.TestCase):
    def test_dashboard_is_a_dedicated_toplevel_and_analyzes_on_open(self):
        parent = Mock()
        with patch.object(tk.Toplevel, "__init__", return_value=None), patch.object(
            SecurityAdvisorGUI, "title"
        ) as title, patch.object(SecurityAdvisorGUI, "geometry") as geometry, patch.object(
            SecurityAdvisorGUI, "minsize"
        ), patch.object(SecurityAdvisorGUI, "configure"), patch.object(
            SecurityAdvisorGUI, "transient"
        ), patch.object(SecurityAdvisorGUI, "protocol") as protocol, patch.object(
            SecurityAdvisorGUI, "_build_interface"
        ) as build, patch.object(
            SecurityAdvisorGUI, "_refresh_analysis"
        ) as refresh, patch.object(
            SecurityAdvisorGUI, "after", return_value="poll-id"
        ):
            dashboard = SecurityAdvisorGUI(parent)

        self.assertTrue(issubclass(SecurityAdvisorGUI, tk.Toplevel))
        self.assertIs(dashboard.parent, parent)
        title.assert_called_once_with("AI Security Advisor")
        geometry.assert_called_once_with("860x700")
        protocol.assert_called_once_with("WM_DELETE_WINDOW", dashboard.close)
        build.assert_called_once_with()
        refresh.assert_called_once_with()

    def test_interface_uses_dark_purple_theme_and_readable_ai_button(self):
        dashboard = SimpleNamespace(
            _load_logo=Mock(return_value=Mock()),
            _generate_ai_recommendations=Mock(),
            _refresh_analysis=Mock(),
            close=Mock(),
        )
        labels = []
        text_widgets = []
        buttons = []

        def capture_label(_parent, **options):
            labels.append(options)
            return Mock()

        def capture_text(_parent, **options):
            widget = Mock()
            widget.options = options
            text_widgets.append(widget)
            return widget

        def capture_button(_parent, **options):
            widget = Mock()
            widget.options = options
            buttons.append(widget)
            return widget

        with patch(
            "gui.security_advisor_gui.tk.Frame", side_effect=lambda *a, **k: Mock()
        ), patch(
            "gui.security_advisor_gui.tk.Label", side_effect=capture_label
        ), patch(
            "gui.security_advisor_gui.tk.Canvas", return_value=Mock()
        ), patch(
            "gui.security_advisor_gui.tk.Text", side_effect=capture_text
        ), patch(
            "gui.security_advisor_gui.tk.Button"
        ) as classic_button, patch(
            "gui.security_advisor_gui.ttk.Scrollbar", return_value=Mock()
        ), patch(
            "gui.security_advisor_gui.ttk.Button", side_effect=capture_button
        ):
            SecurityAdvisorGUI._build_interface(dashboard)

        classic_button.assert_not_called()
        self.assertEqual(
            security_advisor_gui.MAIN_BACKGROUND, "#1e1e1e"
        )
        self.assertIn(
            "Powered by NVIDIA NIM · Nemotron 3.5 Bolt E4B",
            [label.get("text") for label in labels],
        )
        self.assertIn(
            "Your actual passwords never leave your device.",
            [label.get("text") for label in labels],
        )
        ai_button = next(
            button
            for button in buttons
            if button.options.get("text") == "Generate AI Recommendations"
        )
        self.assertEqual(ai_button.options["state"], "disabled")
        self.assertEqual(ai_button.options["width"], 30)
        self.assertNotIn("background", ai_button.options)
        self.assertNotIn("foreground", ai_button.options)
        self.assertIs(
            ai_button.options["command"], dashboard._generate_ai_recommendations
        )
        self.assertEqual(text_widgets[0].options["state"], "disabled")
        self.assertEqual(
            text_widgets[0].options["background"], "#292929"
        )

    def test_logo_loader_reuses_the_existing_antialiased_purple_asset(self):
        logo = Mock()
        with patch(
            "gui.security_advisor_gui.tk.PhotoImage", return_value=logo
        ) as photo_image:
            loaded = SecurityAdvisorGUI._load_logo()

        self.assertEqual(
            security_advisor_gui.PASSWORD_MANAGER_ADVISOR_LOGO,
            main_window.PASSWORD_MANAGER_LOGO.parent
            / "password_manager_logo_login.png",
        )
        photo_image.assert_called_once_with(
            file=str(security_advisor_gui.PASSWORD_MANAGER_ADVISOR_LOGO)
        )
        self.assertIs(loaded, logo)

    def test_statistics_and_score_use_real_aggregate_analysis(self):
        summary = analyze_password_entries(_sample_entries())
        dashboard = SimpleNamespace(
            total_label=Mock(),
            stat_labels={
                key: Mock()
                for key in (
                    "weak_passwords",
                    "moderate_passwords",
                    "strong_passwords",
                    "passwords_in_reuse",
                )
            },
            score_canvas=Mock(),
        )

        SecurityAdvisorGUI._render_summary(dashboard, summary)

        dashboard.total_label.configure.assert_called_once_with(
            text=f"Analyzed passwords: {summary.total_passwords}"
        )
        for key, label in dashboard.stat_labels.items():
            label.configure.assert_called_once_with(
                text=str(getattr(summary, key))
            )
        score_text = [
            call.kwargs["text"]
            for call in dashboard.score_canvas.create_text.call_args_list
        ]
        self.assertIn(str(summary.security_score), score_text)

    def test_empty_storage_shows_no_misleading_score_and_local_advice(self):
        dashboard = _dashboard_stub()
        dashboard.stat_labels = {
            "weak_passwords": Mock(),
            "moderate_passwords": Mock(),
            "strong_passwords": Mock(),
            "passwords_in_reuse": Mock(),
        }
        dashboard.total_label = Mock()
        dashboard.score_canvas = Mock()
        dashboard._render_summary = MethodType(
            SecurityAdvisorGUI._render_summary, dashboard
        )
        local_advice = SecurityAdviceResult(
            ("Save password entries to run a review.",),
            "Local Security Recommendations",
            "consent_required",
        )

        with patch(
            "gui.security_advisor_gui.PasswordEntryStorage",
            return_value=SimpleNamespace(entries=[]),
        ), patch(
            "gui.security_advisor_gui.get_security_advice",
            return_value=local_advice,
        ) as advisor:
            SecurityAdvisorGUI._refresh_analysis(dashboard)

        self.assertEqual(dashboard._summary.total_passwords, 0)
        self.assertIsNone(dashboard._summary.security_score)
        dashboard.total_label.configure.assert_called_once_with(
            text="Analyzed passwords: 0"
        )
        score_text = [
            call.kwargs["text"]
            for call in dashboard.score_canvas.create_text.call_args_list
        ]
        self.assertIn("—", score_text)
        advisor.assert_called_once_with(dashboard._summary)
        dashboard._display_result.assert_called_once_with(local_advice)

    def test_storage_errors_are_shown_without_claiming_an_empty_collection(self):
        dashboard = _dashboard_stub()
        dashboard.total_label = Mock()
        dashboard.stat_labels = {
            key: Mock()
            for key in (
                "weak_passwords",
                "moderate_passwords",
                "strong_passwords",
                "passwords_in_reuse",
            )
        }
        dashboard.score_canvas = Mock()
        dashboard._render_summary = MethodType(
            SecurityAdvisorGUI._render_summary, dashboard
        )
        with patch(
            "gui.security_advisor_gui.PasswordEntryStorage",
            side_effect=PasswordEntryStorageError("saved data is unreadable"),
        ):
            SecurityAdvisorGUI._refresh_analysis(dashboard)

        self.assertIsNone(dashboard._summary)
        dashboard._display_recommendations.assert_called_once()
        self.assertEqual(
            dashboard._display_recommendations.call_args.args[0],
            "Analysis unavailable",
        )
        dashboard.total_label.configure.assert_called_once_with(
            text="Analyzed passwords: unavailable"
        )
        dashboard.generate_button.configure.assert_not_called()
        dashboard._update_generate_button.assert_called_once()

    def test_consent_prompt_discloses_metrics_and_declining_sends_nothing(self):
        dashboard = _dashboard_stub()
        with patch.dict(os.environ, {"NVIDIA_API_KEY": "fictional-test-key"}), patch(
            "gui.security_advisor_gui.messagebox.askyesno", return_value=False
        ) as consent, patch(
            "gui.security_advisor_gui.threading.Thread"
        ) as thread:
            SecurityAdvisorGUI._generate_ai_recommendations(dashboard)

        consent.assert_called_once()
        prompt = consent.call_args.args[1]
        for aggregate in (
            "total password count",
            "weak/moderate/strong counts",
            "security score",
            "Actual passwords, usernames, descriptions, encryption keys",
        ):
            self.assertIn(aggregate, prompt)
        thread.assert_not_called()
        self.assertIn(
            "No metrics were sent",
            dashboard._display_recommendations.call_args.args[1][0],
        )

    def test_consent_starts_background_worker_with_immutable_summary(self):
        dashboard = _dashboard_stub(update_idletasks=Mock())
        with patch.dict(os.environ, {"NVIDIA_API_KEY": "fictional-test-key"}), patch(
            "gui.security_advisor_gui.messagebox.askyesno", return_value=True
        ), patch("gui.security_advisor_gui.threading.Thread") as thread_class:
            SecurityAdvisorGUI._generate_ai_recommendations(dashboard)

        thread_class.assert_called_once()
        self.assertTrue(thread_class.call_args.kwargs["daemon"])
        self.assertEqual(
            thread_class.call_args.kwargs["args"],
            (dashboard._request_id, dashboard._summary),
        )
        thread_class.return_value.start.assert_called_once()
        self.assertTrue(dashboard._request_in_progress)
        self.assertEqual(dashboard._update_generate_button.call_count, 1)
        dashboard._display_recommendations.assert_called_once_with(
            "AI Security Recommendations",
            ("Generating recommendations with NVIDIA NIM…",),
        )
        dashboard.update_idletasks.assert_called_once_with()

    def test_missing_api_key_shows_local_fallback_without_consent_or_worker(self):
        dashboard = _dashboard_stub()
        dashboard._display_result = MethodType(
            SecurityAdvisorGUI._display_result, dashboard
        )
        fallback = SecurityAdviceResult(
            ("Use long unique passwords.",),
            "Local Security Recommendations",
            "missing_api_key",
        )
        with patch.dict(os.environ, {}, clear=True), patch(
            "gui.security_advisor_gui.get_security_advice",
            return_value=fallback,
        ) as advisor, patch(
            "gui.security_advisor_gui.messagebox.askyesno"
        ) as consent, patch(
            "gui.security_advisor_gui.threading.Thread"
        ) as thread:
            SecurityAdvisorGUI._generate_ai_recommendations(dashboard)

        advisor.assert_called_once_with(
            dashboard._summary, user_consent=True
        )
        consent.assert_not_called()
        thread.assert_not_called()
        dashboard._display_recommendations.assert_called_once()
        self.assertEqual(
            dashboard._display_recommendations.call_args.args[0],
            "Local Security Recommendations",
        )
        self.assertIn(
            "NVIDIA_API_KEY is not configured",
            dashboard._display_recommendations.call_args.args[1][0],
        )

    def test_worker_calls_existing_advisor_and_queues_result(self):
        dashboard = _dashboard_stub()
        expected = SecurityAdviceResult(
            ("Use unique passwords.",),
            "AI Security Recommendations",
            "success",
        )
        with patch(
            "gui.security_advisor_gui.get_security_advice",
            return_value=expected,
        ) as advisor:
            SecurityAdvisorGUI._request_ai_advice(
                dashboard, 19, dashboard._summary
            )

        advisor.assert_called_once_with(dashboard._summary, user_consent=True)
        self.assertEqual(
            dashboard._result_queue.get_nowait(), (19, expected)
        )

    def test_ai_success_is_applied_by_main_thread_poll(self):
        dashboard = _dashboard_stub(_request_id=7, _request_in_progress=True)
        result = SecurityAdviceResult(
            ("Change reused passwords.",),
            "AI Security Recommendations",
            "success",
        )
        dashboard._result_queue.put((7, result))

        SecurityAdvisorGUI._poll_ai_results(dashboard)

        dashboard._display_result.assert_called_once_with(result)
        dashboard._update_generate_button.assert_called_once_with()
        self.assertFalse(dashboard._request_in_progress)
        dashboard.after.assert_called_once()

    def test_local_fallback_remains_clearly_labeled(self):
        dashboard = _dashboard_stub(_request_id=2, _request_in_progress=True)
        fallback = SecurityAdviceResult(
            ("Use longer unique passwords.",),
            "Local Security Recommendations",
            "missing_api_key",
        )
        dashboard._result_queue.put((2, fallback))

        SecurityAdvisorGUI._poll_ai_results(dashboard)

        dashboard._display_result.assert_called_once_with(fallback)
        self.assertEqual(
            fallback.source_label, "Local Security Recommendations"
        )

    def test_fallback_status_explains_why_local_advice_is_shown(self):
        dashboard = _dashboard_stub()
        fallback = SecurityAdviceResult(
            ("Use unique passwords.",),
            "Local Security Recommendations",
            "missing_api_key",
        )

        SecurityAdvisorGUI._display_result(dashboard, fallback)

        source_label, recommendations = (
            dashboard._display_recommendations.call_args.args
        )
        self.assertIn("Local Security Recommendations", source_label)
        self.assertIn("NVIDIA_API_KEY is not configured", recommendations[0])
        self.assertEqual(recommendations[1:], fallback.recommendations)

    def test_api_failure_displays_exact_http_status_with_local_fallback(self):
        dashboard = _dashboard_stub()
        fallback = SecurityAdviceResult(
            ("Use unique passwords.",),
            "Local Security Recommendations",
            "authentication_error",
            http_status=401,
        )

        SecurityAdvisorGUI._display_result(dashboard, fallback)

        source_label, recommendations = (
            dashboard._display_recommendations.call_args.args
        )
        self.assertEqual(source_label, "Local Security Recommendations")
        self.assertIn("HTTP 401", recommendations[0])
        self.assertIn("Showing local recommendations", recommendations[0])

    def test_ttk_button_changes_only_between_native_enabled_states(self):
        dashboard = SimpleNamespace(
            _closed=False,
            _summary=analyze_password_entries(_sample_entries()),
            _request_in_progress=False,
            generate_button=Mock(),
        )

        SecurityAdvisorGUI._update_generate_button(dashboard)
        dashboard.generate_button.configure.assert_called_once_with(state="normal")

        dashboard._request_in_progress = True
        SecurityAdvisorGUI._update_generate_button(dashboard)
        self.assertEqual(
            dashboard.generate_button.configure.call_args_list[-1].kwargs,
            {"state": "disabled"},
        )

    def test_duplicate_requests_are_blocked_while_a_request_is_active(self):
        dashboard = _dashboard_stub(_request_in_progress=True)
        with patch(
            "gui.security_advisor_gui.messagebox.askyesno"
        ) as consent, patch("gui.security_advisor_gui.threading.Thread") as thread:
            SecurityAdvisorGUI._generate_ai_recommendations(dashboard)

        consent.assert_not_called()
        thread.assert_not_called()

    def test_refresh_invalidates_pending_results_without_starting_duplicates(self):
        dashboard = _dashboard_stub(_request_id=8, _request_in_progress=True)
        dashboard._display_result = Mock()
        entries = _sample_entries()
        summary = analyze_password_entries(entries)
        with patch(
            "gui.security_advisor_gui.PasswordEntryStorage",
            return_value=SimpleNamespace(entries=entries),
        ), patch(
            "gui.security_advisor_gui.get_security_advice"
        ) as advisor:
            SecurityAdvisorGUI._refresh_analysis(dashboard)

        self.assertEqual(dashboard._request_id, 9)
        self.assertTrue(dashboard._request_in_progress)
        self.assertEqual(dashboard._summary, summary)
        advisor.assert_called_once_with(summary)
        dashboard._display_result.assert_called_once()
        with patch(
            "gui.security_advisor_gui.messagebox.askyesno"
        ) as consent, patch("gui.security_advisor_gui.threading.Thread") as thread:
            SecurityAdvisorGUI._generate_ai_recommendations(dashboard)
        consent.assert_not_called()
        thread.assert_not_called()

        stale = SecurityAdviceResult(
            ("Stale advice.",), "AI Security Recommendations", "success"
        )
        dashboard._result_queue.put((8, stale))
        SecurityAdvisorGUI._poll_ai_results(dashboard)
        self.assertFalse(dashboard._request_in_progress)
        dashboard._display_result.assert_called_once()
        self.assertEqual(dashboard._update_generate_button.call_count, 2)

    def test_stale_worker_results_are_discarded(self):
        dashboard = _dashboard_stub(_request_id=10, _request_in_progress=True)
        stale = SecurityAdviceResult(
            ("Stale advice.",), "AI Security Recommendations", "success"
        )
        dashboard._result_queue.put((9, stale))

        SecurityAdvisorGUI._poll_ai_results(dashboard)

        dashboard._display_result.assert_not_called()
        self.assertFalse(dashboard._request_in_progress)

    def test_closing_invalidates_worker_and_cancels_main_thread_poll(self):
        dashboard = _dashboard_stub()

        SecurityAdvisorGUI.close(dashboard)

        self.assertTrue(dashboard._closed)
        self.assertEqual(dashboard._request_id, 1)
        dashboard.after_cancel.assert_called_once_with("poll-id")
        dashboard.destroy.assert_called_once_with()
        dashboard.on_close.assert_called_once_with(dashboard)

    def test_dashboard_window_is_reused_and_closed_on_logout(self):
        existing = Mock()
        existing.winfo_exists.return_value = True
        window = SimpleNamespace(_security_advisor_window=existing)
        window._open_security_advisor = MethodType(
            MainWindow._open_security_advisor, window
        )
        with patch("gui.main_window.SecurityAdvisorGUI") as advisor_class:
            MainWindow._open_security_advisor(window)

        existing.lift.assert_called_once_with()
        advisor_class.assert_not_called()

        window._close_security_advisor = MethodType(
            MainWindow._close_security_advisor, window
        )
        MainWindow._close_security_advisor(window)
        existing.close.assert_called_once_with()
        self.assertIsNone(window._security_advisor_window)

    def test_main_window_opens_dashboard_and_tracks_close_callback(self):
        window = SimpleNamespace(_security_advisor_window=None)
        window._security_advisor_closed = MethodType(
            MainWindow._security_advisor_closed, window
        )
        created_dashboard = Mock()
        with patch(
            "gui.main_window.SecurityAdvisorGUI",
            return_value=created_dashboard,
        ) as advisor_class:
            MainWindow._open_security_advisor(window)

        advisor_class.assert_called_once_with(
            window, on_close=window._security_advisor_closed
        )
        self.assertIs(window._security_advisor_window, created_dashboard)

    def test_logout_closes_dashboard_before_rendering_login_screen(self):
        window = SimpleNamespace(
            _close_security_advisor=Mock(),
            _clear_window=Mock(),
            geometry=Mock(),
            open_account_creation=Mock(),
            open_login=Mock(),
            destroy=Mock(),
        )
        with patch("gui.main_window.ttk.Frame", return_value=Mock()), patch(
            "gui.main_window.ttk.Label", return_value=Mock()
        ), patch("gui.main_window.ttk.Button", return_value=Mock()):
            MainWindow.show_start_screen(window)

        window._close_security_advisor.assert_called_once_with()
        window._clear_window.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()

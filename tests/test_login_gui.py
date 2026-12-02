"""Check login callbacks without opening desktop windows."""

import struct
from pathlib import Path
from tkinter import TclError
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
import zlib

from application.account_service import AccountValidationError
from gui import login_gui, main_window
from gui.login_gui import LoginGUI


class LoginGUITests(unittest.TestCase):
    def make_dialog(self):
        return SimpleNamespace(
            username=Mock(get=Mock(return_value=" Sudenur ")),
            password=Mock(get=Mock(return_value="StrongPass1")),
            login_button=Mock(), password_entry=Mock(),
            destroy=Mock(), on_success=Mock(),
        )

    def test_login_logo_is_project_relative_and_keeps_the_main_logo_asset(self):
        expected_path = (
            Path(login_gui.__file__).resolve().parent.parent
            / "assets"
            / "password_manager_logo_login.png"
        )

        self.assertEqual(
            login_gui.PASSWORD_MANAGER_LOGIN_LOGO, expected_path
        )
        self.assertEqual(
            login_gui.PASSWORD_MANAGER_LOGIN_LOGO.parent,
            main_window.PASSWORD_MANAGER_LOGO.parent,
        )
        self.assertNotEqual(
            login_gui.PASSWORD_MANAGER_LOGIN_LOGO,
            main_window.PASSWORD_MANAGER_LOGO,
        )

    def test_login_logo_asset_is_antialiased_at_108px(self):
        image_path = login_gui.PASSWORD_MANAGER_LOGIN_LOGO
        image_data = image_path.read_bytes()
        self.assertEqual(image_data[:8], b"\x89PNG\r\n\x1a\n")
        self.assertEqual(struct.unpack(">II", image_data[16:24]), (108, 108))
        self.assertEqual(image_data[25], 6)

        compressed_data = bytearray()
        offset = 8
        while offset < len(image_data):
            chunk_length = struct.unpack(">I", image_data[offset : offset + 4])[0]
            chunk_type = image_data[offset + 4 : offset + 8]
            chunk_data = image_data[offset + 8 : offset + 8 + chunk_length]
            if chunk_type == b"IDAT":
                compressed_data.extend(chunk_data)
            offset += chunk_length + 12

        pixels = zlib.decompress(compressed_data)
        row_stride = 1 + 108 * 4
        alpha_values = [
            pixels[row * row_stride + 1 + column * 4 + 3]
            for row in range(108)
            for column in range(108)
        ]
        self.assertIn(0, alpha_values)
        self.assertTrue(any(0 < alpha < 255 for alpha in alpha_values))

    def test_logo_loader_loads_the_antialiased_asset_without_resampling(self):
        logo = Mock()

        with patch("gui.login_gui.tk.PhotoImage", return_value=logo) as photo_image:
            loaded_logo = LoginGUI._load_password_manager_logo()

        photo_image.assert_called_once_with(
            file=str(login_gui.PASSWORD_MANAGER_LOGIN_LOGO)
        )
        self.assertIs(loaded_logo, logo)

    def test_logo_loader_falls_back_when_asset_is_missing_or_invalid(self):
        failures = (
            OSError("missing logo"),
            TclError("invalid logo"),
        )

        with patch("gui.login_gui.logging.getLogger") as get_logger:
            for failure in failures:
                with self.subTest(failure=type(failure).__name__), patch(
                    "gui.login_gui.tk.PhotoImage", side_effect=failure
                ):
                    self.assertIsNone(LoginGUI._load_password_manager_logo())

        self.assertEqual(get_logger.return_value.warning.call_count, len(failures))

    def test_login_form_displays_centered_logo_and_welcome_heading(self):
        dialog = SimpleNamespace(
            _load_password_manager_logo=Mock(return_value=Mock()),
            login=Mock(),
            destroy=Mock(),
        )
        labels = []
        buttons = []
        entries = []
        login_button = Mock()
        cancel_button = Mock()
        frame = Mock()
        style = Mock()

        def make_label(parent, **kwargs):
            widget = Mock()
            labels.append((parent, kwargs, widget))
            return widget

        def make_entry(parent, **kwargs):
            entry = Mock()
            entries.append((kwargs, entry))
            return entry

        def make_button(parent, **kwargs):
            widget = login_button if kwargs["text"] == "Login" else cancel_button
            buttons.append((kwargs, widget))
            return widget

        with patch("gui.login_gui.ttk.Style", return_value=style), patch(
            "gui.login_gui.ttk.Frame", return_value=frame
        ), patch("gui.login_gui.tk.Frame", return_value=Mock()), patch(
            "gui.login_gui.tk.Label", side_effect=make_label
        ), patch("gui.login_gui.tk.Entry", side_effect=make_entry), patch(
            "gui.login_gui.ttk.Button", side_effect=make_button
        ), patch("gui.login_gui.tk.Canvas", return_value=Mock()), patch(
            "gui.login_gui.tk.StringVar", side_effect=Mock
        ):
            LoginGUI._build_interface(dialog)

        dialog._load_password_manager_logo.assert_called_once_with()
        self.assertIs(dialog._logo_image, dialog._load_password_manager_logo.return_value)
        logo_label = [
            widget
            for _, options, widget in labels
            if options.get("image") is dialog._logo_image
        ]
        self.assertEqual(len(logo_label), 1)
        logo_label[0].grid.assert_called_once_with(
            column=0, row=0, columnspan=2, pady=(0, 12)
        )
        frame.place.assert_called_once_with(
            relx=0.5, rely=0.5, anchor="center"
        )
        style.configure.assert_called_once_with(
            "PasswordManagerLogin.TFrame",
            background=login_gui.MAIN_BACKGROUND,
        )
        heading = [
            (options, widget)
            for _, options, widget in labels
            if options.get("text") == "Password Manager"
        ]
        self.assertEqual(len(heading), 1)
        self.assertEqual(heading[0][0]["font"], ("Arial", 22, "bold"))
        self.assertEqual(heading[0][0]["foreground"], "#FFFFFF")
        self.assertEqual(heading[0][1].grid.call_args.kwargs["row"], 1)
        subtitle = [
            options
            for _, options, _ in labels
            if options.get("text") == "Welcome back! Please log in."
        ]
        self.assertEqual(len(subtitle), 1)
        self.assertEqual(subtitle[0]["foreground"], "#BDBDBD")
        self.assertEqual([options["text"] for options, _ in buttons], ["Login", "Cancel"])
        self.assertEqual(len(entries), 2)
        self.assertEqual([options["width"] for options, _ in entries], [36, 36])
        self.assertEqual(entries[1][0]["show"], "*")
        self.assertEqual([entry.grid.call_args.kwargs["ipady"] for _, entry in entries], [6, 6])
        self.assertEqual(
            [options["background"] for options, _ in entries],
            ["#292929", "#292929"],
        )
        self.assertEqual(
            [options["highlightbackground"] for options, _ in entries],
            ["#555555", "#555555"],
        )

        login_options = buttons[0][0]
        cancel_options = buttons[1][0]
        self.assertEqual(login_options["width"], cancel_options["width"])
        self.assertEqual(login_options["width"], 14)
        self.assertEqual(login_options["command"], dialog.login)
        self.assertEqual(cancel_options["command"], dialog.destroy)
        for options, _ in buttons:
            self.assertNotIn("background", options)
            self.assertNotIn("foreground", options)
        self.assertEqual(login_button.grid.call_args.kwargs["column"], 0)
        self.assertEqual(cancel_button.grid.call_args.kwargs["column"], 1)
        self.assertEqual(
            login_button.grid.call_args.kwargs["padx"], (0, 8)
        )
        self.assertEqual(
            cancel_button.grid.call_args.kwargs["padx"], (8, 0)
        )

    def test_login_form_remains_usable_when_logo_is_unavailable(self):
        dialog = SimpleNamespace(
            _load_password_manager_logo=Mock(return_value=None),
            login=Mock(),
            destroy=Mock(),
        )
        labels = []
        entries = []

        with patch("gui.login_gui.ttk.Style", return_value=Mock()), patch(
            "gui.login_gui.ttk.Frame", return_value=Mock()
        ), patch("gui.login_gui.tk.Frame", return_value=Mock()), patch(
            "gui.login_gui.tk.Label",
            side_effect=lambda _parent, **kwargs: labels.append(kwargs) or Mock(),
        ), patch(
            "gui.login_gui.tk.Entry",
            side_effect=lambda _parent, **kwargs: entries.append(kwargs) or Mock(),
        ), patch("gui.login_gui.ttk.Button", return_value=Mock()), patch(
            "gui.login_gui.tk.Canvas", return_value=Mock()
        ), patch(
            "gui.login_gui.tk.StringVar", side_effect=Mock
        ):
            LoginGUI._build_interface(dialog)

        self.assertIsNone(dialog._logo_image)
        self.assertIn(
            "Password Manager",
            [label.get("text") for label in labels],
        )
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[1]["show"], "*")

    def test_storage_error_shows_one_message_and_allows_retry(self):
        dialog = self.make_dialog()
        with patch("gui.login_gui.verify_account", side_effect=AccountValidationError("Bad data")), patch("gui.login_gui.messagebox.showerror") as error:
            LoginGUI.login(dialog)
        error.assert_called_once_with("Login Error", "Bad data", parent=dialog)
        dialog.login_button.configure.assert_called_with(state="normal")
        dialog.password_entry.delete.assert_called_once()
        dialog.on_success.assert_not_called()

    def test_invalid_credentials_allow_retry(self):
        dialog = self.make_dialog()
        with patch("gui.login_gui.verify_account", return_value=False), patch("gui.login_gui.messagebox.showerror") as error:
            LoginGUI.login(dialog)
        error.assert_called_once()
        dialog.login_button.configure.assert_called_with(state="normal")
        dialog.on_success.assert_not_called()

    def test_success_closes_dialog_and_opens_main_interface(self):
        dialog = self.make_dialog()
        with patch("gui.login_gui.verify_account", return_value=True):
            LoginGUI.login(dialog)
        dialog.destroy.assert_called_once()
        dialog.on_success.assert_called_once_with("Sudenur")

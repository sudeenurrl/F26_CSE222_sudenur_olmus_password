"""Tests for saving password entries from the main-window callback."""

import struct
import tempfile
import unittest
import zlib
from pathlib import Path
from tkinter import TclError
from types import MethodType, SimpleNamespace
from unittest.mock import Mock, call, patch

from gui import main_window
from application.password_entry_service import (
    PasswordEntry,
    PasswordEntryStorage,
    PasswordEntryStorageError,
)
from gui.main_window import MainWindow


class MainWindowPasswordEntryTests(unittest.TestCase):
    """Exercise the Update callback without opening a desktop window."""

    def test_main_interface_enables_search_and_preserves_other_button_states(self):
        window = SimpleNamespace(
            _clear_window=Mock(),
            geometry=Mock(),
            _add_main_entry=Mock(),
            _save_password_entry=Mock(),
            _open_search_window=Mock(),
            _search_password_entry=Mock(),
            _display_all_password_entries=Mock(),
            _open_security_advisor=Mock(),
            _load_password_manager_logo=Mock(return_value=None),
            show_start_screen=Mock(),
        )
        created_buttons = []

        def make_button(*args, **kwargs):
            button = Mock()
            created_buttons.append((kwargs, button))
            return button

        with patch("gui.main_window.ttk.Frame", return_value=Mock()), patch(
            "gui.main_window.ttk.Label", return_value=Mock()
        ), patch("gui.main_window.ttk.Button", side_effect=make_button), patch(
            "gui.main_window.tk.StringVar", side_effect=Mock
        ):
            MainWindow.show_main_interface(window, "fake-user")

        buttons_by_text = {options["text"]: options for options, _ in created_buttons}
        self.assertEqual(buttons_by_text["Search"]["state"], "normal")
        self.assertIs(
            buttons_by_text["Search"]["command"], window._open_search_window
        )
        self.assertIs(
            buttons_by_text["Update"]["command"], window._save_password_entry
        )
        self.assertEqual(buttons_by_text["Display All"]["state"], "normal")
        self.assertIs(
            buttons_by_text["Display All"]["command"],
            window._display_all_password_entries,
        )

    def test_logo_asset_is_a_transparent_png_with_project_relative_path(self):
        expected_path = (
            Path(main_window.__file__).resolve().parent.parent
            / "assets"
            / "password_manager_logo.png"
        )
        self.assertEqual(main_window.PASSWORD_MANAGER_LOGO, expected_path)

        png_data = expected_path.read_bytes()
        self.assertEqual(png_data[:8], b"\x89PNG\r\n\x1a\n")
        self.assertEqual(struct.unpack(">II", png_data[16:24]), (144, 144))
        self.assertEqual(png_data[25], 6)
        compressed_data = bytearray()
        offset = 8
        while offset < len(png_data):
            chunk_length = struct.unpack(">I", png_data[offset : offset + 4])[0]
            chunk_type = png_data[offset + 4 : offset + 8]
            chunk_data = png_data[offset + 8 : offset + 8 + chunk_length]
            if chunk_type == b"IDAT":
                compressed_data.extend(chunk_data)
            offset += chunk_length + 12
        decoded_pixels = zlib.decompress(compressed_data)
        self.assertEqual(decoded_pixels[4], 0)
        self.assertEqual(decoded_pixels[1 + 20 * (1 + 144 * 4) + 72 * 4 + 3], 255)

    def test_logo_loader_uses_project_asset_path(self):
        logo = Mock()

        with patch("gui.main_window.tk.PhotoImage", return_value=logo) as photo_image:
            loaded_logo = MainWindow._load_password_manager_logo()

        self.assertIs(loaded_logo, logo)
        photo_image.assert_called_once_with(
            file=str(main_window.PASSWORD_MANAGER_LOGO)
        )

    def test_logo_loader_falls_back_when_asset_is_missing_or_invalid(self):
        failures = (
            OSError("missing logo"),
            TclError("invalid logo"),
        )
        with patch("gui.main_window.logging.getLogger") as get_logger:
            for failure in failures:
                with self.subTest(failure=type(failure).__name__), patch(
                    "gui.main_window.tk.PhotoImage", side_effect=failure
                ):
                    self.assertIsNone(MainWindow._load_password_manager_logo())

        self.assertEqual(get_logger.return_value.warning.call_count, len(failures))

    def test_main_interface_shows_logo_beside_heading_and_retains_reference(self):
        window = SimpleNamespace(
            _clear_window=Mock(),
            geometry=Mock(),
            _add_main_entry=Mock(),
            _save_password_entry=Mock(),
            _open_search_window=Mock(),
            _display_all_password_entries=Mock(),
            _open_security_advisor=Mock(),
            _load_password_manager_logo=Mock(),
            show_start_screen=Mock(),
        )
        logo = Mock()
        window._load_password_manager_logo.return_value = logo
        labels = []

        def make_label(*args, **kwargs):
            widget = Mock()
            labels.append((kwargs, widget))
            return widget

        with patch("gui.main_window.ttk.Frame", return_value=Mock()), patch(
            "gui.main_window.ttk.Label", side_effect=make_label
        ), patch("gui.main_window.ttk.Button", return_value=Mock()), patch(
            "gui.main_window.tk.StringVar", side_effect=Mock
        ):
            MainWindow.show_main_interface(window, "fictional-user")

        window._load_password_manager_logo.assert_called_once_with()
        self.assertIs(window._password_manager_logo, logo)
        logo_label = [
            widget for options, widget in labels if options.get("image") is logo
        ]
        self.assertEqual(len(logo_label), 1)
        logo_label[0].grid.assert_called_once_with(
            column=0,
            row=0,
            rowspan=2,
            sticky="w",
            padx=(0, 14),
            pady=(0, 14),
        )
        heading = [
            widget
            for options, widget in labels
            if options.get("text") == "Password Manager"
        ]
        self.assertEqual(len(heading), 1)
        heading[0].grid.assert_called_once_with(
            column=1, row=0, columnspan=3, sticky="w"
        )

    def make_window(self, description="Email", username="fake-user",
                    password="fake-password"):
        window = SimpleNamespace(
            description=Mock(get=Mock(return_value=description)),
            entry_username=Mock(get=Mock(return_value=username)),
            entry_password=Mock(get=Mock(return_value=password)),
            _search_window=Mock(),
            _search_description=Mock(get=Mock(return_value=description)),
            _search_result_description=Mock(),
            _search_result_username=Mock(),
            _search_result_password=Mock(),
            _search_delete_button=Mock(),
            _search_selected_description=None,
            _display_all_window=None,
            _display_all_table=None,
        )
        window._refresh_open_display_all_window = MethodType(
            MainWindow._refresh_open_display_all_window, window
        )
        window._populate_display_all_table = MainWindow._populate_display_all_table
        window._open_search_window = MethodType(MainWindow._open_search_window, window)
        window._search_password_entry = MethodType(
            MainWindow._search_password_entry, window
        )
        window._clear_search_results = MethodType(
            MainWindow._clear_search_results, window
        )
        window._close_search_window = MethodType(
            MainWindow._close_search_window, window
        )
        window._delete_search_entry = MethodType(
            MainWindow._delete_search_entry, window
        )
        return window

    def test_update_saves_entry_before_showing_success(self):
        window = self.make_window()
        existing_entry = PasswordEntry("Forum", "other-fake-user", "other-fake-password")
        storage = SimpleNamespace(entries=[existing_entry])
        events = []

        def save_entries(entries):
            events.append(("save", entries))

        def show_success(*args, **kwargs):
            events.append(("success", args, kwargs))

        storage.save_entries = Mock(side_effect=save_entries)
        with patch("gui.main_window.PasswordEntryStorage", return_value=storage), patch(
            "gui.main_window.messagebox.showinfo", side_effect=show_success
        ) as success:
            MainWindow._save_password_entry(window)

        storage.save_entries.assert_called_once_with(
            [
                existing_entry,
                PasswordEntry("Email", "fake-user", "fake-password"),
            ]
        )
        self.assertEqual([event[0] for event in events], ["save", "success"])
        success.assert_called_once()

    def test_empty_fields_show_error_without_loading_storage(self):
        window = self.make_window(description="   ")
        list_window = Mock()
        tree = Mock()
        window._display_all_window = list_window
        window._display_all_table = tree

        with patch("gui.main_window.PasswordEntryStorage") as storage_class, patch(
            "gui.main_window.messagebox.showerror"
        ) as error, patch("gui.main_window.messagebox.showinfo") as success:
            MainWindow._save_password_entry(window)

        storage_class.assert_not_called()
        error.assert_called_once()
        self.assertEqual(error.call_args.args[0], "Missing Information")
        success.assert_not_called()
        list_window.winfo_exists.assert_not_called()
        tree.delete.assert_not_called()
        tree.insert.assert_not_called()

    def test_successful_save_refreshes_open_display_all_table(self):
        window = self.make_window()
        list_window = Mock()
        list_window.winfo_exists.return_value = True
        tree = Mock()
        tree.get_children.return_value = ("old-row",)
        window._display_all_window = list_window
        window._display_all_table = tree
        entries = [
            PasswordEntry("zeta", "fake-zeta-user", "secret-zeta"),
            PasswordEntry("Beta", "fake-beta-user", "secret-beta"),
        ]
        storage = SimpleNamespace(entries=entries, save_entries=Mock())

        with patch(
            "gui.main_window.PasswordEntryStorage", return_value=storage
        ), patch("gui.main_window.tk.Toplevel") as new_window, patch(
            "gui.main_window.messagebox.showinfo"
        ) as success:
            MainWindow._save_password_entry(window)

        tree.delete.assert_called_once_with("old-row")
        self.assertEqual(
            [call.kwargs["values"] for call in tree.insert.call_args_list],
            [
                ("Beta", "fake-beta-user", "********"),
                ("Email", "fake-user", "********"),
                ("zeta", "fake-zeta-user", "********"),
            ],
        )
        self.assertNotIn("secret-beta", repr(tree.insert.call_args_list))
        self.assertNotIn("secret-zeta", repr(tree.insert.call_args_list))
        new_window.assert_not_called()
        success.assert_called_once()

    def test_successful_save_with_closed_display_all_window_is_safe(self):
        window = self.make_window()
        list_window = Mock()
        list_window.winfo_exists.return_value = False
        tree = Mock()
        window._display_all_window = list_window
        window._display_all_table = tree
        storage = SimpleNamespace(entries=[], save_entries=Mock())

        with patch(
            "gui.main_window.PasswordEntryStorage", return_value=storage
        ), patch("gui.main_window.messagebox.showinfo") as success:
            MainWindow._save_password_entry(window)

        self.assertIsNone(window._display_all_window)
        self.assertIsNone(window._display_all_table)
        tree.delete.assert_not_called()
        tree.insert.assert_not_called()
        success.assert_called_once()

    def test_each_empty_update_field_is_rejected(self):
        for field_name in ("description", "entry_username", "entry_password"):
            with self.subTest(field=field_name):
                values = {
                    "description": "Email",
                    "username": "fake-user",
                    "password": "fake-password",
                }
                values[
                    {
                        "description": "description",
                        "entry_username": "username",
                        "entry_password": "password",
                    }[field_name]
                ] = "   "
                window = self.make_window(**values)

                with patch("gui.main_window.PasswordEntryStorage") as storage_class, patch(
                    "gui.main_window.messagebox.showerror"
                ) as error, patch("gui.main_window.messagebox.showinfo") as success:
                    MainWindow._save_password_entry(window)

                storage_class.assert_not_called()
                error.assert_called_once()
                self.assertEqual(error.call_args.args[0], "Missing Information")
                success.assert_not_called()

    def test_duplicate_description_is_rejected_case_insensitively(self):
        window = self.make_window(description=" email ")
        list_window = Mock()
        tree = Mock()
        window._display_all_window = list_window
        window._display_all_table = tree
        storage = SimpleNamespace(
            entries=[PasswordEntry("Email", "saved-user", "saved-password")],
            save_entries=Mock(),
        )

        with patch("gui.main_window.PasswordEntryStorage", return_value=storage), patch(
            "gui.main_window.messagebox.showerror"
        ) as error, patch("gui.main_window.messagebox.showinfo") as success:
            MainWindow._save_password_entry(window)

        storage.save_entries.assert_not_called()
        error.assert_called_once()
        self.assertEqual(error.call_args.args[0], "Duplicate Description")
        success.assert_not_called()
        list_window.winfo_exists.assert_not_called()
        tree.delete.assert_not_called()
        tree.insert.assert_not_called()

    def test_storage_failure_shows_error_without_success(self):
        window = self.make_window()
        list_window = Mock()
        tree = Mock()
        window._display_all_window = list_window
        window._display_all_table = tree
        storage = SimpleNamespace(
            entries=[],
            save_entries=Mock(
                side_effect=PasswordEntryStorageError(
                    "Password entries could not be saved."
                )
            ),
        )

        with patch("gui.main_window.PasswordEntryStorage", return_value=storage), patch(
            "gui.main_window.messagebox.showerror"
        ) as error, patch("gui.main_window.messagebox.showinfo") as success:
            MainWindow._save_password_entry(window)

        error.assert_called_once_with(
            "Storage Error",
            "Password entries could not be saved.",
            parent=window,
        )
        success.assert_not_called()
        list_window.winfo_exists.assert_not_called()
        tree.delete.assert_not_called()
        tree.insert.assert_not_called()

    def test_search_loads_matching_credentials_without_unmasking_password(self):
        window = self.make_window(description=" email ")
        entry = PasswordEntry("Email", "saved-user", "saved-password")
        storage = SimpleNamespace(find_entry=Mock(return_value=entry))

        with patch("gui.main_window.PasswordEntryStorage", return_value=storage), patch(
            "gui.main_window.messagebox.showerror"
        ) as error, patch("gui.main_window.messagebox.showinfo") as info:
            MainWindow._search_password_entry(window)

        storage.find_entry.assert_called_once_with(" email ")
        self.assertEqual(
            window._search_result_description.set.call_args_list,
            [call(""), call("Email")],
        )
        self.assertEqual(
            window._search_result_username.set.call_args_list,
            [call(""), call("saved-user")],
        )
        self.assertEqual(
            window._search_result_password.set.call_args_list,
            [call(""), call("saved-password")],
        )
        window.entry_username.set.assert_not_called()
        window.entry_password.set.assert_not_called()
        error.assert_not_called()
        info.assert_not_called()

    def test_search_with_blank_description_shows_error_without_loading_storage(self):
        window = self.make_window(description="   ")

        with patch("gui.main_window.PasswordEntryStorage") as storage_class, patch(
            "gui.main_window.messagebox.showerror"
        ) as error, patch("gui.main_window.messagebox.showinfo") as info:
            MainWindow._search_password_entry(window)

        storage_class.assert_not_called()
        error.assert_called_once()
        self.assertEqual(error.call_args.args[0], "Missing Description")
        window._search_result_description.set.assert_called_once_with("")
        window._search_result_username.set.assert_called_once_with("")
        window._search_result_password.set.assert_called_once_with("")
        window._search_delete_button.configure.assert_called_once_with(
            state="disabled"
        )
        info.assert_not_called()

    def test_search_with_no_match_shows_helpful_message(self):
        window = self.make_window()
        storage = SimpleNamespace(find_entry=Mock(return_value=None))

        with patch("gui.main_window.PasswordEntryStorage", return_value=storage), patch(
            "gui.main_window.messagebox.showerror"
        ) as error, patch("gui.main_window.messagebox.showinfo") as info:
            MainWindow._search_password_entry(window)

        storage.find_entry.assert_called_once_with("Email")
        window._search_result_description.set.assert_called_once_with("")
        window._search_result_username.set.assert_called_once_with("")
        window._search_result_password.set.assert_called_once_with("")
        window._search_delete_button.configure.assert_called_once_with(
            state="disabled"
        )
        error.assert_not_called()
        self.assertEqual(info.call_args.args[0], "Entry Not Found")

    def test_search_storage_error_is_reported_without_crashing(self):
        window = self.make_window()
        storage = SimpleNamespace(
            find_entry=Mock(
                side_effect=PasswordEntryStorageError(
                    "Saved password entries could not be read."
                )
            )
        )

        with patch("gui.main_window.PasswordEntryStorage", return_value=storage), patch(
            "gui.main_window.messagebox.showerror"
        ) as error, patch("gui.main_window.messagebox.showinfo") as info:
            MainWindow._search_password_entry(window)

        error.assert_called_once_with(
            "Storage Error",
            "Saved password entries could not be read.",
            parent=window._search_window,
        )
        window._search_result_description.set.assert_called_once_with("")
        window._search_result_username.set.assert_called_once_with("")
        window._search_result_password.set.assert_called_once_with("")
        window._search_delete_button.configure.assert_called_once_with(
            state="disabled"
        )
        info.assert_not_called()

    def test_search_success_enables_delete_for_the_matching_entry(self):
        window = self.make_window(description=" email ")
        entry = PasswordEntry("Email", "fictional-user", "fictional-password")
        storage = SimpleNamespace(find_entry=Mock(return_value=entry))

        with patch("gui.main_window.PasswordEntryStorage", return_value=storage):
            MainWindow._search_password_entry(window)

        self.assertEqual(window._search_selected_description, "Email")
        self.assertEqual(
            window._search_delete_button.configure.call_args_list,
            [call(state="disabled"), call(state="normal")],
        )

    def test_delete_without_a_selected_match_does_not_prompt(self):
        window = self.make_window()

        with patch("gui.main_window.messagebox.askyesno") as confirm, patch(
            "gui.main_window.PasswordEntryStorage"
        ) as storage_class:
            MainWindow._delete_search_entry(window)

        confirm.assert_not_called()
        storage_class.assert_not_called()

    def test_cancelled_deletion_does_not_change_storage_or_results(self):
        window = self.make_window()
        window._search_selected_description = "Email"
        list_window = Mock()
        tree = Mock()
        window._display_all_window = list_window
        window._display_all_table = tree

        with patch(
            "gui.main_window.messagebox.askyesno", return_value=False
        ) as confirm, patch(
            "gui.main_window.PasswordEntryStorage"
        ) as storage_class, patch(
            "gui.main_window.messagebox.showinfo"
        ) as success:
            MainWindow._delete_search_entry(window)

        confirm.assert_called_once_with(
            "Confirm Deletion",
            "Are you sure you want to permanently delete 'Email'?",
            parent=window._search_window,
        )
        storage_class.assert_not_called()
        window._search_selected_description = "Email"
        window._search_result_description.set.assert_not_called()
        window._search_delete_button.configure.assert_not_called()
        list_window.winfo_exists.assert_not_called()
        tree.delete.assert_not_called()
        tree.insert.assert_not_called()
        success.assert_not_called()

    def test_confirmed_deletion_clears_search_and_reports_success(self):
        window = self.make_window()
        window._search_selected_description = "Email"
        storage = SimpleNamespace(
            entries=[],
            delete_entry=Mock(return_value=True),
        )

        with patch(
            "gui.main_window.messagebox.askyesno", return_value=True
        ) as confirm, patch(
            "gui.main_window.PasswordEntryStorage", return_value=storage
        ), patch("gui.main_window.messagebox.showinfo") as success:
            MainWindow._delete_search_entry(window)

        storage.delete_entry.assert_called_once_with("Email")
        self.assertEqual(
            confirm.call_args.args[1],
            "Are you sure you want to permanently delete 'Email'?",
        )
        self.assertNotIn("fictional-password", confirm.call_args.args[1])
        self.assertIsNone(window._search_selected_description)
        window._search_result_description.set.assert_called_once_with("")
        window._search_result_username.set.assert_called_once_with("")
        window._search_result_password.set.assert_called_once_with("")
        window._search_delete_button.configure.assert_called_once_with(
            state="disabled"
        )
        success.assert_called_once_with(
            "Entry Deleted",
            "The password entry was deleted successfully.",
            parent=window._search_window,
        )

    def test_successful_deletion_refreshes_open_display_all_table(self):
        window = self.make_window()
        window._search_selected_description = "Email"
        list_window = Mock()
        list_window.winfo_exists.return_value = True
        tree = Mock()
        tree.get_children.return_value = ("email-row", "forum-row", "zeta-row")
        window._display_all_window = list_window
        window._display_all_table = tree
        remaining_entries = [
            PasswordEntry("zeta", "fictional-zeta-user", "fictional-zeta-password"),
            PasswordEntry("Forum", "fictional-forum-user", "fictional-forum-password"),
        ]
        storage = SimpleNamespace(
            entries=remaining_entries,
            delete_entry=Mock(return_value=True),
        )

        with patch(
            "gui.main_window.messagebox.askyesno", return_value=True
        ), patch(
            "gui.main_window.PasswordEntryStorage", return_value=storage
        ), patch("gui.main_window.messagebox.showinfo") as info, patch(
            "gui.main_window.tk.Toplevel"
        ) as toplevel:
            MainWindow._delete_search_entry(window)

        tree.delete.assert_called_once_with(
            "email-row", "forum-row", "zeta-row"
        )
        self.assertEqual(
            [call.kwargs["values"] for call in tree.insert.call_args_list],
            [
                ("Forum", "fictional-forum-user", "********"),
                ("zeta", "fictional-zeta-user", "********"),
            ],
        )
        self.assertNotIn(
            "fictional-forum-password", repr(tree.insert.call_args_list)
        )
        info.assert_called_once_with(
            "Entry Deleted",
            "The password entry was deleted successfully.",
            parent=window._search_window,
        )
        toplevel.assert_not_called()

    def test_deleting_last_entry_refreshes_display_all_with_empty_state(self):
        window = self.make_window()
        window._search_selected_description = "Email"
        list_window = Mock()
        list_window.winfo_exists.return_value = True
        tree = Mock()
        tree.get_children.return_value = ("email-row",)
        window._display_all_window = list_window
        window._display_all_table = tree
        storage = SimpleNamespace(
            entries=[],
            delete_entry=Mock(return_value=True),
        )

        with patch(
            "gui.main_window.messagebox.askyesno", return_value=True
        ), patch(
            "gui.main_window.PasswordEntryStorage", return_value=storage
        ), patch("gui.main_window.messagebox.showinfo") as info:
            MainWindow._delete_search_entry(window)

        tree.delete.assert_called_once_with("email-row")
        tree.insert.assert_not_called()
        self.assertEqual(
            [call.args[0] for call in info.call_args_list],
            ["No Saved Entries", "Entry Deleted"],
        )
        info.assert_any_call(
            "No Saved Entries",
            "There are no saved password entries to display.",
            parent=list_window,
        )

    def test_deleting_while_display_all_is_closed_does_not_open_it(self):
        window = self.make_window()
        window._search_selected_description = "Email"
        list_window = Mock()
        list_window.winfo_exists.return_value = False
        tree = Mock()
        window._display_all_window = list_window
        window._display_all_table = tree
        storage = SimpleNamespace(
            entries=[],
            delete_entry=Mock(return_value=True),
        )

        with patch(
            "gui.main_window.messagebox.askyesno", return_value=True
        ), patch(
            "gui.main_window.PasswordEntryStorage", return_value=storage
        ), patch("gui.main_window.messagebox.showinfo") as info, patch(
            "gui.main_window.tk.Toplevel"
        ) as toplevel:
            MainWindow._delete_search_entry(window)

        self.assertIsNone(window._display_all_window)
        self.assertIsNone(window._display_all_table)
        tree.delete.assert_not_called()
        tree.insert.assert_not_called()
        toplevel.assert_not_called()
        info.assert_called_once_with(
            "Entry Deleted",
            "The password entry was deleted successfully.",
            parent=window._search_window,
        )

    def test_destroyed_display_all_window_is_handled_safely(self):
        window = self.make_window()
        list_window = Mock()
        list_window.winfo_exists.side_effect = TclError("window destroyed")
        window._display_all_window = list_window
        window._display_all_table = Mock()

        MainWindow._refresh_open_display_all_window(window, [])

        self.assertIsNone(window._display_all_window)
        self.assertIsNone(window._display_all_table)

    def test_confirmed_deletion_handles_record_removed_elsewhere(self):
        window = self.make_window()
        window._search_selected_description = "Email"
        list_window = Mock()
        tree = Mock()
        window._display_all_window = list_window
        window._display_all_table = tree
        storage = SimpleNamespace(delete_entry=Mock(return_value=False))

        with patch(
            "gui.main_window.messagebox.askyesno", return_value=True
        ), patch(
            "gui.main_window.PasswordEntryStorage", return_value=storage
        ), patch("gui.main_window.messagebox.showinfo") as info:
            MainWindow._delete_search_entry(window)

        storage.delete_entry.assert_called_once_with("Email")
        self.assertIsNone(window._search_selected_description)
        info.assert_called_once_with(
            "Entry Not Found",
            "That password entry no longer exists.",
            parent=window._search_window,
        )
        list_window.winfo_exists.assert_not_called()
        tree.delete.assert_not_called()
        tree.insert.assert_not_called()

    def test_deletion_storage_error_keeps_selection_and_reports_error(self):
        window = self.make_window()
        window._search_selected_description = "Email"
        list_window = Mock()
        tree = Mock()
        window._display_all_window = list_window
        window._display_all_table = tree
        storage = SimpleNamespace(
            delete_entry=Mock(
                side_effect=PasswordEntryStorageError(
                    "Password entries could not be saved."
                )
            )
        )

        with patch(
            "gui.main_window.messagebox.askyesno", return_value=True
        ), patch(
            "gui.main_window.PasswordEntryStorage", return_value=storage
        ), patch("gui.main_window.messagebox.showerror") as error, patch(
            "gui.main_window.messagebox.showinfo"
        ) as success:
            MainWindow._delete_search_entry(window)

        error.assert_called_once_with(
            "Storage Error",
            "Password entries could not be saved.",
            parent=window._search_window,
        )
        self.assertEqual(window._search_selected_description, "Email")
        window._search_delete_button.configure.assert_not_called()
        list_window.winfo_exists.assert_not_called()
        tree.delete.assert_not_called()
        tree.insert.assert_not_called()
        success.assert_not_called()

    def test_search_window_masks_password_and_provides_search_and_close_controls(self):
        window = self.make_window()
        window._search_window = None
        entry_widgets = []
        buttons = []

        def make_entry(parent, **kwargs):
            entry = Mock()
            entry_widgets.append((parent, kwargs, entry))
            return entry

        def make_button(parent, **kwargs):
            buttons.append((parent, kwargs))
            return Mock()

        def make_string_var(**kwargs):
            return Mock(master=kwargs["master"])

        with patch("gui.main_window.tk.Toplevel") as toplevel, patch(
            "gui.main_window.tk.StringVar", side_effect=make_string_var
        ), patch("gui.main_window.ttk.Frame", return_value=Mock()), patch(
            "gui.main_window.ttk.Label", return_value=Mock()
        ), patch("gui.main_window.ttk.LabelFrame", return_value=Mock()), patch(
            "gui.main_window.ttk.Entry", side_effect=make_entry
        ), patch("gui.main_window.ttk.Button", side_effect=make_button):
            MainWindow._open_search_window(window)

        toplevel.assert_called_once_with(window)
        self.assertIn("Search Password Entries", window._search_window.title.call_args.args)
        self.assertIn("Search", [options["text"] for _, options in buttons])
        self.assertIn("Close", [options["text"] for _, options in buttons])
        delete_options = [
            options for _, options in buttons if options["text"] == "Delete"
        ]
        self.assertEqual(len(delete_options), 1)
        self.assertEqual(delete_options[0]["state"], "disabled")
        entry_widgets[0][2].focus_set.assert_called_once_with()
        password_options = [
            options
            for _, options, _ in entry_widgets
            if options.get("show") == "*"
        ]
        self.assertEqual(len(password_options), 1)
        self.assertEqual(password_options[0]["state"], "readonly")

    def test_enter_searches_and_escape_closes_the_search_window(self):
        window = self.make_window()
        window._search_window = None
        window._search_password_entry = Mock()
        window._close_search_window = Mock()

        def make_string_var(**kwargs):
            return Mock(master=kwargs["master"])

        def make_entry(_parent, **_kwargs):
            return Mock()

        with patch("gui.main_window.tk.Toplevel") as toplevel, patch(
            "gui.main_window.tk.StringVar", side_effect=make_string_var
        ), patch("gui.main_window.ttk.Frame", return_value=Mock()), patch(
            "gui.main_window.ttk.Label", return_value=Mock()
        ), patch("gui.main_window.ttk.LabelFrame", return_value=Mock()), patch(
            "gui.main_window.ttk.Entry", side_effect=make_entry
        ), patch("gui.main_window.ttk.Button", return_value=Mock()):
            MainWindow._open_search_window(window)

        bindings = {
            binding.args[0]: binding.args[1]
            for binding in window._search_window.bind.call_args_list
        }
        bindings["<Return>"](Mock())
        window._search_password_entry.assert_called_once_with()
        bindings["<Escape>"](Mock())
        window._close_search_window.assert_called_once_with()

    def test_opening_search_again_raises_the_existing_window(self):
        window = self.make_window()
        existing_window = Mock()
        existing_window.winfo_exists.return_value = True
        window._search_window = existing_window

        with patch("gui.main_window.tk.Toplevel") as toplevel:
            MainWindow._open_search_window(window)

        toplevel.assert_not_called()
        existing_window.lift.assert_called_once_with()
        existing_window.focus_set.assert_called_once_with()

    def test_search_window_can_be_reopened_after_close(self):
        window = self.make_window()
        window._search_window = None
        first_window = Mock()
        first_window.winfo_exists.return_value = True
        second_window = Mock()
        second_window.winfo_exists.return_value = True

        def make_string_var(**kwargs):
            return Mock(master=kwargs["master"])

        def make_entry(parent, **kwargs):
            return Mock(name=f"{type(parent).__name__}-{len(kwargs)}")

        with patch(
            "gui.main_window.tk.Toplevel",
            side_effect=(first_window, second_window),
        ) as toplevel, patch(
            "gui.main_window.tk.StringVar", side_effect=make_string_var
        ), patch("gui.main_window.ttk.Frame", return_value=Mock()), patch(
            "gui.main_window.ttk.Label", return_value=Mock()
        ), patch("gui.main_window.ttk.LabelFrame", return_value=Mock()), patch(
            "gui.main_window.ttk.Entry",
            side_effect=make_entry,
        ), patch("gui.main_window.ttk.Button", return_value=Mock()):
            MainWindow._open_search_window(window)
            MainWindow._close_search_window(window)
            MainWindow._open_search_window(window)

        self.assertEqual(toplevel.call_count, 2)
        first_window.destroy.assert_called_once_with()
        self.assertIs(window._search_window, second_window)

    def test_display_all_sorts_descriptions_and_masks_passwords(self):
        window = self.make_window()
        entries = [
            PasswordEntry("zeta", "fake-zeta-user", "secret-zeta"),
            PasswordEntry("Beta", "fake-beta-user", "secret-beta"),
            PasswordEntry("alpha", "fake-alpha-user", "secret-alpha"),
        ]
        tree = Mock()
        tree.get_children.return_value = ()

        with patch(
            "gui.main_window.PasswordEntryStorage",
            return_value=SimpleNamespace(entries=entries),
        ), patch("gui.main_window.tk.Toplevel", return_value=Mock()), patch(
            "gui.main_window.ttk.Frame", return_value=Mock()
        ), patch("gui.main_window.ttk.Treeview", return_value=tree), patch(
            "gui.main_window.ttk.Scrollbar", return_value=Mock()
        ):
            MainWindow._display_all_password_entries(window)

        displayed_values = [
            call.kwargs["values"] for call in tree.insert.call_args_list
        ]
        self.assertEqual(
            displayed_values,
            [
                ("alpha", "fake-alpha-user", "********"),
                ("Beta", "fake-beta-user", "********"),
                ("zeta", "fake-zeta-user", "********"),
            ],
        )
        self.assertNotIn("secret-alpha", repr(displayed_values))
        self.assertNotIn("secret-beta", repr(displayed_values))
        self.assertNotIn("secret-zeta", repr(displayed_values))

    def test_display_all_scrollbar_is_wired_for_many_entries(self):
        window = self.make_window()
        entries = [
            PasswordEntry(
                f"service-{index:02d}",
                f"fake-user-{index:02d}",
                f"fake-password-{index:02d}",
            )
            for index in range(59, -1, -1)
        ]
        list_frame = Mock()
        tree = Mock()
        tree.get_children.return_value = ()
        scrollbar = Mock()

        with patch(
            "gui.main_window.PasswordEntryStorage",
            return_value=SimpleNamespace(entries=entries),
        ), patch("gui.main_window.tk.Toplevel", return_value=Mock()), patch(
            "gui.main_window.ttk.Frame", return_value=list_frame
        ), patch("gui.main_window.ttk.Treeview", return_value=tree) as treeview, patch(
            "gui.main_window.ttk.Scrollbar", return_value=scrollbar
        ) as scrollbar_factory:
            MainWindow._display_all_password_entries(window)

        treeview.assert_called_once_with(
            list_frame,
            columns=("description", "username", "password"),
            show="headings",
        )
        self.assertEqual(
            [(call.args, call.kwargs) for call in tree.heading.call_args_list],
            [
                (("description",), {"text": "Description"}),
                (("username",), {"text": "Username"}),
                (("password",), {"text": "Password"}),
            ],
        )
        scrollbar_factory.assert_called_once_with(
            list_frame, orient="vertical", command=tree.yview
        )
        tree.configure.assert_called_once_with(yscrollcommand=scrollbar.set)
        tree.grid.assert_called_once_with(row=0, column=0, sticky="nsew")
        scrollbar.grid.assert_called_once_with(row=0, column=1, sticky="ns")
        list_frame.rowconfigure.assert_called_once_with(0, weight=1)
        list_frame.columnconfigure.assert_called_once_with(0, weight=1)

        displayed_values = [
            call.kwargs["values"] for call in tree.insert.call_args_list
        ]
        self.assertEqual(len(displayed_values), 60)
        self.assertEqual(
            [values[0] for values in displayed_values],
            [f"service-{index:02d}" for index in range(60)],
        )
        self.assertTrue(all(values[2] == "********" for values in displayed_values))
        self.assertNotIn("fake-password-", repr(displayed_values))

    def test_display_all_click_reuses_the_existing_window(self):
        window = self.make_window()
        list_window = Mock()
        list_window.winfo_exists.return_value = True
        tree = Mock()
        tree.get_children.side_effect = [(), ("previous-row",)]
        entries = [
            PasswordEntry("zeta", "fake-zeta-user", "secret-zeta"),
            PasswordEntry("alpha", "fake-alpha-user", "secret-alpha"),
        ]

        with patch(
            "gui.main_window.PasswordEntryStorage",
            return_value=SimpleNamespace(entries=entries),
        ), patch("gui.main_window.tk.Toplevel", return_value=list_window) as toplevel, patch(
            "gui.main_window.ttk.Frame", return_value=Mock()
        ), patch("gui.main_window.ttk.Treeview", return_value=tree) as treeview, patch(
            "gui.main_window.ttk.Scrollbar", return_value=Mock()
        ):
            MainWindow._display_all_password_entries(window)
            MainWindow._display_all_password_entries(window)

        toplevel.assert_called_once_with(window)
        treeview.assert_called_once()
        self.assertIs(window._display_all_window, list_window)
        self.assertIs(window._display_all_table, tree)
        self.assertEqual(tree.delete.call_args_list[0].args, ())
        self.assertEqual(tree.delete.call_args_list[1].args, ("previous-row",))
        self.assertEqual(tree.insert.call_count, len(entries) * 2)
        list_window.lift.assert_called_once_with()

    def test_display_all_reopens_after_the_previous_window_is_closed(self):
        window = self.make_window()
        first_window = Mock()
        first_window.winfo_exists.return_value = True
        second_window = Mock()
        first_tree = Mock()
        first_tree.get_children.return_value = ()
        second_tree = Mock()
        second_tree.get_children.return_value = ()
        entries = [PasswordEntry("Email", "fake-user", "secret-password")]

        with patch(
            "gui.main_window.PasswordEntryStorage",
            return_value=SimpleNamespace(entries=entries),
        ), patch(
            "gui.main_window.tk.Toplevel",
            side_effect=(first_window, second_window),
        ) as toplevel, patch(
            "gui.main_window.ttk.Frame", side_effect=(Mock(), Mock())
        ), patch(
            "gui.main_window.ttk.Treeview", side_effect=(first_tree, second_tree)
        ) as treeview, patch(
            "gui.main_window.ttk.Scrollbar", side_effect=(Mock(), Mock())
        ):
            MainWindow._display_all_password_entries(window)
            first_window.winfo_exists.return_value = False
            MainWindow._display_all_password_entries(window)

        self.assertEqual(toplevel.call_count, 2)
        self.assertEqual(treeview.call_count, 2)
        self.assertIs(window._display_all_window, second_window)
        self.assertIs(window._display_all_table, second_tree)
        self.assertEqual(first_tree.get_children.call_count, 1)
        self.assertEqual(first_tree.delete.call_count, 1)
        self.assertEqual(first_tree.insert.call_count, 1)
        self.assertEqual(second_tree.insert.call_count, 1)

    def test_display_all_shows_message_when_storage_is_empty(self):
        window = SimpleNamespace()

        with patch(
            "gui.main_window.PasswordEntryStorage",
            return_value=SimpleNamespace(entries=[]),
        ), patch("gui.main_window.messagebox.showinfo") as info, patch(
            "gui.main_window.tk.Toplevel"
        ) as list_window:
            MainWindow._display_all_password_entries(window)

        info.assert_called_once_with(
            "No Saved Entries",
            "There are no saved password entries to display.",
            parent=window,
        )
        list_window.assert_not_called()

    def test_display_all_reports_storage_errors(self):
        window = SimpleNamespace()

        with patch(
            "gui.main_window.PasswordEntryStorage",
            side_effect=PasswordEntryStorageError(
                "Saved password entries could not be read."
            ),
        ), patch("gui.main_window.messagebox.showerror") as error, patch(
            "gui.main_window.tk.Toplevel"
        ) as list_window:
            MainWindow._display_all_password_entries(window)

        error.assert_called_once_with(
            "Storage Error",
            "Saved password entries could not be read.",
            parent=window,
        )
        list_window.assert_not_called()

    def test_display_all_reports_unreadable_or_invalid_storage(self):
        cases = (
            (
                "unreadable",
                lambda path: path.mkdir(),
                "Saved password entries could not be read.",
            ),
            (
                "invalid-encoding",
                lambda path: path.write_bytes(b"\xff"),
                "Saved password entries could not be read.",
            ),
            (
                "invalid-structure",
                lambda path: path.write_text("{}", encoding="utf-8"),
                "Saved password entries have an invalid format.",
            ),
        )

        with tempfile.TemporaryDirectory() as temporary_directory:
            for name, create_file, expected_message in cases:
                with self.subTest(case=name):
                    entries_file = Path(temporary_directory) / f"{name}.json"
                    create_file(entries_file)

                    def create_storage(file_path=entries_file):
                        return PasswordEntryStorage(file_path)

                    window = self.make_window()
                    with patch(
                        "gui.main_window.PasswordEntryStorage",
                        side_effect=create_storage,
                    ), patch("gui.main_window.messagebox.showerror") as error, patch(
                        "gui.main_window.tk.Toplevel"
                    ) as list_window:
                        MainWindow._display_all_password_entries(window)

                    error.assert_called_once_with(
                        "Storage Error",
                        expected_message,
                        parent=window,
                    )
                    list_window.assert_not_called()

    def test_multiple_entries_survive_restart_search_and_display_alphabetically(self):
        entries_to_save = [
            ("zeta", "fake-zeta-user", "fake-zeta-secret"),
            ("Beta", "fake-beta-user", "fake-beta-secret"),
            ("alpha", "fake-alpha-user", "fake-alpha-secret"),
        ]

        with tempfile.TemporaryDirectory() as temporary_directory:
            entries_file = Path(temporary_directory) / "entries.json"

            # Every GUI action gets a new service instance, as it would in the app.
            def create_storage():
                return PasswordEntryStorage(entries_file)

            with patch(
                "gui.main_window.PasswordEntryStorage", side_effect=create_storage
            ), patch("gui.main_window.messagebox.showinfo") as success:
                for description, username, password in entries_to_save:
                    window = self.make_window(description, username, password)
                    MainWindow._save_password_entry(window)

            self.assertEqual(success.call_count, len(entries_to_save))
            saved_file_contents = entries_file.read_bytes()

            duplicate_window = self.make_window(
                description=" BETA ",
                username="different-fake-user",
                password="different-fake-secret",
            )
            with patch(
                "gui.main_window.PasswordEntryStorage", side_effect=create_storage
            ), patch("gui.main_window.messagebox.showerror") as error, patch(
                "gui.main_window.messagebox.showinfo"
            ) as duplicate_success:
                MainWindow._save_password_entry(duplicate_window)

            self.assertEqual(error.call_args.args[0], "Duplicate Description")
            duplicate_success.assert_not_called()
            self.assertEqual(entries_file.read_bytes(), saved_file_contents)

            # A fresh instance confirms the saved entries remain after a restart.
            restarted_storage = PasswordEntryStorage(entries_file)
            self.assertEqual(
                [entry.description for entry in restarted_storage.entries],
                ["zeta", "Beta", "alpha"],
            )

            search_window = self.make_window(description=" beta ")
            with patch(
                "gui.main_window.PasswordEntryStorage", side_effect=create_storage
            ), patch("gui.main_window.messagebox.showerror") as error:
                MainWindow._search_password_entry(search_window)

            self.assertEqual(
                search_window._search_result_description.set.call_args_list,
                [call(""), call("Beta")],
            )
            self.assertEqual(
                search_window._search_result_username.set.call_args_list,
                [call(""), call("fake-beta-user")],
            )
            self.assertEqual(
                search_window._search_result_password.set.call_args_list,
                [call(""), call("fake-beta-secret")],
            )
            error.assert_not_called()

            tree = Mock()
            tree.get_children.return_value = ()
            with patch(
                "gui.main_window.PasswordEntryStorage", side_effect=create_storage
            ), patch("gui.main_window.tk.Toplevel", return_value=Mock()), patch(
                "gui.main_window.ttk.Frame", return_value=Mock()
            ), patch("gui.main_window.ttk.Treeview", return_value=tree), patch(
                "gui.main_window.ttk.Scrollbar", return_value=Mock()
            ):
                MainWindow._display_all_password_entries(self.make_window())

            displayed_values = [
                call.kwargs["values"] for call in tree.insert.call_args_list
            ]
            self.assertEqual(
                displayed_values,
                [
                    ("alpha", "fake-alpha-user", "********"),
                    ("Beta", "fake-beta-user", "********"),
                    ("zeta", "fake-zeta-user", "********"),
                ],
            )
            self.assertNotIn("fake-alpha-secret", repr(displayed_values))
            self.assertNotIn("fake-beta-secret", repr(displayed_values))
            self.assertNotIn("fake-zeta-secret", repr(displayed_values))
            self.assertEqual(entries_file.read_bytes(), saved_file_contents)

    def test_saved_entry_is_searchable_and_refreshes_open_display_all(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            entries_file = Path(temporary_directory) / "entries.json"
            PasswordEntryStorage(entries_file).save_entries(
                [PasswordEntry("Forum", "saved-user", "saved-password")]
            )

            def create_storage():
                return PasswordEntryStorage(entries_file)

            window = self.make_window()
            list_window = Mock()
            list_window.winfo_exists.return_value = True
            tree = Mock()
            tree.get_children.side_effect = [(), ("previous-row",)]

            with patch(
                "gui.main_window.PasswordEntryStorage", side_effect=create_storage
            ) as storage_class, patch(
                "gui.main_window.tk.Toplevel", return_value=list_window
            ) as toplevel, patch(
                "gui.main_window.ttk.Frame", return_value=Mock()
            ), patch(
                "gui.main_window.ttk.Treeview", return_value=tree
            ), patch(
                "gui.main_window.ttk.Scrollbar", return_value=Mock()
            ), patch(
                "gui.main_window.messagebox.showerror"
            ) as error, patch(
                "gui.main_window.messagebox.showinfo"
            ) as success:
                MainWindow._display_all_password_entries(window)
                MainWindow._save_password_entry(window)
                MainWindow._search_password_entry(window)

            self.assertEqual(storage_class.call_count, 3)
            toplevel.assert_called_once_with(window)
            tree.delete.assert_any_call("previous-row")
            displayed_values = [
                call.kwargs["values"] for call in tree.insert.call_args_list
            ]
            self.assertEqual(
                displayed_values[-2:],
                [
                    ("Email", "fake-user", "********"),
                    ("Forum", "saved-user", "********"),
                ],
            )
            self.assertEqual(
                window._search_result_description.set.call_args_list,
                [call(""), call("Email")],
            )
            self.assertEqual(
                window._search_result_username.set.call_args_list,
                [call(""), call("fake-user")],
            )
            self.assertEqual(
                window._search_result_password.set.call_args_list,
                [call(""), call("fake-password")],
            )
            error.assert_not_called()
            success.assert_called_once()

    def test_corrupted_storage_is_reported_by_search_and_display_all(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            entries_file = Path(temporary_directory) / "entries.json"
            corrupted_contents = b"{"
            entries_file.write_bytes(corrupted_contents)

            def create_storage():
                return PasswordEntryStorage(entries_file)

            window = self.make_window()
            with patch(
                "gui.main_window.PasswordEntryStorage", side_effect=create_storage
            ), patch("gui.main_window.messagebox.showerror") as error, patch(
                "gui.main_window.tk.Toplevel"
            ) as list_window:
                MainWindow._search_password_entry(window)
                MainWindow._display_all_password_entries(window)

            self.assertEqual(error.call_count, 2)
            self.assertTrue(
                all(call.args[0] == "Storage Error" for call in error.call_args_list)
            )
            list_window.assert_not_called()
            self.assertEqual(entries_file.read_bytes(), corrupted_contents)


if __name__ == "__main__":
    unittest.main()

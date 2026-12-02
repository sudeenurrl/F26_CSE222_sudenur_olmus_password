"""Opening and post-login interfaces for Password Manager Milestone 3."""

import logging
from pathlib import Path
import tkinter as tk
from tkinter import messagebox, ttk

from application.password_entry_service import (
    PasswordEntry,
    PasswordEntryStorage,
    PasswordEntryStorageError,
)
from gui.account_gui import AccountGUI
from gui.login_gui import LoginGUI
from gui.security_advisor_gui import SecurityAdvisorGUI


PASSWORD_MANAGER_LOGO = (
    Path(__file__).resolve().parent.parent
    / "assets"
    / "password_manager_logo.png"
)


class MainWindow(tk.Tk):
    """Display the opening screen and switch to the main interface after login."""

    def __init__(self):
        super().__init__()
        self.title("Password Manager")
        self.geometry("520x330")
        self.resizable(False, False)
        self._search_window = None
        self._search_delete_button = None
        self._search_selected_description = None
        self._display_all_window = None
        self._display_all_table = None
        self._security_advisor_window = None
        self._center_window()
        self.show_start_screen()

    def _clear_window(self):
        """Remove the visible view before displaying the next application screen."""
        for widget in self.winfo_children():
            widget.destroy()

    def show_start_screen(self):
        """Display Create Account, Login, and Cancel controls."""
        self._close_security_advisor()
        self._clear_window()
        self.geometry("520x330")
        frame = ttk.Frame(self, padding=32)
        frame.pack(expand=True, fill="both")

        ttk.Label(
            frame,
            text="Password Manager",
            font=("Arial", 22, "bold")
        ).pack(pady=(0, 8))

        ttk.Label(
            frame,
            text="Create an account or log in to begin. Select Cancel to close the program.",
            justify="center",
            wraplength=400
        ).pack(pady=(0, 22))

        # Each button creates an instance of a class in a separate GUI module.
        ttk.Button(frame, text="Create Account", width=24,
                   command=self.open_account_creation).pack(pady=5)
        ttk.Button(frame, text="Login", width=24,
                   command=self.open_login).pack(pady=5)
        ttk.Button(frame, text="Cancel", width=24,
                   command=self.destroy).pack(pady=5)

    def open_account_creation(self):
        """Open the separate Account Creation window class."""
        AccountGUI(self)

    def open_login(self):
        """Open the separate Login window class."""
        LoginGUI(self, self.show_main_interface)

    def show_main_interface(self, username):
        """Replace the opening screen after a successful account login."""
        self._clear_window()
        self.geometry("620x480")
        frame = ttk.Frame(self, padding=24)
        frame.pack(expand=True, fill="both")

        self._password_manager_logo = self._load_password_manager_logo()
        title_column = 0
        if self._password_manager_logo is not None:
            ttk.Label(frame, image=self._password_manager_logo).grid(
                column=0,
                row=0,
                rowspan=2,
                sticky="w",
                padx=(0, 14),
                pady=(0, 14),
            )
            title_column = 1

        ttk.Label(
            frame, text="Password Manager", font=("Arial", 20, "bold")
        ).grid(column=title_column, row=0, columnspan=3, sticky="w")
        ttk.Label(frame, text=f"Logged in as: {username}").grid(
            column=title_column, row=1, columnspan=3, sticky="w", pady=(2, 18)
        )
        ttk.Label(
            frame,
            text="Enter a description, username, and password. Description must be unique.",
            wraplength=520,
        ).grid(column=0, row=2, columnspan=4, sticky="w", pady=(0, 12))

        self.description = tk.StringVar()
        self.entry_username = tk.StringVar()
        self.entry_password = tk.StringVar()
        # Asterisks hide the password while it is typed.
        self._add_main_entry(frame, "Description:", self.description, 3)
        self._add_main_entry(frame, "Username:", self.entry_username, 4)
        self._add_main_entry(frame, "Password:", self.entry_password, 5, show="*")

        controls = ttk.Frame(frame)
        controls.grid(column=0, row=6, columnspan=3, sticky="w", pady=(18, 0))
        self.update_button = ttk.Button(
            controls, text="Update", command=self._save_password_entry
        )
        self.update_button.grid(column=0, row=0, padx=(0, 8))
        # The main screen appears after login, so Search is ready to use here.
        ttk.Button(
            controls,
            text="Search",
            command=self._open_search_window,
            state="normal",
        ).grid(column=1, row=0, padx=8)
        # Display All is enabled after login and opens a separate list window.
        ttk.Button(
            controls,
            text="Display All",
            command=self._display_all_password_entries,
            state="normal",
        ).grid(column=2, row=0, padx=8)
        ttk.Button(
            controls,
            text="AI Security Advisor",
            command=self._open_security_advisor,
        ).grid(column=3, row=0, padx=8)
        ttk.Button(controls, text="Log Out", command=self.show_start_screen).grid(
            column=4, row=0, padx=8
        )
        frame.columnconfigure(1, weight=1)

    def _open_security_advisor(self):
        """Raise the current advisor or open one dashboard window."""
        advisor = self._security_advisor_window
        if advisor is not None:
            try:
                if advisor.winfo_exists():
                    advisor.lift()
                    return
            except tk.TclError:
                pass
        self._security_advisor_window = SecurityAdvisorGUI(
            self, on_close=self._security_advisor_closed
        )

    def _security_advisor_closed(self, advisor):
        """Clear the stored window only when the closing instance is current."""
        if self._security_advisor_window is advisor:
            self._security_advisor_window = None

    def _close_security_advisor(self):
        """Close the advisor during logout, if it is currently open."""
        advisor = getattr(self, "_security_advisor_window", None)
        self._security_advisor_window = None
        if advisor is None:
            return
        try:
            if advisor.winfo_exists():
                advisor.close()
        except tk.TclError:
            pass

    @staticmethod
    def _load_password_manager_logo():
        """Load the optional local logo, keeping the interface usable if unavailable."""
        try:
            return tk.PhotoImage(file=str(PASSWORD_MANAGER_LOGO))
        except (OSError, tk.TclError) as error:
            logging.getLogger(__name__).warning(
                "Could not load Password Manager logo from %s: %s",
                PASSWORD_MANAGER_LOGO,
                error,
            )
            return None

    def _add_main_entry(self, frame, label, variable, row, show=None):
        """Create one consistently aligned field in the main interface."""
        ttk.Label(frame, text=label).grid(
            column=0, row=row, sticky="e", padx=(0, 8), pady=6
        )
        ttk.Entry(
            frame, textvariable=variable, show=show, justify="left", width=42
        ).grid(column=1, row=row, columnspan=2, sticky="ew", pady=6)

    # Note: This function handles Update and saves a new password entry.
    # It rejects blank fields and duplicate descriptions before adding the entry to the saved list.
    # Clear checks protect the user's data, and the success message appears only after saving works.
    def _save_password_entry(self):
        """Validate the form and save a new password entry."""
        description = self.description.get()
        username = self.entry_username.get()
        password = self.entry_password.get()

        # Whitespace-only values are not useful credentials, so reject them up front.
        if not all(value.strip() for value in (description, username, password)):
            messagebox.showerror(
                "Missing Information",
                "Please enter a description, username, and password before updating.",
                parent=self,
            )
            return

        try:
            # Reload saved entries so duplicate checks include earlier saves.
            storage = PasswordEntryStorage()
            # Case-folding and trimming treat spacing or capitalization as the same name.
            description_key = description.strip().casefold()
            if any(
                entry.description.strip().casefold() == description_key
                for entry in storage.entries
            ):
                messagebox.showerror(
                    "Duplicate Description",
                    "An entry with this description already exists. Please choose a unique description.",
                    parent=self,
                )
                return

            # Save the existing entries together with the new one to keep prior data.
            entries_to_save = storage.entries + [
                PasswordEntry(description, username, password)
            ]
            storage.save_entries(entries_to_save)
        except PasswordEntryStorageError as error:
            # Show storage problems in the GUI instead of letting the callback crash.
            messagebox.showerror("Storage Error", str(error), parent=self)
            return

        self._refresh_open_display_all_window(entries_to_save)

        # Report success only after the storage service confirms the save completed.
        messagebox.showinfo(
            "Password Saved",
            "The password entry was saved successfully.",
            parent=self,
        )

    def _refresh_open_display_all_window(self, entries):
        """Refresh the saved-entry table if its window is still open."""
        list_window = getattr(self, "_display_all_window", None)
        entry_table = getattr(self, "_display_all_table", None)
        if list_window is None or entry_table is None:
            return
        try:
            window_exists = list_window.winfo_exists()
        except tk.TclError:
            window_exists = False
        if not window_exists:
            self._display_all_window = None
            self._display_all_table = None
            return

        self._populate_display_all_table(entry_table, entries)
        if not entries:
            messagebox.showinfo(
                "No Saved Entries",
                "There are no saved password entries to display.",
                parent=list_window,
            )

    def _open_search_window(self):
        """Open one Search window, or raise the existing one."""
        search_window = getattr(self, "_search_window", None)
        if search_window is not None and search_window.winfo_exists():
            search_window.lift()
            search_window.focus_set()
            return

        search_window = tk.Toplevel(self)
        self._search_window = search_window
        search_window.title("Search Password Entries")
        search_window.geometry("500x390")
        search_window.resizable(False, False)
        search_window.transient(self)
        search_window.protocol("WM_DELETE_WINDOW", self._close_search_window)
        search_window.bind(
            "<Return>", lambda _event: self._search_password_entry()
        )
        search_window.bind("<Escape>", lambda _event: self._close_search_window())

        frame = ttk.Frame(search_window, padding=20)
        frame.pack(expand=True, fill="both")
        ttk.Label(frame, text="Search saved entries by description:").grid(
            column=0, row=0, columnspan=2, sticky="w", pady=(0, 8)
        )

        self._search_description = tk.StringVar(master=search_window)
        description_entry = ttk.Entry(
            frame, textvariable=self._search_description, width=42
        )
        description_entry.grid(column=0, row=1, columnspan=2, sticky="ew")
        description_entry.focus_set()

        controls = ttk.Frame(frame)
        controls.grid(column=0, row=2, columnspan=2, sticky="w", pady=12)
        ttk.Button(
            controls, text="Search", command=self._search_password_entry
        ).grid(column=0, row=0, padx=(0, 8))
        ttk.Button(
            controls, text="Close", command=self._close_search_window
        ).grid(column=1, row=0)
        self._search_delete_button = ttk.Button(
            controls,
            text="Delete",
            command=self._delete_search_entry,
            state="disabled",
        )
        self._search_delete_button.grid(column=2, row=0, padx=(8, 0))

        results = ttk.LabelFrame(frame, text="Matching Entry", padding=12)
        results.grid(column=0, row=3, columnspan=2, sticky="ew")
        self._search_result_description = tk.StringVar(master=search_window)
        self._search_result_username = tk.StringVar(master=search_window)
        self._search_result_password = tk.StringVar(master=search_window)
        for row, label, variable, show in (
            (0, "Description:", self._search_result_description, None),
            (1, "Username:", self._search_result_username, None),
            (2, "Password:", self._search_result_password, "*"),
        ):
            ttk.Label(results, text=label).grid(
                column=0, row=row, sticky="e", padx=(0, 8), pady=6
            )
            ttk.Entry(
                results,
                textvariable=variable,
                show=show,
                state="readonly",
                width=36,
            ).grid(column=1, row=row, sticky="ew", pady=6)
        results.columnconfigure(1, weight=1)
        frame.columnconfigure(1, weight=1)

    def _close_search_window(self):
        """Close the Search window and clear its widget references."""
        search_window = getattr(self, "_search_window", None)
        if search_window is not None and search_window.winfo_exists():
            search_window.destroy()
        self._search_window = None
        self._search_description = None
        self._search_result_description = None
        self._search_result_username = None
        self._search_result_password = None
        self._search_delete_button = None
        self._search_selected_description = None

    def _clear_search_results(self):
        """Clear any previous credentials before attempting another search."""
        for name in (
            "_search_result_description",
            "_search_result_username",
            "_search_result_password",
        ):
            variable = getattr(self, name, None)
            if variable is not None:
                variable.set("")
        self._search_selected_description = None
        delete_button = getattr(self, "_search_delete_button", None)
        if delete_button is not None:
            delete_button.configure(state="disabled")

    def _delete_search_entry(self):
        """Confirm and permanently remove the currently selected password entry."""
        description = getattr(self, "_search_selected_description", None)
        if description is None:
            return

        search_window = getattr(self, "_search_window", None)
        if search_window is None:
            search_window = self
        confirmed = messagebox.askyesno(
            "Confirm Deletion",
            f"Are you sure you want to permanently delete '{description}'?",
            parent=search_window,
        )
        if not confirmed:
            return

        try:
            storage = PasswordEntryStorage()
            deleted = storage.delete_entry(description)
        except PasswordEntryStorageError as error:
            messagebox.showerror("Storage Error", str(error), parent=search_window)
            return

        if not deleted:
            self._clear_search_results()
            messagebox.showinfo(
                "Entry Not Found",
                "That password entry no longer exists.",
                parent=search_window,
            )
            return

        self._refresh_open_display_all_window(storage.entries)
        self._clear_search_results()
        messagebox.showinfo(
            "Entry Deleted",
            "The password entry was deleted successfully.",
            parent=search_window,
        )

    # PRESENTATION NOTE: This function searches for an entry using its description.
    # It loads the saved entries, finds a matching description, and fills in the Search window's username and password fields.
    # It reports blank searches, missing entries, and storage problems without crashing the application.
    def _search_password_entry(self):
        """Find credentials by description and show them in the Search window."""
        description = self._search_description.get()
        self._clear_search_results()
        search_window = getattr(self, "_search_window", None)
        if search_window is None:
            search_window = self

        # A description is required because it tells the app which entry to find.
        if not description.strip():
            messagebox.showerror(
                "Missing Description",
                "Please enter a description before searching.",
                parent=search_window,
            )
            return

        try:
            # Opening storage reloads saved entries, including entries from earlier runs.
            storage = PasswordEntryStorage()
            entry = storage.find_entry(description)
        except PasswordEntryStorageError as error:
            # A damaged or unreadable file should produce a clear message, not a crash.
            messagebox.showerror("Storage Error", str(error), parent=search_window)
            return

        if entry is None:
            messagebox.showinfo(
                "Entry Not Found",
                "No saved entry matches that description.",
                parent=search_window,
            )
            return

        self._search_result_description.set(entry.description)
        self._search_result_username.set(entry.username)
        self._search_result_password.set(entry.password)
        self._search_selected_description = entry.description
        self._search_delete_button.configure(state="normal")

    # PRESENTATION NOTE: This function shows every saved entry in a separate window.
    # It sorts descriptions alphabetically and displays the description and username with a masked password.
    # Masking prevents the saved password from appearing as readable text in this list.
    def _display_all_password_entries(self):
        """Show every saved entry in a separate, alphabetically sorted window."""
        try:
            # Loading storage reads current entries from disk without changing the file.
            entries = PasswordEntryStorage().entries
        except PasswordEntryStorageError as error:
            # Report read failures before creating a window with incomplete information.
            messagebox.showerror("Storage Error", str(error), parent=self)
            return

        if not entries:
            messagebox.showinfo(
                "No Saved Entries",
                "There are no saved password entries to display.",
                parent=self,
            )
            return

        list_window = getattr(self, "_display_all_window", None)
        entry_table = getattr(self, "_display_all_table", None)
        if list_window is not None and entry_table is not None:
            if list_window.winfo_exists():
                self._populate_display_all_table(entry_table, entries)
                list_window.lift()
                return
            self._display_all_window = None
            self._display_all_table = None

        list_window = tk.Toplevel(self)
        self._display_all_window = list_window
        list_window.title("Saved Password Entries")
        list_window.geometry("620x320")
        list_frame = ttk.Frame(list_window, padding=12)
        list_frame.pack(expand=True, fill="both")

        columns = ("description", "username", "password")
        entry_table = ttk.Treeview(
            list_frame, columns=columns, show="headings"
        )
        self._display_all_table = entry_table
        for column, heading in (
            ("description", "Description"),
            ("username", "Username"),
            ("password", "Password"),
        ):
            entry_table.heading(column, text=heading)
            entry_table.column(column, anchor="w", width=180)

        scrollbar = ttk.Scrollbar(
            list_frame, orient="vertical", command=entry_table.yview
        )
        entry_table.configure(yscrollcommand=scrollbar.set)
        entry_table.grid(row=0, column=0, sticky="nsew")
        scrollbar.grid(row=0, column=1, sticky="ns")
        list_frame.rowconfigure(0, weight=1)
        list_frame.columnconfigure(0, weight=1)

        self._populate_display_all_table(entry_table, entries)

    @staticmethod
    def _populate_display_all_table(entry_table, entries):
        """Replace the table rows with sorted entries and masked passwords."""
        entry_table.delete(*entry_table.get_children())
        # Sort without regard to capitalization; never put plaintext passwords in the table.
        sorted_entries = sorted(
            entries, key=lambda saved_entry: saved_entry.description.casefold()
        )
        for entry in sorted_entries:
            entry_table.insert(
                "",
                "end",
                values=(entry.description, entry.username, "********"),
            )

    def _center_window(self):
        """Center the first window on the desktop."""
        self.update_idletasks()
        x = (self.winfo_screenwidth() - self.winfo_width()) // 2
        y = (self.winfo_screenheight() - self.winfo_height()) // 2
        self.geometry(f"+{x}+{y}")

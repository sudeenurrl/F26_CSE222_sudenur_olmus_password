"""Login window class for Password Manager Milestone 2."""

import logging
from pathlib import Path
import tkinter as tk
from tkinter import messagebox, ttk

from application.account_service import AccountValidationError, verify_account


PASSWORD_MANAGER_LOGIN_LOGO = (
    Path(__file__).resolve().parent.parent
    / "assets"
    / "password_manager_logo_login.png"
)
MAIN_BACKGROUND = "#1E1E1E"
INPUT_BACKGROUND = "#292929"
INPUT_BORDER = "#555555"
PRIMARY_TEXT = "#FFFFFF"
SECONDARY_TEXT = "#BDBDBD"
SELECTION_PURPLE = "#7C3AED"
LAVENDER_ACCENT = "#A78BFA"


class LoginGUI(tk.Toplevel):
    """Verify account credentials and notify the main window after login."""

    def __init__(self, parent, on_success):
        super().__init__(parent)
        self.title("Password Manager - Login")
        self.geometry("420x500")
        self.resizable(False, False)
        self.configure(background=MAIN_BACKGROUND)
        self.transient(parent)
        self.columnconfigure(0, weight=1)
        self.rowconfigure(0, weight=1)
        self.on_success = on_success
        self._build_interface()
        self.bind("<Return>", self._handle_return)
        self._center_over_parent(parent)
        self.wait_visibility()
        self.lift()
        self.grab_set()
        self.username_entry.focus_set()

    def _build_interface(self):
        """Build the username and masked-password login form."""
        style = ttk.Style(self)
        style.configure(
            "PasswordManagerLogin.TFrame",
            background=MAIN_BACKGROUND,
        )
        frame = ttk.Frame(
            self,
            padding=(30, 20),
            style="PasswordManagerLogin.TFrame",
        )
        frame.place(relx=0.5, rely=0.5, anchor="center")
        frame.columnconfigure(1, weight=1)

        self._logo_image = self._load_password_manager_logo()
        next_row = 0
        if self._logo_image is not None:
            tk.Label(
                frame,
                image=self._logo_image,
                background=MAIN_BACKGROUND,
                borderwidth=0,
            ).grid(
                column=0,
                row=next_row,
                columnspan=2,
                pady=(0, 12),
            )
            next_row += 1

        tk.Label(
            frame,
            text="Password Manager",
            font=("Arial", 22, "bold"),
            foreground=PRIMARY_TEXT,
            background=MAIN_BACKGROUND,
        ).grid(column=0, row=next_row, columnspan=2, pady=(0, 4))
        next_row += 1
        tk.Label(
            frame,
            text="Welcome back! Please log in.",
            font=("Arial", 11),
            foreground=SECONDARY_TEXT,
            background=MAIN_BACKGROUND,
        ).grid(column=0, row=next_row, columnspan=2, pady=(0, 22))
        next_row += 1

        self.username = tk.StringVar()
        self.password = tk.StringVar()
        tk.Label(
            frame,
            text="Username",
            font=("Arial", 10, "bold"),
            foreground=PRIMARY_TEXT,
            background=MAIN_BACKGROUND,
            anchor="w",
        ).grid(
            column=0, row=next_row, columnspan=2, sticky="w", pady=(0, 6)
        )
        next_row += 1
        self.username_entry = tk.Entry(
            frame,
            textvariable=self.username,
            justify="left",
            width=36,
            font=("Arial", 12),
            foreground=PRIMARY_TEXT,
            background=INPUT_BACKGROUND,
            insertbackground=PRIMARY_TEXT,
            selectbackground=SELECTION_PURPLE,
            selectforeground=PRIMARY_TEXT,
            relief="flat",
            borderwidth=0,
            highlightthickness=1,
            highlightbackground=INPUT_BORDER,
            highlightcolor=LAVENDER_ACCENT,
        )
        self.username_entry.grid(
            column=0, row=next_row, columnspan=2, sticky="ew", ipady=6
        )
        next_row += 1
        tk.Label(
            frame,
            text="Password",
            font=("Arial", 10, "bold"),
            foreground=PRIMARY_TEXT,
            background=MAIN_BACKGROUND,
            anchor="w",
        ).grid(
            column=0,
            row=next_row,
            columnspan=2,
            sticky="w",
            pady=(16, 6),
        )
        next_row += 1
        self.password_entry = tk.Entry(
            frame,
            textvariable=self.password,
            show="*",
            justify="left",
            width=36,
            font=("Arial", 12),
            foreground=PRIMARY_TEXT,
            background=INPUT_BACKGROUND,
            insertbackground=PRIMARY_TEXT,
            selectbackground=SELECTION_PURPLE,
            selectforeground=PRIMARY_TEXT,
            relief="flat",
            borderwidth=0,
            highlightthickness=1,
            highlightbackground=INPUT_BORDER,
            highlightcolor=LAVENDER_ACCENT,
        )
        self.password_entry.grid(
            column=0, row=next_row, columnspan=2, sticky="ew", ipady=6
        )
        next_row += 1
        buttons = tk.Frame(frame, background=MAIN_BACKGROUND)
        buttons.grid(column=0, row=next_row, columnspan=2, pady=(22, 0))
        self.login_button = ttk.Button(
            buttons,
            text="Login",
            command=self.login,
            width=14,
        )
        self.login_button.grid(column=0, row=0, padx=(0, 8))
        self.cancel_button = ttk.Button(
            buttons,
            text="Cancel",
            command=self.destroy,
            width=14,
        )
        self.cancel_button.grid(column=1, row=0, padx=(8, 0))
        next_row += 1

        footer = tk.Frame(frame, background=MAIN_BACKGROUND)
        footer.grid(column=0, row=next_row, columnspan=2, pady=(18, 0))
        lock_icon = tk.Canvas(
            footer,
            width=20,
            height=20,
            background=MAIN_BACKGROUND,
            highlightthickness=0,
            borderwidth=0,
        )
        lock_icon.create_arc(
            4,
            1,
            16,
            14,
            start=180,
            extent=180,
            style=tk.ARC,
            outline=LAVENDER_ACCENT,
            width=2,
        )
        lock_icon.create_rectangle(
            3, 8, 17, 19, fill=LAVENDER_ACCENT, outline=LAVENDER_ACCENT
        )
        lock_icon.create_oval(
            8, 11, 12, 15, fill=MAIN_BACKGROUND, outline=MAIN_BACKGROUND
        )
        lock_icon.pack(side="left", padx=(0, 6))
        tk.Label(
            footer,
            text="Password protection",
            font=("Arial", 9),
            foreground=LAVENDER_ACCENT,
            background=MAIN_BACKGROUND,
        ).pack(side="left")

    @staticmethod
    def _load_password_manager_logo():
        """Load the antialiased login logo while preserving fallback behavior."""
        try:
            return tk.PhotoImage(file=str(PASSWORD_MANAGER_LOGIN_LOGO))
        except (OSError, tk.TclError) as error:
            logging.getLogger(__name__).warning(
                "Could not load Password Manager logo from %s: %s",
                PASSWORD_MANAGER_LOGIN_LOGO,
                error,
            )
            return None

    def _handle_return(self, event):
        """Submit when Enter is pressed in either credential field."""
        if event.widget in (self.username_entry, self.password_entry):
            self.login()

    # PRESENTATION NOTE: This function handles the Login button.
    # It asks the account service to compare the entered details with the saved account information.
    # If the details are wrong, it clears the password and lets the user try again; if they match, it opens the main screen.
    def login(self):
        """Verify saved credentials and clear invalid password input."""
        # Disable first to avoid duplicate login attempts from repeated clicks.
        self.login_button.configure(state="disabled")
        try:
            # The account service checks the entered values against saved account data.
            verified = verify_account(self.username.get(), self.password.get())
        except AccountValidationError as error:
            messagebox.showerror("Login Error", str(error), parent=self)
            verified = False
        else:
            if not verified:
                messagebox.showerror(
                    "Login Error", "The username or password is not valid.", parent=self
                )
        if not verified:
            # Clear a failed password so it is not left visible in the form.
            self.password_entry.delete(0, tk.END)
            self.login_button.configure(state="normal")
            self.password_entry.focus_set()
            return
        username = self.username.get().strip()
        self.destroy()
        # Tell the main window to show the password-entry screen after login.
        self.on_success(username)

    def _center_over_parent(self, parent):
        """Place the login dialog near the center of the main window."""
        self.update_idletasks()
        x = parent.winfo_rootx() + (parent.winfo_width() - self.winfo_width()) // 2
        y = parent.winfo_rooty() + (parent.winfo_height() - self.winfo_height()) // 2
        self.geometry(f"+{max(0, x)}+{max(0, y)}")

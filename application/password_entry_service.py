"""Local JSON storage for password entries."""

import json
import os
import secrets
import tempfile
from dataclasses import dataclass
from pathlib import Path

from application.password_entry_crypto import (
    FORMAT_NAME,
    KEY_SIZE,
    PasswordEntryCryptoError,
    decrypt_entries,
    encrypt_entries,
)


ENTRIES_FILE = Path(__file__).resolve().parent.parent / "data" / "password_entries.json"


class PasswordEntryStorageError(ValueError):
    """Raised when password-entry data cannot be read or saved safely."""


@dataclass(frozen=True)
class PasswordEntry:
    """Keep the description and its login credentials together."""

    description: str
    username: str
    password: str


class PasswordEntryStorage:
    """Load and save password entries in a project-local JSON file."""

    def __init__(
        self,
        file_path: Path | str = ENTRIES_FILE,
        key: bytes | None = None,
        key_path: Path | str | None = None,
    ):
        self.file_path = Path(file_path)
        self.key_path = (
            Path(key_path)
            if key_path is not None
            else self.file_path.with_name("password_entries.key")
        )
        if key is not None and (not isinstance(key, bytes) or len(key) != KEY_SIZE):
            raise PasswordEntryStorageError("The encryption key must be 32 bytes.")
        self._key = key
        # Load saved JSON so entries are still available after restarting the app.
        self.entries = self.load_entries()

# PRESENTATION NOTE: This function reads saved password entries from the JSON file.
# It checks that the file can be read and that each record has the expected information.
# Reporting damaged data clearly helps protect existing entries instead of silently ignoring problems.
    def load_entries(self) -> list[PasswordEntry]:
        """Load entries, treating a missing file as an empty collection."""
        try:
            with self.file_path.open("r", encoding="utf-8") as entries_file:
                saved_entries = json.load(entries_file)
        except FileNotFoundError:
            self.entries = []
            return self.entries
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            raise PasswordEntryStorageError(
                "Saved password entries could not be read."
            ) from error

        if isinstance(saved_entries, dict) and saved_entries.get("format") == FORMAT_NAME:
            self.entries = self._decrypt_entries(saved_entries)
        else:
            # Validate the whole file before using any of its records.
            self.entries = self._validate_entries(saved_entries)
        return self.entries

    def find_entry(self, description: str) -> PasswordEntry | None:
        """Find a saved entry by description, ignoring case and extra spaces."""
        description_key = description.strip().casefold()
        for entry in self.entries:
            # Match descriptions the same way saving checks uniqueness.
            if entry.description.strip().casefold() == description_key:
                return entry
        return None

    def delete_entry(self, description: str) -> bool:
        """Delete one matching entry through the validated atomic save path."""
        existing_entries, is_legacy = self._read_existing_entries()
        description_key = description.strip().casefold()
        matching_entry = next(
            (
                entry
                for entry in existing_entries
                if entry.description.strip().casefold() == description_key
            ),
            None,
        )
        if matching_entry is None:
            self.entries = existing_entries
            return False

        remaining_entries = [
            entry for entry in existing_entries if entry != matching_entry
        ]
        self.entries = existing_entries
        if is_legacy:
            # Migrate every validated legacy record before applying deletion.
            self.save_entries(existing_entries)
        self.save_entries(remaining_entries)
        return True

# PRESENTATION NOTE: This function saves password entries in JSON so they remain after the app closes.
# It validates the entries, writes a temporary file, and replaces the saved file only after the write succeeds.
# This reduces the chance that a failed save will leave the user's data partly written.
    def save_entries(self, entries: list[PasswordEntry] | None = None) -> None:
        """Save entries as JSON so they are retained across application restarts."""
        entries_to_save = self.entries if entries is None else entries
        # Check every record before opening the destination for replacement.
        validated_entries = self._validate_entries(
            [
                {
                    "description": entry.description,
                    "username": entry.username,
                    "password": entry.password,
                }
                for entry in entries_to_save
                if isinstance(entry, PasswordEntry)
            ]
        )
        if len(validated_entries) != len(entries_to_save):
            raise PasswordEntryStorageError("Password entries have an invalid format.")

        # Refuse to replace existing data unless it can be read safely.
        existing_entries, is_legacy = self._read_existing_entries()
        if is_legacy and any(
            entry not in validated_entries for entry in existing_entries
        ):
            raise PasswordEntryStorageError(
                "All existing legacy password entries must be retained during migration."
            )
        key = self._get_key(create=True)
        try:
            encrypted_document = encrypt_entries(
                [
                    {
                        "description": entry.description,
                        "username": entry.username,
                        "password": entry.password,
                    }
                    for entry in validated_entries
                ],
                key,
            )
        except PasswordEntryCryptoError as error:
            raise PasswordEntryStorageError(str(error)) from error

        temporary_file = None
        try:
            self.file_path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.file_path.parent,
                prefix=f"{self.file_path.stem}-",
                suffix=".tmp",
                delete=False,
            ) as entries_file:
                temporary_file = Path(entries_file.name)
                # JSON gives each entry named fields that can be sorted by description later.
                json.dump(
                    encrypted_document,
                    entries_file,
                    indent=2,
                )
            self._verify_encrypted_file(temporary_file, key, validated_entries)
            # Replace only after the complete encrypted file has been verified.
            os.replace(temporary_file, self.file_path)
        except (OSError, UnicodeError) as error:
            raise PasswordEntryStorageError(
                "Password entries could not be saved."
            ) from error
        finally:
            if temporary_file is not None:
                try:
                    temporary_file.unlink(missing_ok=True)
                except OSError:
                    pass

        self.entries = validated_entries

    def _read_existing_entries(self) -> tuple[list[PasswordEntry], bool]:
        """Read and validate existing entries, identifying legacy plaintext data."""
        try:
            with self.file_path.open("r", encoding="utf-8") as entries_file:
                saved_entries = json.load(entries_file)
        except FileNotFoundError:
            return [], False
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            raise PasswordEntryStorageError(
                "Existing password-entry data could not be read safely."
            ) from error
        if isinstance(saved_entries, list):
            return self._validate_entries(saved_entries), True
        if isinstance(saved_entries, dict) and saved_entries.get("format") == FORMAT_NAME:
            return self._decrypt_entries(saved_entries), False
        return self._validate_entries(saved_entries), False

    def _decrypt_entries(self, document: dict[str, object]) -> list[PasswordEntry]:
        """Authenticate and decrypt a versioned password-entry document."""
        key = self._get_key()
        return self._decrypt_document(document, key)

    @classmethod
    def _decrypt_document(
        cls, document: dict[str, object], key: bytes
    ) -> list[PasswordEntry]:
        """Authenticate, decrypt, and validate an encrypted document."""
        try:
            decrypted_entries = decrypt_entries(document, key)
        except PasswordEntryCryptoError as error:
            raise PasswordEntryStorageError(str(error)) from error
        return cls._validate_entries(decrypted_entries)

    @classmethod
    def _verify_encrypted_file(
        cls,
        file_path: Path,
        key: bytes,
        expected_entries: list[PasswordEntry],
    ) -> None:
        """Read back a temporary encrypted file and confirm its full contents."""
        try:
            with file_path.open("r", encoding="utf-8") as entries_file:
                document = json.load(entries_file)
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            raise PasswordEntryStorageError(
                "Encrypted password entries could not be verified."
            ) from error

        if not isinstance(document, dict):
            raise PasswordEntryStorageError(
                "Encrypted password entries could not be verified."
            )
        verified_entries = cls._decrypt_document(document, key)
        if verified_entries != expected_entries:
            raise PasswordEntryStorageError(
                "Encrypted password entries could not be verified."
            )

    def _get_key(self, create: bool = False) -> bytes:
        """Load the local key, creating it only when saving new encrypted data."""
        if self._key is not None:
            return self._key

        try:
            key = self.key_path.read_bytes()
        except FileNotFoundError:
            if not create:
                raise PasswordEntryStorageError(
                    "The encryption key is missing; existing encrypted password entries cannot be decrypted."
                ) from None
            return self._create_key()
        except OSError as error:
            raise PasswordEntryStorageError(
                "The local encryption key could not be read."
            ) from error

        if len(key) != KEY_SIZE:
            raise PasswordEntryStorageError("The local encryption key is invalid.")
        self._key = key
        return key

    def _create_key(self) -> bytes:
        """Create a random key without replacing a key created by another process."""
        key = secrets.token_bytes(KEY_SIZE)
        try:
            self.key_path.parent.mkdir(parents=True, exist_ok=True)
            descriptor = os.open(
                self.key_path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600,
            )
        except FileExistsError:
            return self._get_key()
        except OSError as error:
            raise PasswordEntryStorageError(
                "The local encryption key could not be created."
            ) from error

        try:
            with os.fdopen(descriptor, "wb") as key_file:
                key_file.write(key)
                key_file.flush()
                os.fsync(key_file.fileno())
            if os.name == "posix":
                os.chmod(self.key_path, 0o600)
        except OSError as error:
            try:
                self.key_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise PasswordEntryStorageError(
                "The local encryption key could not be created."
            ) from error

        self._key = key
        return key

# PRESENTATION NOTE: This function checks every entry loaded from or saved to the JSON file.
# It requires nonblank description, username, and password values and rejects duplicate descriptions.
# These checks keep invalid or ambiguous records out of the saved collection.
    @staticmethod
    def _validate_entries(saved_entries: object) -> list[PasswordEntry]:
        """Check the JSON structure and enforce unique, nonempty descriptions."""
        if not isinstance(saved_entries, list):
            raise PasswordEntryStorageError(
                "Saved password entries have an invalid format."
            )

        entries = []
        descriptions = set()
        for saved_entry in saved_entries:
            if not isinstance(saved_entry, dict):
                raise PasswordEntryStorageError(
                    "Saved password entries have an invalid format."
                )

            description = saved_entry.get("description")
            username = saved_entry.get("username")
            password = saved_entry.get("password")
            if (
                not isinstance(description, str)
                or not description.strip()
                or not isinstance(username, str)
                or not username.strip()
                or not isinstance(password, str)
                or not password.strip()
            ):
                raise PasswordEntryStorageError(
                    "Each password entry must include a description, username, and password."
                )

            description_key = description.strip().casefold()
            if description_key in descriptions:
                raise PasswordEntryStorageError(
                    "Password-entry descriptions must be unique."
                )
            descriptions.add(description_key)
            entries.append(PasswordEntry(description, username, password))

        return entries

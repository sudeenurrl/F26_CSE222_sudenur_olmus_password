"""Tests for local password-entry storage using temporary files and fake values."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from application import password_entry_service
from application.password_entry_crypto import PasswordEntryCryptoError
from application.password_entry_service import (
    PasswordEntry,
    PasswordEntryStorage,
    PasswordEntryStorageError,
)


class PasswordEntryStorageTests(unittest.TestCase):
    """Keep storage tests isolated from the project's real data folder."""

    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.entries_file = Path(self.temporary_directory.name) / "entries.json"
        self.key_file = Path(self.temporary_directory.name) / "password_entries.key"

    def tearDown(self):
        self.temporary_directory.cleanup()

    def test_entries_can_be_saved_and_loaded_after_restart(self):
        entries = [
            PasswordEntry("Email", "fake-user", "fake-password"),
            PasswordEntry("Forum", "another-fake-user", "another-fake-password"),
        ]
        PasswordEntryStorage(self.entries_file).save_entries(entries)

        restarted_storage = PasswordEntryStorage(self.entries_file)

        self.assertEqual(restarted_storage.entries, entries)
        saved_json = json.loads(self.entries_file.read_text(encoding="utf-8"))
        self.assertEqual(saved_json["format"], "cse222-password-entries")
        self.assertEqual(len(self.key_file.read_bytes()), 32)
        for value in ("Email", "fake-user", "fake-password"):
            self.assertNotIn(value, self.entries_file.read_text(encoding="utf-8"))

    @unittest.skipUnless(os.name == "posix", "POSIX permissions are required")
    def test_generated_key_has_restricted_permissions(self):
        storage = PasswordEntryStorage(self.entries_file)
        storage.save_entries([PasswordEntry("Email", "fake-user", "fake-password")])

        self.assertEqual(self.key_file.stat().st_mode & 0o777, 0o600)

    def test_injected_key_round_trips_without_writing_a_key_file(self):
        injected_key = bytes(range(32))
        entries = [PasswordEntry("Email", "fake-user", "fake-password")]

        PasswordEntryStorage(self.entries_file, key=injected_key).save_entries(entries)
        restarted_storage = PasswordEntryStorage(self.entries_file, key=injected_key)

        self.assertEqual(restarted_storage.entries, entries)
        self.assertFalse(self.key_file.exists())

    def test_missing_encryption_key_is_not_regenerated(self):
        PasswordEntryStorage(self.entries_file).save_entries(
            [PasswordEntry("Email", "fake-user", "fake-password")]
        )
        self.key_file.unlink()

        with self.assertRaisesRegex(PasswordEntryStorageError, "key is missing"):
            PasswordEntryStorage(self.entries_file)

        self.assertFalse(self.key_file.exists())

    def test_incorrect_key_is_reported(self):
        PasswordEntryStorage(self.entries_file).save_entries(
            [PasswordEntry("Email", "fake-user", "fake-password")]
        )

        with self.assertRaisesRegex(
            PasswordEntryStorageError, "could not be authenticated"
        ):
            PasswordEntryStorage(self.entries_file, key=bytes(reversed(range(32))))

    def test_tampered_ciphertext_is_reported(self):
        PasswordEntryStorage(self.entries_file).save_entries(
            [PasswordEntry("Email", "fake-user", "fake-password")]
        )
        saved_json = json.loads(self.entries_file.read_text(encoding="utf-8"))
        saved_json["entries"][0]["password"] = "AAAA"
        self.entries_file.write_text(json.dumps(saved_json), encoding="utf-8")

        with self.assertRaisesRegex(
            PasswordEntryStorageError, "could not be authenticated"
        ):
            PasswordEntryStorage(self.entries_file)

    def test_corrupted_ciphertext_encoding_is_reported(self):
        PasswordEntryStorage(self.entries_file).save_entries(
            [PasswordEntry("Email", "fake-user", "fake-password")]
        )
        saved_json = json.loads(self.entries_file.read_text(encoding="utf-8"))
        saved_json["entries"][0]["password"] = "not valid base64!"
        self.entries_file.write_text(json.dumps(saved_json), encoding="utf-8")

        with self.assertRaisesRegex(
            PasswordEntryStorageError, "could not be authenticated"
        ):
            PasswordEntryStorage(self.entries_file)

    def test_legacy_records_migrate_on_explicit_save_and_survive_restart(self):
        legacy_entries = [
            {
                "description": "Email",
                "username": "fictional-user",
                "password": "fictional-password",
            }
        ]
        original_data = json.dumps(legacy_entries).encode("utf-8")
        self.entries_file.write_bytes(original_data)

        storage = PasswordEntryStorage(self.entries_file)
        # Loading remains read-only; migration occurs only after an explicit save.
        self.assertEqual(self.entries_file.read_bytes(), original_data)
        additional_entry = PasswordEntry(
            "Forum", "another-fictional-user", "another-fictional-password"
        )
        migrated_entries = storage.entries + [additional_entry]
        storage.save_entries(migrated_entries)

        encrypted_document = json.loads(
            self.entries_file.read_text(encoding="utf-8")
        )
        self.assertEqual(
            encrypted_document["format"], "cse222-password-entries"
        )
        serialized_document = json.dumps(encrypted_document)
        for value in ("Email", "fictional-user", "fictional-password"):
            self.assertNotIn(value, serialized_document)

        restarted_storage = PasswordEntryStorage(self.entries_file)
        self.assertEqual(
            restarted_storage.entries,
            [
                PasswordEntry("Email", "fictional-user", "fictional-password"),
                additional_entry,
            ],
        )

    def test_failed_migration_replacement_preserves_original_records(self):
        legacy_entries = [
            {
                "description": "Email",
                "username": "fictional-user",
                "password": "fictional-password",
            }
        ]
        original_data = json.dumps(legacy_entries).encode("utf-8")
        self.entries_file.write_bytes(original_data)
        storage = PasswordEntryStorage(self.entries_file)

        with patch.object(password_entry_service.os, "replace", side_effect=OSError):
            with self.assertRaises(PasswordEntryStorageError):
                storage.save_entries(storage.entries)

        self.assertEqual(self.entries_file.read_bytes(), original_data)
        self.assertEqual(list(self.entries_file.parent.glob("*.tmp")), [])

    def test_encryption_failure_preserves_legacy_file(self):
        legacy_entries = [
            {
                "description": "Email",
                "username": "fictional-user",
                "password": "fictional-password",
            }
        ]
        original_data = json.dumps(legacy_entries).encode("utf-8")
        self.entries_file.write_bytes(original_data)
        storage = PasswordEntryStorage(self.entries_file)

        with patch.object(
            password_entry_service,
            "encrypt_entries",
            side_effect=PasswordEntryCryptoError("encryption failed"),
        ):
            with self.assertRaisesRegex(PasswordEntryStorageError, "encryption failed"):
                storage.save_entries(storage.entries)

        self.assertEqual(self.entries_file.read_bytes(), original_data)
        self.assertEqual(list(self.entries_file.parent.glob("*.tmp")), [])

    def test_migration_rejects_dropping_existing_legacy_records(self):
        legacy_entries = [
            {
                "description": "Email",
                "username": "fictional-user",
                "password": "fictional-password",
            },
            {
                "description": "Forum",
                "username": "another-fictional-user",
                "password": "another-fictional-password",
            },
        ]
        original_data = json.dumps(legacy_entries).encode("utf-8")
        self.entries_file.write_bytes(original_data)
        storage = PasswordEntryStorage(self.entries_file)

        with self.assertRaisesRegex(PasswordEntryStorageError, "must be retained"):
            storage.save_entries(storage.entries[:1])

        self.assertEqual(self.entries_file.read_bytes(), original_data)
        self.assertFalse(self.key_file.exists())

    def test_corrupted_legacy_records_are_not_migrated(self):
        legacy_entries = [
            {
                "description": "Email",
                "username": "",
                "password": "fictional-password",
            }
        ]
        original_data = json.dumps(legacy_entries).encode("utf-8")
        self.entries_file.write_bytes(original_data)

        with self.assertRaises(PasswordEntryStorageError):
            PasswordEntryStorage(self.entries_file)

        self.assertEqual(self.entries_file.read_bytes(), original_data)
        self.assertFalse(self.key_file.exists())

    def test_missing_entries_file_does_not_create_key(self):
        PasswordEntryStorage(self.entries_file)

        self.assertFalse(self.key_file.exists())

    def test_missing_file_starts_with_empty_entries(self):
        storage = PasswordEntryStorage(self.entries_file)

        self.assertEqual(storage.entries, [])

    def test_find_entry_ignores_description_case_and_extra_spaces(self):
        storage = PasswordEntryStorage(self.entries_file)
        saved_entry = PasswordEntry("Email", "fake-user", "fake-password")
        storage.save_entries([saved_entry])

        found_entry = PasswordEntryStorage(self.entries_file).find_entry(" email ")

        self.assertEqual(found_entry, saved_entry)

    def test_find_entry_returns_none_when_description_is_not_saved(self):
        storage = PasswordEntryStorage(self.entries_file)

        self.assertIsNone(storage.find_entry("Missing"))

    def test_delete_entry_uses_case_insensitive_description_and_persists(self):
        entries = [
            PasswordEntry("Email", "fictional-user", "fictional-password"),
            PasswordEntry("Forum", "another-fictional-user", "another-fictional-password"),
        ]
        PasswordEntryStorage(self.entries_file).save_entries(entries)
        storage = PasswordEntryStorage(self.entries_file)

        self.assertTrue(storage.delete_entry("  email "))

        restarted_storage = PasswordEntryStorage(self.entries_file)
        self.assertEqual(
            restarted_storage.entries,
            [PasswordEntry("Forum", "another-fictional-user", "another-fictional-password")],
        )
        saved_document = json.loads(self.entries_file.read_text(encoding="utf-8"))
        self.assertEqual(saved_document["format"], "cse222-password-entries")
        self.assertNotIn("fictional-password", self.entries_file.read_text(encoding="utf-8"))

    def test_delete_missing_entry_does_not_change_storage(self):
        entries = [PasswordEntry("Email", "fictional-user", "fictional-password")]
        PasswordEntryStorage(self.entries_file).save_entries(entries)
        original_data = self.entries_file.read_bytes()

        self.assertFalse(PasswordEntryStorage(self.entries_file).delete_entry("Missing"))

        self.assertEqual(self.entries_file.read_bytes(), original_data)
        self.assertEqual(PasswordEntryStorage(self.entries_file).entries, entries)

    def test_failed_delete_write_preserves_existing_encrypted_records(self):
        entries = [
            PasswordEntry("Email", "fictional-user", "fictional-password"),
            PasswordEntry("Forum", "another-fictional-user", "another-fictional-password"),
        ]
        PasswordEntryStorage(self.entries_file).save_entries(entries)
        original_data = self.entries_file.read_bytes()

        with patch.object(password_entry_service.os, "replace", side_effect=OSError):
            with self.assertRaises(PasswordEntryStorageError):
                PasswordEntryStorage(self.entries_file).delete_entry("Email")

        self.assertEqual(self.entries_file.read_bytes(), original_data)
        self.assertEqual(PasswordEntryStorage(self.entries_file).entries, entries)
        self.assertEqual(list(self.entries_file.parent.glob("*.tmp")), [])

    def test_delete_legacy_record_migrates_all_records_before_deleting(self):
        legacy_entries = [
            {
                "description": "Email",
                "username": "fictional-user",
                "password": "fictional-password",
            },
            {
                "description": "Forum",
                "username": "another-fictional-user",
                "password": "another-fictional-password",
            },
        ]
        self.entries_file.write_text(json.dumps(legacy_entries), encoding="utf-8")

        self.assertTrue(PasswordEntryStorage(self.entries_file).delete_entry("Email"))

        restarted_storage = PasswordEntryStorage(self.entries_file)
        self.assertEqual(
            restarted_storage.entries,
            [PasswordEntry("Forum", "another-fictional-user", "another-fictional-password")],
        )
        self.assertEqual(
            json.loads(self.entries_file.read_text(encoding="utf-8"))["format"],
            "cse222-password-entries",
        )

    def test_failed_legacy_delete_keeps_all_records_in_encrypted_storage(self):
        legacy_entries = [
            {
                "description": "Email",
                "username": "fictional-user",
                "password": "fictional-password",
            },
            {
                "description": "Forum",
                "username": "another-fictional-user",
                "password": "another-fictional-password",
            },
        ]
        self.entries_file.write_text(json.dumps(legacy_entries), encoding="utf-8")
        real_replace = os.replace
        replace_calls = 0

        def fail_second_replace(source, destination):
            nonlocal replace_calls
            replace_calls += 1
            if replace_calls == 2:
                raise OSError("simulated delete write failure")
            real_replace(source, destination)

        with patch.object(
            password_entry_service.os, "replace", side_effect=fail_second_replace
        ):
            with self.assertRaises(PasswordEntryStorageError):
                PasswordEntryStorage(self.entries_file).delete_entry("Email")

        self.assertEqual(replace_calls, 2)
        self.assertEqual(
            PasswordEntryStorage(self.entries_file).entries,
            [
                PasswordEntry("Email", "fictional-user", "fictional-password"),
                PasswordEntry("Forum", "another-fictional-user", "another-fictional-password"),
            ],
        )
        self.assertEqual(
            json.loads(self.entries_file.read_text(encoding="utf-8"))["format"],
            "cse222-password-entries",
        )

    def test_malformed_json_is_reported_without_overwriting_file(self):
        original_data = b"{"
        self.entries_file.write_bytes(original_data)

        with self.assertRaises(PasswordEntryStorageError):
            PasswordEntryStorage(self.entries_file)

        self.assertEqual(self.entries_file.read_bytes(), original_data)

    def test_save_does_not_overwrite_json_corrupted_after_loading(self):
        storage = PasswordEntryStorage(self.entries_file)
        self.entries_file.write_text("{", encoding="utf-8")
        original_data = self.entries_file.read_bytes()

        with self.assertRaises(PasswordEntryStorageError):
            storage.save_entries([PasswordEntry("Email", "fake-user", "fake-password")])

        self.assertEqual(self.entries_file.read_bytes(), original_data)

    def test_failed_write_preserves_existing_entries(self):
        storage = PasswordEntryStorage(self.entries_file)
        original_entries = [PasswordEntry("Email", "fake-user", "fake-password")]
        storage.save_entries(original_entries)
        original_data = self.entries_file.read_bytes()

        with patch.object(password_entry_service.os, "replace", side_effect=OSError):
            with self.assertRaises(PasswordEntryStorageError):
                storage.save_entries(
                    [PasswordEntry("Forum", "other-fake-user", "other-fake-password")]
                )

        self.assertEqual(self.entries_file.read_bytes(), original_data)
        self.assertEqual(list(self.entries_file.parent.glob("*.tmp")), [])

    def test_duplicate_descriptions_are_rejected(self):
        storage = PasswordEntryStorage(self.entries_file)

        with self.assertRaises(PasswordEntryStorageError):
            storage.save_entries(
                [
                    PasswordEntry("Email", "fake-user", "fake-password"),
                    PasswordEntry(" email ", "other-fake-user", "other-fake-password"),
                ]
            )


if __name__ == "__main__":
    unittest.main()

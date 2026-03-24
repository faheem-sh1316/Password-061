"""
Tests for Password Generator & Manager
Run with: python -m pytest tests/ -v
"""

import pytest
import string
from password_manager import (
    generate_password,
    check_strength,
    add_entry,
    get_entry,
    delete_entry,
    search_entries,
    list_entries,
    derive_key,
)

# ── Fixtures ──────────────────────────────────────────────────────────────────

@pytest.fixture
def empty_vault():
    return {"_meta": {"key_hash": "abc"}, "entries": {}}


@pytest.fixture
def populated_vault(empty_vault):
    add_entry(empty_vault, "GitHub", "alice@example.com", "S3cret!23", "work account")
    add_entry(empty_vault, "Gmail",  "alice@gmail.com",   "P@ss#2024")
    add_entry(empty_vault, "Netflix","alice@example.com", "N3tfl!x99")
    return empty_vault


# ── Generator Tests ───────────────────────────────────────────────────────────

class TestGeneratePassword:

    def test_default_length(self):
        pwd = generate_password()
        assert len(pwd) == 16

    def test_custom_length(self):
        for length in [8, 20, 32, 64]:
            assert len(generate_password(length=length)) == length

    def test_contains_uppercase(self):
        pwd = generate_password(length=50, use_uppercase=True, use_digits=False, use_symbols=False)
        assert any(c.isupper() for c in pwd)

    def test_no_uppercase(self):
        pwd = generate_password(length=50, use_uppercase=False, use_digits=False, use_symbols=False)
        assert not any(c.isupper() for c in pwd)

    def test_contains_digits(self):
        pwd = generate_password(length=50, use_uppercase=False, use_digits=True, use_symbols=False)
        assert any(c.isdigit() for c in pwd)

    def test_no_digits(self):
        pwd = generate_password(length=50, use_uppercase=False, use_digits=False, use_symbols=False)
        assert not any(c.isdigit() for c in pwd)

    def test_contains_symbols(self):
        pwd = generate_password(length=50, use_uppercase=False, use_digits=False, use_symbols=True)
        symbols = "!@#$%^&*()-_=+[]{}|;:,.<>?"
        assert any(c in symbols for c in pwd)

    def test_exclude_ambiguous(self):
        for _ in range(20):
            pwd = generate_password(length=40, exclude_ambiguous=True)
            assert "0" not in pwd
            assert "O" not in pwd
            assert "l" not in pwd
            assert "I" not in pwd

    def test_uniqueness(self):
        passwords = {generate_password() for _ in range(100)}
        assert len(passwords) == 100  # All should be unique

    def test_minimum_length_enforced(self):
        # Even with 4 char types, minimum should produce valid output
        pwd = generate_password(length=8)
        assert len(pwd) == 8


# ── Strength Checker Tests ────────────────────────────────────────────────────

class TestCheckStrength:

    def test_very_weak(self):
        score, label = check_strength("abc")
        assert score == 1
        assert label == "Very Weak"

    def test_strong_password(self):
        score, label = check_strength("MyP@ssw0rd123!")
        assert score >= 4
        assert label in ("Strong", "Very Strong")

    def test_all_categories(self):
        score, label = check_strength("Abcdef1!XXXX")
        assert score == 5
        assert label == "Very Strong"

    def test_digits_only_short(self):
        score, _ = check_strength("12345")
        assert score == 2  # len<8 fails, no upper, has digit, no symbol, len<12

    def test_long_no_variety(self):
        score, _ = check_strength("a" * 15)  # length>=12 but lowercase only
        assert score == 2


# ── Vault CRUD Tests ──────────────────────────────────────────────────────────

class TestVaultOperations:

    def test_add_and_get(self, empty_vault):
        add_entry(empty_vault, "Twitter", "user@x.com", "Tw!tter99")
        entry = get_entry(empty_vault, "Twitter")
        assert entry is not None
        assert entry["username"] == "user@x.com"
        assert entry["password"] == "Tw!tter99"

    def test_get_case_insensitive(self, populated_vault):
        assert get_entry(populated_vault, "github") is not None
        assert get_entry(populated_vault, "GITHUB") is not None
        assert get_entry(populated_vault, "GitHub") is not None

    def test_get_nonexistent(self, empty_vault):
        assert get_entry(empty_vault, "notexist") is None

    def test_update_entry(self, empty_vault):
        add_entry(empty_vault, "Amazon", "user@mail.com", "OldPass1!")
        add_entry(empty_vault, "Amazon", "user@mail.com", "NewPass2@")
        entry = get_entry(empty_vault, "Amazon")
        assert entry["password"] == "NewPass2@"

    def test_delete_entry(self, populated_vault):
        assert delete_entry(populated_vault, "Gmail") is True
        assert get_entry(populated_vault, "Gmail") is None

    def test_delete_nonexistent(self, empty_vault):
        assert delete_entry(empty_vault, "Ghost") is False

    def test_list_entries(self, populated_vault):
        entries = list_entries(populated_vault)
        assert len(entries) == 3

    def test_list_empty(self, empty_vault):
        assert list_entries(empty_vault) == []

    def test_entry_has_timestamps(self, empty_vault):
        add_entry(empty_vault, "Spotify", "user@mail.com", "Sp0tify!")
        entry = get_entry(empty_vault, "Spotify")
        assert "created_at" in entry
        assert "updated_at" in entry

    def test_notes_stored(self, empty_vault):
        add_entry(empty_vault, "Work VPN", "emp001", "VpnP@ss", notes="Reset every 90 days")
        entry = get_entry(empty_vault, "Work VPN")
        assert entry["notes"] == "Reset every 90 days"


# ── Search Tests ──────────────────────────────────────────────────────────────

class TestSearch:

    def test_search_by_site(self, populated_vault):
        results = search_entries(populated_vault, "git")
        assert len(results) == 1
        assert results[0]["site"] == "GitHub"

    def test_search_by_username(self, populated_vault):
        results = search_entries(populated_vault, "gmail.com")
        assert len(results) == 1
        assert results[0]["site"] == "Gmail"

    def test_search_multiple_results(self, populated_vault):
        results = search_entries(populated_vault, "alice@example")
        assert len(results) == 2

    def test_search_no_results(self, populated_vault):
        results = search_entries(populated_vault, "zzznomatch")
        assert results == []

    def test_search_case_insensitive(self, populated_vault):
        results = search_entries(populated_vault, "GITHUB")
        assert len(results) == 1


# ── Key Derivation Tests ──────────────────────────────────────────────────────

class TestKeyDerivation:

    def test_same_inputs_same_key(self):
        salt = b"testsalt" * 4
        key1 = derive_key("mypassword", salt)
        key2 = derive_key("mypassword", salt)
        assert key1 == key2

    def test_different_password_different_key(self):
        salt = b"testsalt" * 4
        key1 = derive_key("password1", salt)
        key2 = derive_key("password2", salt)
        assert key1 != key2

    def test_different_salt_different_key(self):
        key1 = derive_key("password", b"salt1" * 6)
        key2 = derive_key("password", b"salt2" * 6)
        assert key1 != key2

    def test_key_is_string(self):
        key = derive_key("test", b"s" * 32)
        assert isinstance(key, str)

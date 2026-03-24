"""
Password Generator & Manager
A secure CLI-based password manager for storing and generating passwords.
"""

import os
import json
import string
import secrets
import hashlib
import getpass
from pathlib import Path
from datetime import datetime

# ── Constants ────────────────────────────────────────────────────────────────
DATA_FILE = Path.home() / ".password_manager" / "vault.json"
SALT_FILE = Path.home() / ".password_manager" / "salt.bin"


# ── Utilities ────────────────────────────────────────────────────────────────

def clear_screen():
    os.system("cls" if os.name == "nt" else "clear")


def derive_key(master_password: str, salt: bytes) -> str:
    """Derive a key from the master password using PBKDF2."""
    key = hashlib.pbkdf2_hmac(
        "sha256",
        master_password.encode(),
        salt,
        iterations=200_000
    )
    return key.hex()


def load_salt() -> bytes:
    """Load existing salt or create a new one."""
    SALT_FILE.parent.mkdir(parents=True, exist_ok=True)
    if SALT_FILE.exists():
        return SALT_FILE.read_bytes()
    salt = secrets.token_bytes(32)
    SALT_FILE.write_bytes(salt)
    return salt


def load_vault(master_key: str) -> dict:
    """Load and verify the vault. Returns data or empty dict."""
    if not DATA_FILE.exists():
        return {"_meta": {"key_hash": hashlib.sha256(master_key.encode()).hexdigest()}, "entries": {}}
    with open(DATA_FILE, "r") as f:
        vault = json.load(f)
    stored_hash = vault.get("_meta", {}).get("key_hash", "")
    if stored_hash != hashlib.sha256(master_key.encode()).hexdigest():
        return None  # Wrong password
    return vault


def save_vault(vault: dict):
    """Save vault to disk."""
    DATA_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(DATA_FILE, "w") as f:
        json.dump(vault, f, indent=2)


# ── Password Generator ────────────────────────────────────────────────────────

def generate_password(
    length: int = 16,
    use_uppercase: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    exclude_ambiguous: bool = False
) -> str:
    """Generate a cryptographically secure random password."""
    chars = string.ascii_lowercase
    required = [secrets.choice(string.ascii_lowercase)]

    if use_uppercase:
        pool = string.ascii_uppercase
        if exclude_ambiguous:
            pool = pool.replace("I", "").replace("O", "")
        chars += pool
        required.append(secrets.choice(pool))

    if use_digits:
        pool = string.digits
        if exclude_ambiguous:
            pool = pool.replace("0", "").replace("1", "")
        chars += pool
        required.append(secrets.choice(pool))

    if use_symbols:
        pool = "!@#$%^&*()-_=+[]{}|;:,.<>?"
        chars += pool
        required.append(secrets.choice(pool))

    if exclude_ambiguous:
        chars = chars.replace("l", "").replace("I", "").replace("O", "").replace("0", "").replace("1", "")

    remaining = length - len(required)
    password_chars = required + [secrets.choice(chars) for _ in range(remaining)]
    secrets.SystemRandom().shuffle(password_chars)
    return "".join(password_chars)


def check_strength(password: str) -> tuple[int, str]:
    """Return (score 1-5, label) for a password."""
    score = 0
    if len(password) >= 8:   score += 1
    if len(password) >= 12:  score += 1
    if any(c.isupper() for c in password):   score += 1
    if any(c.isdigit() for c in password):   score += 1
    if any(c in string.punctuation for c in password): score += 1
    labels = {1: "Very Weak", 2: "Weak", 3: "Fair", 4: "Strong", 5: "Very Strong"}
    return score, labels[score]


# ── Vault Operations ──────────────────────────────────────────────────────────

def add_entry(vault: dict, site: str, username: str, password: str, notes: str = ""):
    """Add or update an entry in the vault."""
    vault["entries"][site.lower()] = {
        "site": site,
        "username": username,
        "password": password,
        "notes": notes,
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
    }


def get_entry(vault: dict, site: str) -> dict | None:
    return vault["entries"].get(site.lower())


def delete_entry(vault: dict, site: str) -> bool:
    key = site.lower()
    if key in vault["entries"]:
        del vault["entries"][key]
        return True
    return False


def list_entries(vault: dict) -> list[dict]:
    return list(vault["entries"].values())


def search_entries(vault: dict, query: str) -> list[dict]:
    q = query.lower()
    return [
        e for e in vault["entries"].values()
        if q in e["site"].lower() or q in e["username"].lower()
    ]


# ── CLI UI ────────────────────────────────────────────────────────────────────

def print_banner():
    print("""
╔══════════════════════════════════════════╗
║     🔐  Password Generator & Manager    ║
║         Secure. Simple. Yours.          ║
╚══════════════════════════════════════════╝
""")


def print_menu():
    print("""
  [1] Generate Password
  [2] Add / Update Entry
  [3] View Entry
  [4] List All Entries
  [5] Search Entries
  [6] Delete Entry
  [7] Change Master Password
  [0] Exit
""")


def prompt_generator() -> str:
    print("\n── Password Generator ─────────────────────")
    try:
        length = int(input("  Length (default 16): ") or 16)
        length = max(8, min(128, length))
    except ValueError:
        length = 16

    upper   = input("  Include uppercase? (Y/n): ").strip().lower() != "n"
    digits  = input("  Include digits?    (Y/n): ").strip().lower() != "n"
    symbols = input("  Include symbols?   (Y/n): ").strip().lower() != "n"
    ambig   = input("  Exclude ambiguous chars (0,O,l,I)? (y/N): ").strip().lower() == "y"

    pwd = generate_password(length, upper, digits, symbols, ambig)
    score, label = check_strength(pwd)
    bar = "█" * score + "░" * (5 - score)

    print(f"\n  Generated: {pwd}")
    print(f"  Strength:  [{bar}] {label}")
    return pwd


def prompt_add(vault: dict):
    print("\n── Add / Update Entry ─────────────────────")
    site     = input("  Site/Service name : ").strip()
    username = input("  Username / Email  : ").strip()

    use_gen = input("  Generate password? (Y/n): ").strip().lower() != "n"
    if use_gen:
        password = prompt_generator()
    else:
        password = getpass.getpass("  Password          : ")

    notes = input("  Notes (optional)  : ").strip()
    add_entry(vault, site, username, password, notes)
    save_vault(vault)
    print(f"\n  ✅  '{site}' saved successfully.")


def prompt_view(vault: dict):
    print("\n── View Entry ─────────────────────────────")
    site = input("  Site name: ").strip()
    entry = get_entry(vault, site)
    if not entry:
        print(f"  ❌  No entry found for '{site}'.")
        return
    print(f"""
  Site      : {entry['site']}
  Username  : {entry['username']}
  Password  : {entry['password']}
  Notes     : {entry['notes'] or '—'}
  Created   : {entry['created_at']}
  Updated   : {entry['updated_at']}
""")


def prompt_list(vault: dict):
    entries = list_entries(vault)
    print(f"\n── All Entries ({len(entries)}) ──────────────────────")
    if not entries:
        print("  No entries yet.")
        return
    print(f"  {'#':<4} {'Site':<25} {'Username':<25} {'Updated'}")
    print("  " + "─" * 65)
    for i, e in enumerate(entries, 1):
        print(f"  {i:<4} {e['site']:<25} {e['username']:<25} {e['updated_at']}")
    print()


def prompt_search(vault: dict):
    print("\n── Search ─────────────────────────────────")
    query = input("  Search query: ").strip()
    results = search_entries(vault, query)
    print(f"\n  Found {len(results)} result(s):")
    for e in results:
        print(f"    • {e['site']} — {e['username']}")
    print()


def prompt_delete(vault: dict):
    print("\n── Delete Entry ───────────────────────────")
    site = input("  Site name to delete: ").strip()
    confirm = input(f"  Delete '{site}'? (yes/N): ").strip().lower()
    if confirm == "yes":
        if delete_entry(vault, site):
            save_vault(vault)
            print(f"  ✅  '{site}' deleted.")
        else:
            print(f"  ❌  Entry not found.")
    else:
        print("  Cancelled.")


def prompt_change_master(vault: dict, salt: bytes) -> str:
    print("\n── Change Master Password ─────────────────")
    new_pw  = getpass.getpass("  New master password : ")
    confirm = getpass.getpass("  Confirm             : ")
    if new_pw != confirm:
        print("  ❌  Passwords do not match.")
        return None
    new_key = derive_key(new_pw, salt)
    vault["_meta"]["key_hash"] = hashlib.sha256(new_key.encode()).hexdigest()
    save_vault(vault)
    print("  ✅  Master password updated.")
    return new_key


# ── Auth ──────────────────────────────────────────────────────────────────────

def authenticate() -> tuple[dict, bytes, str]:
    """Handle first-run setup or login. Returns (vault, salt, master_key)."""
    salt = load_salt()
    is_new = not DATA_FILE.exists()

    if is_new:
        print("  👋  Welcome! Set up your master password.")
        while True:
            pw  = getpass.getpass("  Create master password : ")
            pw2 = getpass.getpass("  Confirm master password: ")
            if pw == pw2 and len(pw) >= 6:
                break
            print("  ❌  Passwords don't match or too short (min 6 chars). Try again.")
        master_key = derive_key(pw, salt)
        vault = load_vault(master_key)
        save_vault(vault)
        print("  ✅  Vault created!\n")
    else:
        print("  🔑  Enter your master password.")
        for attempt in range(3):
            pw = getpass.getpass("  Master password: ")
            master_key = derive_key(pw, salt)
            vault = load_vault(master_key)
            if vault is not None:
                print("  ✅  Unlocked!\n")
                return vault, salt, master_key
            print(f"  ❌  Wrong password. ({2 - attempt} attempts left)")
        print("  🔒  Too many failed attempts. Exiting.")
        exit(1)

    return vault, salt, master_key


# ── Main Loop ─────────────────────────────────────────────────────────────────

def main():
    clear_screen()
    print_banner()
    vault, salt, master_key = authenticate()

    while True:
        print_menu()
        choice = input("  Choose an option: ").strip()

        if choice == "1":
            prompt_generator()

        elif choice == "2":
            prompt_add(vault)

        elif choice == "3":
            prompt_view(vault)

        elif choice == "4":
            prompt_list(vault)

        elif choice == "5":
            prompt_search(vault)

        elif choice == "6":
            prompt_delete(vault)

        elif choice == "7":
            new_key = prompt_change_master(vault, salt)
            if new_key:
                master_key = new_key

        elif choice == "0":
            print("\n  👋  Goodbye! Stay secure.\n")
            break

        else:
            print("  ⚠️   Invalid option. Try again.")

        input("\n  Press Enter to continue...")
        clear_screen()
        print_banner()


if __name__ == "__main__":
    main()

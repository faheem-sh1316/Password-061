# 🔐 Password Generator & Manager

A **secure, offline, CLI-based** password manager written in pure Python — no third-party dependencies required.

Built as a beginner CSE project to practice Python fundamentals, security concepts, and clean code structure.

---

## ✨ Features

| Feature | Details |
|---|---|
| 🎲 Password Generator | Customizable length, charset, ambiguous char exclusion |
| 💪 Strength Checker | 5-level strength meter for any password |
| 🗄️ Encrypted Vault | All entries stored in a local JSON vault |
| 🔑 Master Password | PBKDF2-HMAC-SHA256 key derivation (200k iterations) |
| 🔍 Search | Find entries by site name or username |
| 📋 CRUD | Add, View, List, Update, Delete entries |
| 🔄 Change Master Password | Re-key vault anytime |
| 🚫 No Internet Required | 100% offline — your data never leaves your machine |

---

## 🖥️ Demo

```
╔══════════════════════════════════════════╗
║     🔐  Password Generator & Manager    ║
║         Secure. Simple. Yours.          ║
╚══════════════════════════════════════════╝

  [1] Generate Password
  [2] Add / Update Entry
  [3] View Entry
  [4] List All Entries
  [5] Search Entries
  [6] Delete Entry
  [7] Change Master Password
  [0] Exit
```

---

## 🚀 Getting Started

### Requirements
- Python 3.10+
- No external packages needed (uses only the standard library)

### Installation

```bash
# 1. Clone the repo
git clone https://github.com/YOUR_USERNAME/password-manager.git
cd password-manager

# 2. Run it
python password_manager.py
```

On first run, you'll be prompted to create a **master password**. This is used to protect your vault — don't forget it!

---

## 📁 Project Structure

```
password-manager/
├── password_manager.py      # Main application
├── tests/
│   └── test_password_manager.py   # Unit tests (pytest)
├── README.md
└── .gitignore
```

Your vault is stored at:
```
~/.password_manager/vault.json   # Encrypted entries
~/.password_manager/salt.bin     # Key derivation salt
```

---

## 🧪 Running Tests

```bash
# Install pytest (only needed for testing)
pip install pytest

# Run all tests
python -m pytest tests/ -v
```

---

## 🔒 Security Notes

- The master password is **never stored** — only a hash of the derived key
- Key derivation uses **PBKDF2-HMAC-SHA256** with 200,000 iterations
- Passwords are generated using Python's `secrets` module (cryptographically secure)
- All data stays **local** — no cloud, no network calls

> ⚠️ **Note:** This project stores passwords in a JSON file without encryption of individual fields. It's designed for learning purposes. For production use, consider a library like `cryptography` (Fernet) for full AES encryption.

---

## 📚 What I Learned

- Python file I/O and JSON handling
- Hash functions and key derivation (PBKDF2)
- The `secrets` module for secure random generation
- CLI application design
- Writing unit tests with `pytest`
- Structuring a Python project for GitHub

---

## 🛠️ Possible Improvements

- [ ] AES encryption for vault entries (using `cryptography` library)
- [ ] Password expiry reminders
- [ ] Import/export to CSV
- [ ] Copy password to clipboard (`pyperclip`)
- [ ] GUI version using `tkinter`

---

## 📄 License

MIT License — feel free to use, modify, and share.

---

*Made with 🐍 Python as a freshman CSE project*

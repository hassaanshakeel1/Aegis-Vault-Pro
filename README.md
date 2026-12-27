# Aegis Vault Pro

An offline password manager for the desktop, written in Python with CustomTkinter.

![Aegis Vault Pro](visualLook_password_Manager.png)

## What it does

- Stores your logins in one encrypted file on your own computer. Nothing is sent over the network.
- Derives the key from your master password with PBKDF2-HMAC-SHA256, 600,000 iterations and a random salt.
- Encrypts with [Fernet](https://cryptography.io/en/latest/fernet/) (AES-128 in CBC mode with HMAC-SHA256), so a changed file is rejected.
- Generates random passwords of 20 or 24 characters with Python's `secrets` module.
- Counts passwords shorter than 12 characters and shows a simple health score.
- Clears a copied password from the clipboard after 30 seconds.

## Run it

Needs Python 3.9 or later.

```bash
git clone https://github.com/hassaanshakeel1/Aegis-Vault-Pro.git
cd Aegis-Vault-Pro
pip install -r requirement.txt
python "Password manager.py"
```

If a package is missing, the program installs it with `pip` at the start.

## Limits

- This is a learning project. It has had no independent security review, so do not use it as your only password store.
- The picture above is from an older version and says "AES-256". Fernet uses AES-128, and the program now shows that.
- A lost master password cannot be recovered. Keep a backup of `aegis_secure.vault`.
- There is no automatic lock. Locking removes the data from the program, but Python cannot guarantee that the memory is wiped.

## Author

**Hassaan Shakeel**, BS Cyber Security, Air University, Multan Campus. [GitHub](https://github.com/hassaanshakeel1) | [LinkedIn](https://www.linkedin.com/in/hyehassaan)

## Licence

[MIT](LICENSE)

# End-to-End Encrypted File Sharing Demo

A demonstration of a complete end-to-end encrypted (E2EE) file sharing system built with Python and the `cryptography` library.

## Overview

This project implements a practical example of how E2EE systems work, where:

- **Files are encrypted** on the client side with symmetric keys
- **Keys are wrapped** with user master keys and shared secrets
- **No plaintext** keys or file contents are transmitted to or stored on the server
- **Recipients decrypt** files using ECDH key agreement

## Key Features

### 🔐 Security Primitives

| Component | Algorithm | Purpose |
|-----------|-----------|---------|
| Password KDF | Scrypt | Derive strong symmetric keys from passwords |
| File Encryption | AES-256-GCM | Authenticated encryption of file contents |
| Key Agreement | X25519 (ECDH) | Secure key exchange between users |
| Shared Secret KDF | HKDF-SHA256 | Derive sharing keys from ECDH secrets |

### 🎯 System Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    Client-Side (Browser/App)                │
├─────────────────────────────────────────────────────────────┤
│  • User Registration & Login                                 │
│  • Key Generation & Management (in-memory)                   │
│  • File Encryption/Decryption                                │
│  • Sharing Key Derivation                                    │
└─────────────────────────────────────────────────────────────┘
                              ↕
                    Plain HTTPS (no key sharing)
                              ↕
┌─────────────────────────────────────────────────────────────┐
│                    Server-Side (Storage)                     │
├─────────────────────────────────────────────────────────────┤
│  • Stores only: Encrypted keys, encrypted files              │
│  • Cannot access: Plaintext keys, file contents              │
│  • Handles: User metadata, access control                    │
└─────────────────────────────────────────────────────────────┘
```

## How It Works

### User Registration

```
Password → Scrypt(salt) → Password Key
                            ↓
                  Encrypts Master Key (MK)
                            ↓
         Random MK → Scrypt derives wrapping key
         Random SK (X25519 private key) → Encrypted with MK
         PK (X25519 public key) → Stored in DB
```

**Server stores:** `kdf_salt`, `encrypted_MK`, `encrypted_SK`, `public_key`
**Server never sees:** Password, plaintext MK, plaintext SK

### File Encryption (Owner)

```
File Content → AES-256-GCM(FK) → Encrypted File
                  ↓
           Random FK → AES-256-GCM(MK) → Encrypted FK (for owner)
           
Server stores: encrypted file, encrypted FK
```

### File Sharing (Sender → Recipient)

```
Sender: {SK_send, PK_send}
Recipient: {SK_recv, PK_recv}

Shared Secret = X25519(SK_send, PK_recv)
                    ↓
        Sharing Key = HKDF(shared_secret)
                    ↓
        FK_shared = AES-256-GCM(Sharing Key, FK)
```

**Server stores:** `encrypted_FK`, `sender_PK`, `salt` (for each recipient)
**Recipient can decrypt:** Using their SK + sender's PK to re-derive sharing key

### File Decryption (Recipient)

```
Recipient: {SK_recv}
Server provides: {encrypted_FK, sender_PK, salt}

Shared Secret = X25519(SK_recv, PK_send)  ← Same as sender computed!
                    ↓
        Sharing Key = HKDF(shared_secret, salt)
                    ↓
        FK = AES-256-GCM-Decrypt(Sharing Key, encrypted_FK)
        File Content = AES-256-GCM-Decrypt(FK, encrypted_file)
```

## Project Structure

```
.
├── README.md                      # This file
├── requirements.txt               # Python dependencies
├── docs/
│   ├── architecture.md           # Detailed system design
│   ├── key-flow-diagram.md       # Visual flow diagrams
│   └── threat-model.md           # Security considerations
├── src/
│   ├── __init__.py
│   ├── demo.py                   # Main demonstration
│   ├── crypto/
│   │   ├── __init__.py
│   │   ├── kdf.py               # Key derivation functions
│   │   ├── envelope.py          # AES-GCM encryption
│   │   ├── ecdh.py              # X25519 key agreement
│   │   └── crypto_utils.py      # High-level utilities
│   └── storage/
│       ├── __init__.py
│       ├── users_db.py          # User record storage
│       └── files_db.py          # File record storage
└── .gitignore
```

## Installation

### Prerequisites

- Python 3.10+
- pip or conda

### Setup

1. **Clone or extract the repository**
   ```bash
   cd e2ee-file-encryption-demo
   ```

2. **Create a virtual environment**
   ```bash
   python -m venv .venv
   .venv\Scripts\activate  # Windows
   # or
   source .venv/bin/activate  # Linux/macOS
   ```

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

## Running the Demo

Execute the demonstration:

```bash
python -m src.demo
```

### Expected Output

```
============================================================
END-TO-END ENCRYPTED FILE SHARING DEMO
============================================================

--- STEP 1: User Registration ---
[register] User 'alice' registered successfully
[register] User 'bob' registered successfully

--- STEP 2: User Login ---
[login] User 'alice' logged in
[login] User 'bob' logged in

--- STEP 3: File Encryption ---
[encrypt] File 'secret.txt' encrypted and stored as 'file_1'

--- STEP 4: Owner Decryption ---
[decrypt_owner] User 'alice' decrypted owned file 'file_1'
Alice recovered: b'Top secret file content: Hello from Alice!'

--- STEP 5: File Sharing (E2E) ---
[share] File 'file_1' shared: 'alice' -> 'bob'

--- STEP 6: Recipient Decryption ---
[decrypt_recipient] User 'bob' decrypted shared file 'file_1'
Bob recovered: b'Top secret file content: Hello from Alice!'

--- VERIFICATION ---
✓ Alice's recovery matches original: True
✓ Bob's recovery matches original: True
✓ Alice and Bob recovered same data: True

============================================================
END-TO-END ENCRYPTION DEMO COMPLETED SUCCESSFULLY
============================================================
```

## Module Documentation

### `crypto/kdf.py`
Key derivation functions for passwords and shared secrets.

**Functions:**
- `kdf_from_password(password, salt)` - Scrypt-based password KDF
- `kdf_from_shared_secret(secret, salt)` - HKDF-based secret KDF

### `crypto/envelope.py`
AES-GCM authenticated encryption.

**Functions:**
- `aesgcm_encrypt(key, plaintext, aad)` - Encrypt with AEAD
- `aesgcm_decrypt(key, nonce, ciphertext, aad)` - Decrypt and verify

### `crypto/ecdh.py`
X25519 elliptic-curve key agreement.

**Functions:**
- `generate_x25519_keypair()` - Generate keypair
- `serialize_private_key(key)` - Serialize to raw bytes
- `deserialize_private_key(bytes)` - Restore from bytes
- `serialize_public_key(key)` - Serialize to raw bytes
- `deserialize_public_key(bytes)` - Restore from bytes
- `x25519_exchange(private_key, public_key)` - Perform key agreement

### `storage/users_db.py`
In-memory user database.

**Functions:**
- `register_user_record()` - Store new user
- `get_user_record()` - Retrieve user data
- `user_exists()` - Check if user registered
- `list_all_users()` - Get all users
- `clear_database()` - Reset database (testing)

### `storage/files_db.py`
In-memory file database.

**Functions:**
- `create_file_record()` - Store encrypted file
- `get_file_record()` - Retrieve file data
- `file_exists()` - Check if file exists
- `add_recipient_key()` - Add sharing wrapper
- `get_recipient_key()` - Get recipient's wrapped key
- `list_files_for_owner()` - Owner's files
- `list_files_shared_with_user()` - Shared with recipient

## Key Concepts

### Master Key (MK)
- Random 32-byte symmetric key per user
- Encrypts user's private signing/sharing keys
- Wrapped with password-derived key

### File Key (FK)
- Random 32-byte symmetric key per file
- Encrypts file contents (AES-GCM)
- Wrapped with MK (for owner)
- Wrapped with shared secret (for recipients)

### Shared Secret
- Result of X25519 key agreement
- Unique for each sender-recipient pair
- Used to derive sharing keys (HKDF)

### Scrypt Parameters
- `n=2^14` (16,384): CPU/memory cost
- `r=8`: Block size
- `p=1`: Parallelization

Tuning recommendations:
- Increase `n` for stronger security (slower)
- Adjust based on hardware and UX requirements
- See [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)

## Security Considerations

### What This Demo Does Well

✅ **No server-side key storage** - Only encrypted keys stored
✅ **Client-side encryption** - Data encrypted before transmission
✅ **Forward secrecy potential** - Ephemeral keys possible
✅ **Authenticated encryption** - GCM prevents tampering
✅ **Memory-hard KDF** - Scrypt resists GPU attacks

### What a Production System Needs

⚠️ **Authentication** - This demo has no login verification (no argon2/bcrypt hashing)
⚠️ **Transport security** - Use TLS/HTTPS in real systems
⚠️ **Key rotation** - Implement key versioning and rotation
⚠️ **Metadata privacy** - Filenames and timing visible here
⚠️ **Revocation** - No mechanism to revoke shared access
⚠️ **Deletion** - No secure deletion of old key material
⚠️ **Device trust** - No device registration or verification
⚠️ **Audit logging** - No event tracking or accountability

### Threat Model

See `docs/threat-model.md` for detailed analysis of:
- Server compromise
- Network interception
- Client compromise
- Cryptographic failures
- Side-channel attacks

## References

### Cryptographic Standards

- [RFC 7748: Elliptic Curves for Security](https://tools.ietf.org/html/rfc7748) - X25519
- [RFC 5869: HKDF](https://tools.ietf.org/html/rfc5869)
- [NIST SP 800-132: Password-Based Key Derivation](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-132.pdf) - Scrypt params
- [NIST SP 800-38D: GCM Mode](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf)

### Libraries

- [cryptography.io](https://cryptography.io/) - Python cryptography library
- [pyca/cryptography](https://github.com/pyca/cryptography) - Source code & issues

### Further Reading

- [End-to-End Encryption](https://en.wikipedia.org/wiki/End-to-end_encryption)
- [Signal Protocol](https://signal.org/docs/) - Production E2EE system
- [Double Ratchet Algorithm](https://signal.org/docs/specifications/doubleratchet/) - Forward/backward secrecy

## License

This demo is provided as educational material. See LICENSE file for details.

## Contributing

This is a demonstration project. For issues or improvements, feel free to fork and adapt!

---

**Last Updated:** November 2025
**Python Version:** 3.10+
**Dependencies:** cryptography>=41.0.0

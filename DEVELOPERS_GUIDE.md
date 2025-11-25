# Developer's Guide

Quick reference for developers working with the E2EE file encryption system.

## Getting Started

### 1. Environment Setup

```bash
# Navigate to project
cd e2ee-file-encryption-demo

# Create virtual environment (if needed)
python -m venv .venv

# Activate virtual environment
.venv\Scripts\activate  # Windows
source .venv/bin/activate  # Linux/macOS

# Install dependencies
pip install -r requirements.txt
```

### 2. Run the Demo

```bash
python -m src.demo
```

Expected output shows all operations succeeding:
- User registration
- Login with key decryption
- File encryption
- Owner file decryption
- File sharing via ECDH
- Recipient file decryption
- Verification checks

## Code Organization

### Entry Point: `src/demo.py`

Main demonstration combining all modules. Read this first to understand the overall flow.

Key functions:
- `register_user(username, password)` - Create account
- `login(username, password)` - Restore session
- `encrypt_file_for_owner(owner, plaintext, filename)` - Encrypt file
- `decrypt_file_as_owner(user, file_id)` - Owner decryption
- `share_file_with_recipient(sender, file_id, recipient_username)` - Share file
- `decrypt_file_as_recipient(recipient, file_id)` - Recipient decryption

### Cryptography Layer: `src/crypto/`

**kdf.py** - Key Derivation Functions
```python
from src.crypto import kdf_from_password, kdf_from_shared_secret

# Derive key from password
key = kdf_from_password("password123", salt)

# Derive key from shared secret
key = kdf_from_shared_secret(shared_secret, salt)
```

**envelope.py** - AES-256-GCM Encryption
```python
from src.crypto import aesgcm_encrypt, aesgcm_decrypt

# Encrypt
result = aesgcm_encrypt(key, plaintext, aad=b"")
# result = {"nonce": bytes(12), "ciphertext": bytes(N+16)}

# Decrypt
plaintext = aesgcm_decrypt(key, nonce, ciphertext, aad=b"")
```

**ecdh.py** - X25519 Key Agreement
```python
from src.crypto import (
    generate_x25519_keypair,
    serialize_private_key,
    deserialize_private_key,
    serialize_public_key,
    deserialize_public_key,
    x25519_exchange,
)

# Generate keypair
sk, pk = generate_x25519_keypair()

# Serialize for storage
sk_bytes = serialize_private_key(sk)
pk_bytes = serialize_public_key(pk)

# Deserialize from storage
sk = deserialize_private_key(sk_bytes)
pk = deserialize_public_key(pk_bytes)

# Key agreement
shared_secret = x25519_exchange(my_sk, their_pk)
```

**crypto_utils.py** - High-Level Utilities
```python
from src.crypto import UserSession, generate_master_key, generate_file_key

# Helper functions
mk = generate_master_key()  # Random 32 bytes
fk = generate_file_key()    # Random 32 bytes

# User session for in-memory key management
session = UserSession(
    username="alice",
    master_key=mk,
    private_key=sk,
    public_key=pk,
)
```

### Storage Layer: `src/storage/`

**users_db.py** - User Records
```python
from src.storage import (
    register_user_record,
    get_user_record,
    user_exists,
    list_all_users,
)

# Register new user
register_user_record(
    username="alice",
    kdf_salt=salt,
    mk_encrypted={"nonce": nonce, "ciphertext": ct},
    sk_encrypted={"nonce": nonce, "ciphertext": ct},
    public_key=pk_bytes,
)

# Retrieve user
user = get_user_record("alice")

# Check existence
if user_exists("alice"):
    print("User found")
```

**files_db.py** - File Records
```python
from src.storage import (
    create_file_record,
    get_file_record,
    add_recipient_key,
    get_recipient_key,
    list_files_for_owner,
    list_files_shared_with_user,
)

# Create file record
file_id = create_file_record(
    owner="alice",
    filename="secret.txt",
    data_encrypted={"nonce": nonce, "ciphertext": ct},
    file_key_encrypted={"nonce": nonce, "ciphertext": ct},
)

# Get file
file_record = get_file_record(file_id)

# Share with recipient
add_recipient_key(
    file_id=file_id,
    recipient_username="bob",
    salt=salt,
    nonce=nonce,
    ciphertext=ct,
    sender_public_key=pk_bytes,
)

# Check shared access
key_info = get_recipient_key(file_id, "bob")
if key_info:
    print("File shared with bob")
```

## Common Tasks

### Task 1: Add a New Encryption Algorithm

1. Create new file in `src/crypto/`
2. Implement encryption/decryption functions
3. Add to `src/crypto/__init__.py` exports
4. Update `demo.py` to use new algorithm

Example: Adding ChaCha20-Poly1305
```python
# src/crypto/chacha.py
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

def chacha_encrypt(key, plaintext, aad=b""):
    cipher = ChaCha20Poly1305(key)
    nonce = os.urandom(12)
    ciphertext = cipher.encrypt(nonce, plaintext, aad)
    return {"nonce": nonce, "ciphertext": ciphertext}

def chacha_decrypt(key, nonce, ciphertext, aad=b""):
    cipher = ChaCha20Poly1305(key)
    return cipher.decrypt(nonce, ciphertext, aad)
```

### Task 2: Persist to Real Database

Replace in-memory storage with database:

```python
# src/storage/users_db.py (PostgreSQL example)
import psycopg2

def register_user_record(username, kdf_salt, mk_encrypted, sk_encrypted, public_key):
    conn = psycopg2.connect("dbname=e2ee user=postgres")
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO users (username, kdf_salt, mk_encrypted, sk_encrypted, public_key)
        VALUES (%s, %s, %s, %s, %s)
    """, (username, kdf_salt, json.dumps(mk_encrypted), json.dumps(sk_encrypted), public_key))
    conn.commit()
    cur.close()
    conn.close()
```

### Task 3: Add Logging

```python
# In any module
import logging

logger = logging.getLogger(__name__)

def register_user(username, password):
    logger.info(f"Registering user: {username}")
    try:
        # Registration logic
        logger.info(f"User registered successfully: {username}")
    except Exception as e:
        logger.error(f"Registration failed for {username}: {e}")
        raise
```

### Task 4: Add Unit Tests

```python
# tests/test_crypto.py
import pytest
from src.crypto import aesgcm_encrypt, aesgcm_decrypt

def test_aesgcm_roundtrip():
    key = b'0' * 32
    plaintext = b"Hello, World!"
    
    encrypted = aesgcm_encrypt(key, plaintext)
    decrypted = aesgcm_decrypt(
        key,
        encrypted["nonce"],
        encrypted["ciphertext"]
    )
    
    assert decrypted == plaintext

def test_aesgcm_wrong_key():
    key = b'0' * 32
    plaintext = b"Hello, World!"
    
    encrypted = aesgcm_encrypt(key, plaintext)
    
    wrong_key = b'1' * 32
    with pytest.raises(Exception):  # InvalidTag
        aesgcm_decrypt(
            wrong_key,
            encrypted["nonce"],
            encrypted["ciphertext"]
        )
```

## Architecture Decisions

### Why Modular Structure?

- **Separation of concerns:** Each module has single responsibility
- **Testability:** Easy to test individual components
- **Reusability:** Crypto primitives can be used independently
- **Maintainability:** Changes isolated to specific modules

### Why In-Memory Storage?

- **Simplicity:** Demonstrates concepts without DB complexity
- **Educational:** Focus on cryptography, not database operations
- **Fast iteration:** No persistence overhead
- **Production replacement:** Easy to swap for real database

### Why These Algorithms?

| Component | Algorithm | Why |
|-----------|-----------|-----|
| KDF (password) | Scrypt | Memory-hard, resistant to GPU attacks |
| KDF (shared secret) | HKDF-SHA256 | Standard, well-reviewed, fast |
| Encryption | AES-256-GCM | NIST standard, authenticated, widely available |
| Key agreement | X25519 | Modern ECC, constant-time, no patents |

## Performance Optimization

### Bottleneck: Scrypt (100ms-1s per login)

This is intentional. To speed up for testing:

```python
# NOT FOR PRODUCTION - for development only
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

def kdf_from_password_fast(password: str, salt: bytes) -> bytes:
    kdf = Scrypt(
        salt=salt,
        length=32,
        n=2**10,  # Reduced from 2^14 (16x faster)
        r=8,
        p=1,
    )
    return kdf.derive(password.encode("utf-8"))
```

### Caching Suggestions

For production:

```python
# Session caching (don't re-derive keys constantly)
sessions = {}  # username -> UserSession

def get_session(username):
    if username in sessions and sessions[username].is_valid():
        return sessions[username]
    # Create new session
```

## Debugging

### Enable Verbose Output

```python
# In demo.py, increase logging
import logging
logging.basicConfig(level=logging.DEBUG)

logger = logging.getLogger(__name__)
logger.debug("Starting encryption...")
```

### Inspect Encrypted Data

```python
# Check encryption results
encrypted = aesgcm_encrypt(key, plaintext)

print(f"Nonce length: {len(encrypted['nonce'])} bytes")
print(f"Ciphertext length: {len(encrypted['ciphertext'])} bytes")
print(f"Original length: {len(plaintext)} bytes")
print(f"Auth tag size: {len(encrypted['ciphertext']) - len(plaintext)} bytes")

# Verify tag present (ciphertext includes 16-byte auth tag)
assert len(encrypted['ciphertext']) == len(plaintext) + 16
```

### Trace Key Derivation

```python
import os
from src.crypto import kdf_from_password

password = "test123"
salt = os.urandom(16)

print(f"Password: {password}")
print(f"Salt: {salt.hex()}")

key = kdf_from_password(password, salt)
print(f"Derived key: {key.hex()}")
```

## Security Checklist for Modifications

Before modifying cryptographic code:

- [ ] Use only well-reviewed algorithms (no custom crypto)
- [ ] Verify nonce/IV handling (random, never reused)
- [ ] Check key sizes (32 bytes for AES-256, etc.)
- [ ] Ensure authentication (use GCM, not plain CBC)
- [ ] Validate input/output types
- [ ] Handle exceptions properly (don't leak timing info)
- [ ] Add logging without exposing keys
- [ ] Update documentation
- [ ] Add unit tests
- [ ] Run full demo to verify

## Resources

### Documentation Files

- `README.md` - Project overview and installation
- `docs/architecture.md` - Detailed system design
- `docs/threat-model.md` - Security analysis
- `docs/key-flow-diagrams.md` - Visual flows
- `COMPLETION_SUMMARY.md` - Project status

### External Resources

- [cryptography.io Docs](https://cryptography.io/) - Library documentation
- [NIST Guidelines](https://nvlpubs.nist.gov/) - Cryptographic standards
- [RFC 7748](https://tools.ietf.org/html/rfc7748) - X25519 specification
- [Signal Protocol](https://signal.org/docs/) - Production E2EE reference

### Python/Cryptography Tips

```python
# Verify cryptography version
import cryptography
print(cryptography.__version__)

# Check available algorithms
from cryptography.hazmat.primitives import hashes
print(dir(hashes))

# List cipher modes
from cryptography.hazmat.primitives.ciphers import modes
print([m for m in dir(modes) if not m.startswith('_')])

# Check what's available
from cryptography.hazmat.primitives.ciphers.aead import aead_supported
print("AEAD algorithms:", aead_supported)
```

## FAQ

**Q: Can I use this in production?**
A: Not directly. It needs: real database, TLS, authentication, logging, rate limiting, key rotation, revocation, audit trail. Use as reference implementation.

**Q: How do I add metadata encryption?**
A: Use `aad` parameter in `aesgcm_encrypt`. Example:
```python
encrypted = aesgcm_encrypt(key, plaintext, aad=b"metadata")
```

**Q: What about forward secrecy?**
A: Currently no ephemeral keys. Add Signal-style ratcheting for forward secrecy.

**Q: How do I handle key revocation?**
A: Need re-encryption of files. Add key versioning and re-share with new keys.

**Q: Can I share with multiple recipients?**
A: Yes! Call `share_file_with_recipient()` for each user. Each gets unique wrapped key.

---

**Developer Guide Version:** 1.0
**Last Updated:** November 25, 2025

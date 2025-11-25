# System Architecture

Detailed design documentation for the E2EE file encryption system.

## High-Level Architecture

### Layers

```
┌─────────────────────────────────────────────────────────┐
│  Application Layer (demo.py)                            │
│  - User registration, login, file operations            │
└─────────────────────────────────────────────────────────┘
                           ↓
┌─────────────────────────────────────────────────────────┐
│  Crypto API Layer (crypto_utils.py)                     │
│  - UserSession management                               │
│  - Key generation helpers                               │
└─────────────────────────────────────────────────────────┘
                           ↓
┌─────────────────────────────────────────────────────────┐
│  Crypto Primitives Layer                                │
│  ├─ KDF (kdf.py) - Key derivation                       │
│  ├─ Envelope (envelope.py) - AES-GCM                    │
│  └─ ECDH (ecdh.py) - X25519 key agreement               │
└─────────────────────────────────────────────────────────┘
                           ↓
┌─────────────────────────────────────────────────────────┐
│  Storage Layer (storage/)                               │
│  ├─ users_db.py - User records                          │
│  └─ files_db.py - File records                          │
└─────────────────────────────────────────────────────────┘
                           ↓
┌─────────────────────────────────────────────────────────┐
│  Cryptography Library (pyca/cryptography)               │
│  - Hardware-accelerated primitives                      │
└─────────────────────────────────────────────────────────┘
```

## Data Structures

### User Record (Server Storage)

```python
{
    "username": "alice",
    "kdf_salt": bytes(16),                      # Random salt
    "mk_enc": {                                 # Encrypted master key
        "nonce": bytes(12),                     # AES-GCM nonce
        "ciphertext": bytes(32 + 16),           # Ciphertext + tag
    },
    "sk_enc": {                                 # Encrypted private key
        "nonce": bytes(12),
        "ciphertext": bytes(32 + 16),
    },
    "public_key": bytes(32),                    # Raw X25519 public key
}
```

**What server can see:** kdf_salt, encrypted_MK, encrypted_SK, public_key
**What server cannot see:** Password, plaintext MK, plaintext SK

### File Record (Server Storage)

```python
{
    "file_1": {
        "filename": "secret.txt",               # Metadata
        "owner": "alice",
        "data": {                               # Encrypted file contents
            "nonce": bytes(12),
            "ciphertext": bytes(N + 16),        # N = original size
        },
        "fk_for_owner": {                       # FK encrypted with MK
            "nonce": bytes(12),
            "ciphertext": bytes(32 + 16),
        },
        "fk_for_recipients": {                  # FK for each recipient
            "bob": {
                "salt": bytes(16),              # HKDF salt
                "nonce": bytes(12),             # GCM nonce
                "ciphertext": bytes(32 + 16),   # Encrypted FK
                "sender_pub_key": bytes(32),    # Sender's X25519 PK
            }
        }
    }
}
```

**What server can see:** Filename, owner, encrypted file, encrypted keys
**What server cannot see:** File contents, unencrypted keys

### In-Memory UserSession (Client Only)

```python
UserSession(
    username="alice",
    master_key=bytes(32),                       # PLAINTEXT - never leave client
    private_key=X25519PrivateKey,               # PLAINTEXT - never leave client
    public_key=X25519PublicKey,                 # OK to share
)
```

## Cryptographic Operations

### 1. User Registration Flow

```
┌─────────────────────────────────────────────────────────┐
│ register_user(username="alice", password="pass123")     │
└─────────────────────────────────────────────────────────┘
                           ↓
  Step 1: Generate random KDF salt
  ┌──────────────────────────────────────────────────────┐
  │ kdf_salt = os.urandom(16)                            │
  └──────────────────────────────────────────────────────┘
                           ↓
  Step 2: Derive password-based key using Scrypt
  ┌──────────────────────────────────────────────────────┐
  │ pw_key = Scrypt(                                     │
  │     password="pass123",                              │
  │     salt=kdf_salt,                                   │
  │     N=2^14, r=8, p=1,                                │
  │     length=32                                        │
  │ )                                                    │
  │ Result: 32-byte key (not the password!)              │
  └──────────────────────────────────────────────────────┘
                           ↓
  Step 3: Generate random master key
  ┌──────────────────────────────────────────────────────┐
  │ master_key = os.urandom(32)                          │
  │ (independent of password)                            │
  └──────────────────────────────────────────────────────┘
                           ↓
  Step 4: Encrypt master key with password-derived key
  ┌──────────────────────────────────────────────────────┐
  │ mk_encrypted = AES-256-GCM.encrypt(                  │
  │     key=pw_key,                                      │
  │     plaintext=master_key,                            │
  │     nonce=random(12)                                 │
  │ )                                                    │
  │ Returns: {nonce, ciphertext}                         │
  └──────────────────────────────────────────────────────┘
                           ↓
  Step 5: Generate X25519 keypair
  ┌──────────────────────────────────────────────────────┐
  │ private_key, public_key = X25519.generate()          │
  │ These are for ECDH key agreement with other users    │
  └──────────────────────────────────────────────────────┘
                           ↓
  Step 6: Encrypt private key with master key
  ┌──────────────────────────────────────────────────────┐
  │ private_bytes = X25519.serialize(private_key)        │
  │ sk_encrypted = AES-256-GCM.encrypt(                  │
  │     key=master_key,                                  │
  │     plaintext=private_bytes,                         │
  │     nonce=random(12)                                 │
  │ )                                                    │
  │ Returns: {nonce, ciphertext}                         │
  └──────────────────────────────────────────────────────┘
                           ↓
  Step 7: Store on server
  ┌──────────────────────────────────────────────────────┐
  │ Server stores:                                       │
  │   - kdf_salt                                         │
  │   - mk_encrypted (nonce + ciphertext)                │
  │   - sk_encrypted (nonce + ciphertext)                │
  │   - public_key (X25519 public bytes)                 │
  │                                                      │
  │ Server NEVER stores:                                 │
  │   - password                                         │
  │   - master_key (plaintext)                           │
  │   - private_key (plaintext)                          │
  └──────────────────────────────────────────────────────┘
```

**Key Security Points:**
- Password never hashed with standard hash (Scrypt does KDF instead)
- Each user has independent master key
- Private key protected by master key
- All encryption uses random nonces

### 2. Login Flow

```
┌─────────────────────────────────────────────────────────┐
│ login(username="alice", password="pass123")             │
└─────────────────────────────────────────────────────────┘
                           ↓
  Step 1: Retrieve user record from server
  ┌──────────────────────────────────────────────────────┐
  │ user_record = get_user_record("alice")               │
  │ Contains: kdf_salt, mk_encrypted, sk_encrypted,      │
  │           public_key                                 │
  └──────────────────────────────────────────────────────┘
                           ↓
  Step 2: Re-derive password-based key
  ┌──────────────────────────────────────────────────────┐
  │ pw_key = Scrypt(                                     │
  │     password="pass123",    (user enters at login)    │
  │     salt=user_record["kdf_salt"],  (from server)     │
  │     N=2^14, r=8, p=1,                                │
  │     length=32                                        │
  │ )                                                    │
  │                                                      │
  │ Note: This MUST produce same key as registration    │
  │ or decryption will fail (wrong password detection)   │
  └──────────────────────────────────────────────────────┘
                           ↓
  Step 3: Decrypt master key
  ┌──────────────────────────────────────────────────────┐
  │ master_key = AES-256-GCM.decrypt(                    │
  │     key=pw_key,                                      │
  │     nonce=user_record["mk_enc"]["nonce"],            │
  │     ciphertext=user_record["mk_enc"]["ciphertext"]   │
  │ )                                                    │
  │                                                      │
  │ If password wrong: authentication tag invalid        │
  │ GCM raises InvalidTag exception                      │
  └──────────────────────────────────────────────────────┘
                           ↓
  Step 4: Decrypt private key
  ┌──────────────────────────────────────────────────────┐
  │ private_bytes = AES-256-GCM.decrypt(                 │
  │     key=master_key,    (just decrypted)              │
  │     nonce=user_record["sk_enc"]["nonce"],            │
  │     ciphertext=user_record["sk_enc"]["ciphertext"]   │
  │ )                                                    │
  │ private_key = X25519.deserialize(private_bytes)      │
  └──────────────────────────────────────────────────────┘
                           ↓
  Step 5: Restore public key
  ┌──────────────────────────────────────────────────────┐
  │ public_key = X25519.deserialize(                     │
  │     user_record["public_key"]                        │
  │ )                                                    │
  └──────────────────────────────────────────────────────┘
                           ↓
  Step 6: Return UserSession
  ┌──────────────────────────────────────────────────────┐
  │ return UserSession(                                  │
  │     username="alice",                                │
  │     master_key=master_key,     (in-memory, plaintext)│
  │     private_key=private_key,   (in-memory, plaintext)│
  │     public_key=public_key      (shareable)           │
  │ )                                                    │
  │                                                      │
  │ These keys are now in memory for use during session  │
  │ In real system: zeroize after logout                 │
  └──────────────────────────────────────────────────────┘
```

**Key Security Points:**
- Password verified via authentication tag (not comparison)
- Wrong password produces different derived key → decryption fails
- Keys in memory for session only
- No plaintext storage anywhere

### 3. File Encryption (Owner)

```
encrypt_file_for_owner(owner, plaintext, filename="secret.txt")
                           ↓
  Step 1: Generate random file key
  ┌──────────────────────────────────────────────────────┐
  │ file_key = os.urandom(32)                            │
  │ (random, independent of file contents)               │
  └──────────────────────────────────────────────────────┘
                           ↓
  Step 2: Encrypt file contents
  ┌──────────────────────────────────────────────────────┐
  │ data_encrypted = AES-256-GCM.encrypt(                │
  │     key=file_key,                                    │
  │     plaintext=file_contents,                         │
  │     nonce=random(12)                                 │
  │ )                                                    │
  │ Returns: {nonce: bytes(12), ciphertext: bytes(N+16)} │
  │          (N = original file size, 16 = GCM tag)      │
  └──────────────────────────────────────────────────────┘
                           ↓
  Step 3: Encrypt file key with owner's master key
  ┌──────────────────────────────────────────────────────┐
  │ fk_encrypted = AES-256-GCM.encrypt(                  │
  │     key=owner.master_key,     (from login)           │
  │     plaintext=file_key,                              │
  │     nonce=random(12)                                 │
  │ )                                                    │
  │ Returns: {nonce: bytes(12), ciphertext: bytes(48)}   │
  │          (32 + 16 = 32-byte FK + 16-byte GCM tag)    │
  └──────────────────────────────────────────────────────┘
                           ↓
  Step 4: Store file record
  ┌──────────────────────────────────────────────────────┐
  │ Server stores:                                       │
  │   - file_id: "file_1"                                │
  │   - owner: "alice"                                   │
  │   - filename: "secret.txt"                           │
  │   - data: {nonce, ciphertext}  ← Encrypted contents  │
  │   - fk_for_owner: {nonce, ciphertext}  ← Wrapped FK  │
  │   - fk_for_recipients: {}  ← Empty until shared      │
  │                                                      │
  │ Note: file_key and plaintext NEVER leave client      │
  └──────────────────────────────────────────────────────┘
```

**Result:** Only encrypted file and encrypted keys on server

### 4. File Sharing (E2E Protocol)

```
share_file_with_recipient(sender, file_id, recipient_username)
                           ↓
  Step 1: Retrieve recipient's public key from server
  ┌──────────────────────────────────────────────────────┐
  │ recipient_record = get_user_record("bob")            │
  │ recipient_pub_key = X25519.deserialize(              │
  │     recipient_record["public_key"]                   │
  │ )                                                    │
  │                                                      │
  │ Note: This is publicly available; no secret!         │
  └──────────────────────────────────────────────────────┘
                           ↓
  Step 2: Retrieve file key as owner
  ┌──────────────────────────────────────────────────────┐
  │ file_record = get_file_record("file_1")              │
  │ file_key = AES-256-GCM.decrypt(                      │
  │     key=sender.master_key,                           │
  │     nonce=file_record["fk_for_owner"]["nonce"],      │
  │     ciphertext=file_record["fk_for_owner"]["ct"]     │
  │ )                                                    │
  │                                                      │
  │ Note: Sender must own file (can access MK)           │
  └──────────────────────────────────────────────────────┘
                           ↓
  Step 3: X25519 key agreement
  ┌──────────────────────────────────────────────────────┐
  │ shared_secret = X25519.exchange(                     │
  │     private_key=sender.private_key,    (from login)  │
  │     public_key=recipient_pub_key       (from server) │
  │ )                                                    │
  │                                                      │
  │ Key insight:                                         │
  │   Sender knows: SK_send, PK_send                     │
  │   Sender can get: PK_recv (public)                   │
  │   → Compute: Sender.SK_send * Recipient.PK_recv     │
  │                                                      │
  │   Recipient later can compute:                       │
  │   → Recipient.SK_recv * Sender.PK_send              │
  │   → Same shared_secret! (ECDH property)              │
  └──────────────────────────────────────────────────────┘
                           ↓
  Step 4: Derive sharing key via HKDF
  ┌──────────────────────────────────────────────────────┐
  │ salt = os.urandom(16)  (per-recipient)               │
  │ sharing_key = HKDF-SHA256(                           │
  │     input_key_material=shared_secret,                │
  │     salt=salt,                                       │
  │     info=b"file-key-sharing",  (domain separation)   │
  │     length=32                                        │
  │ )                                                    │
  │                                                      │
  │ Why HKDF?                                            │
  │   - Extracts entropy from shared_secret              │
  │   - Domain separation via 'info' parameter           │
  │   - Produces uniform random-looking key              │
  └──────────────────────────────────────────────────────┘
                           ↓
  Step 5: Encrypt file key with sharing key
  ┌──────────────────────────────────────────────────────┐
  │ fk_encrypted = AES-256-GCM.encrypt(                  │
  │     key=sharing_key,    (from HKDF)                  │
  │     plaintext=file_key, (decrypted in step 2)        │
  │     nonce=random(12)                                 │
  │ )                                                    │
  │ Returns: {nonce: bytes(12), ciphertext: bytes(48)}   │
  └──────────────────────────────────────────────────────┘
                           ↓
  Step 6: Store recipient-specific encrypted key
  ┌──────────────────────────────────────────────────────┐
  │ Server stores for "bob":                             │
  │   fk_for_recipients["bob"] = {                       │
  │       "salt": salt,           ← For HKDF re-derive  │
  │       "nonce": nonce,         ← For GCM decrypt     │
  │       "ciphertext": ciphertext, ← Encrypted FK       │
  │       "sender_pub_key": sender.public_key,           │
  │                          ↑ For recipient to recompute│
  │   }                          shared_secret          │
  └──────────────────────────────────────────────────────┘
```

### 5. File Decryption (Recipient)

```
decrypt_file_as_recipient(recipient, file_id)
                           ↓
  Step 1: Retrieve file record and recipient-specific wrapper
  ┌──────────────────────────────────────────────────────┐
  │ file_record = get_file_record("file_1")              │
  │ fk_info = file_record["fk_for_recipients"]["bob"]    │
  │                                                      │
  │ fk_info contains:                                    │
  │   - salt: bytes(16)           ← From sender's share  │
  │   - nonce: bytes(12)          ← From sender's share  │
  │   - ciphertext: bytes(48)     ← Encrypted FK         │
  │   - sender_pub_key: bytes(32) ← Sender's PK (public) │
  └──────────────────────────────────────────────────────┘
                           ↓
  Step 2: Reconstruct sender's public key
  ┌──────────────────────────────────────────────────────┐
  │ sender_pub_key = X25519.deserialize(                 │
  │     fk_info["sender_pub_key"]                        │
  │ )                                                    │
  └──────────────────────────────────────────────────────┘
                           ↓
  Step 3: X25519 key agreement (recipient side)
  ┌──────────────────────────────────────────────────────┐
  │ shared_secret = X25519.exchange(                     │
  │     private_key=recipient.private_key, (from login)  │
  │     public_key=sender_pub_key          (from share)  │
  │ )                                                    │
  │                                                      │
  │ Important: This computes the SAME shared_secret      │
  │ as the sender did!                                   │
  │                                                      │
  │ Sender computed: SK_send * PK_recv                   │
  │ Recipient now:  SK_recv * PK_send                    │
  │ Result is same by ECDH property!                     │
  └──────────────────────────────────────────────────────┘
                           ↓
  Step 4: Re-derive sharing key via HKDF
  ┌──────────────────────────────────────────────────────┐
  │ sharing_key = HKDF-SHA256(                           │
  │     input_key_material=shared_secret,                │
  │     salt=fk_info["salt"],     ← From sender's share  │
  │     info=b"file-key-sharing",                        │
  │     length=32                                        │
  │ )                                                    │
  │                                                      │
  │ Note: Same salt, same shared_secret, same result!    │
  │ Same sharing_key as sender computed!                 │
  └──────────────────────────────────────────────────────┘
                           ↓
  Step 5: Decrypt file key
  ┌──────────────────────────────────────────────────────┐
  │ file_key = AES-256-GCM.decrypt(                      │
  │     key=sharing_key,                ← Same as sender │
  │     nonce=fk_info["nonce"],                          │
  │     ciphertext=fk_info["ciphertext"]                 │
  │ )                                                    │
  │                                                      │
  │ Success! Recipient now has the file key              │
  │ This proves only intended recipient can decrypt:     │
  │   - Needs their own private key (not shared)         │
  │   - Needs sender's public key (from sharing metadata)│
  │   - Needs same salt (from sharing metadata)          │
  │   - All together → same sharing_key → decrypt FK     │
  └──────────────────────────────────────────────────────┘
                           ↓
  Step 6: Decrypt file contents
  ┌──────────────────────────────────────────────────────┐
  │ data_ct = file_record["data"]                        │
  │ plaintext = AES-256-GCM.decrypt(                     │
  │     key=file_key,         ← Just decrypted!          │
  │     nonce=data_ct["nonce"],                          │
  │     ciphertext=data_ct["ciphertext"]                 │
  │ )                                                    │
  │                                                      │
  │ Success! File content decrypted                      │
  └──────────────────────────────────────────────────────┘
                           ↓
  ✓ Return decrypted plaintext to recipient
```

## Security Properties

### Confidentiality
- **File content:** AES-256-GCM with random per-file keys
- **File keys (for owner):** AES-256-GCM with master key
- **File keys (for recipients):** AES-256-GCM with HKDF-derived sharing key
- **Master key:** AES-256-GCM with Scrypt-derived password key

### Authenticity
- **File integrity:** GCM authentication tags
- **Key integrity:** GCM authentication tags
- **Sender authenticity:** X25519 public key included in sharing metadata

### Access Control
- **Owner access:** Requires knowing master key (requires password)
- **Recipient access:** Requires private key + sender's public key
- **No access:** Cannot be granted to third parties without re-encryption

### Perfect Forward Secrecy
- **Not inherent:** Keys are static
- **Potential:** With ephemeral key agreement (not implemented)

## Performance Characteristics

### Cryptographic Operations

| Operation | Complexity | Time (approx) |
|-----------|-----------|--------------|
| Scrypt KDF | O(N*r*p) | 100ms - 1s |
| X25519 exchange | O(1) | <1ms |
| AES-256-GCM encrypt | O(N) | 1μs per KB |
| AES-256-GCM decrypt | O(N) | 1μs per KB |
| HKDF-SHA256 | O(1) | <1ms |

### Database Operations (In-Memory)

- User lookup: O(1)
- File lookup: O(1)
- File sharing: O(1) per recipient

## Module Dependencies

```
demo.py
  ├── crypto/__init__.py
  │   ├── kdf.py
  │   ├── envelope.py
  │   ├── ecdh.py
  │   └── crypto_utils.py
  │
  └── storage/__init__.py
      ├── users_db.py
      └── files_db.py
```

**No circular dependencies**
**External: cryptography library only**

## Future Enhancements

1. **Real Database:** Replace in-memory with persistent storage
2. **User Authentication:** Add argon2/bcrypt for login verification
3. **Key Rotation:** Implement key versioning
4. **Metadata Privacy:** Encrypt filenames, implement traffic analysis
5. **Revocation:** Add mechanisms to revoke shared access
6. **Audit Logging:** Track encryption/decryption events
7. **Ephemeral Keys:** Implement forward secrecy via signal-like protocol
8. **Key Backup:** Handle encrypted key backup/recovery
9. **Device Management:** Register trusted devices
10. **Rate Limiting:** Prevent brute-force attacks

---

**Architecture Version:** 1.0
**Last Updated:** November 2025

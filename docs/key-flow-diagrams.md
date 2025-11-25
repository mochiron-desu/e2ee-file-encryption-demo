# Key Flow Diagrams

Visual representations of the E2EE file encryption system flows.

## 1. User Registration Flow

```
USER SIDE                           SERVER SIDE
─────────────                       ───────────

password ──┐
           │ Scrypt(salt)
           ├────→ pw_key ──────┐
                               │
random_MK ─────────────────────┤
                               │ Encrypt
                               ├────→ mk_encrypted
                               │
Encrypt with MK:                │
 • Generate SK (X25519)         │
 • Serialize SK                 │
 • Encrypt SK with MK      ─────┴────→ sk_encrypted

Generate PK ────────────────────────→ public_key
                                      
                               ┌─────────────────────┐
                               │ Store on server:    │
                               │ • kdf_salt          │
                               │ • mk_encrypted      │
                               │ • sk_encrypted      │
                               │ • public_key        │
                               └─────────────────────┘

KEY INSIGHT:
✓ Password never stored
✓ Master key protected by password
✓ Private key protected by master key
```

## 2. Login Flow

```
USER ENTERS PASSWORD                SERVER PROVIDES
│                                   │
│ password ──┐                      │
│            │ Scrypt(salt)         │
│            │ (from server)         │
│            ├────→ pw_key ──┐      │
│                           │       │
│            (fetch)←────────┴───────┤ mk_encrypted
│            │                       │
│            │ Decrypt with pw_key   │
│            ├────→ master_key ──┐   │
│                                │   │
│            (fetch)←────────────┴───┤ sk_encrypted
│            │                       │
│            │ Decrypt with master_key
│            ├────→ private_key      │
│                                    │
│            (fetch)←────────────────┤ public_key
│            │                       │
│            └────→ public_key       │
│
└──────────────────────────────────→ UserSession
                                     (in memory)

RESULT: Keys loaded into memory for session duration
```

## 3. File Encryption (Owner)

```
FILE CONTENT
    │
    ├─┐ AES-256-GCM(file_key)
    │ │  nonce = random(12)
    │ └──→ {nonce: 12B, ciphertext: N+16B}
    │        │
    │        ├─────────────────────────────→ ENCRYPTED FILE
    │                                         (on server)
    │
RANDOM file_key ──┐
                  │ AES-256-GCM(master_key)
                  │ nonce = random(12)
                  └──→ {nonce: 12B, ciphertext: 48B}
                        │
                        └─────────────────→ ENCRYPTED FK (owner)
                                           (on server)

SECURITY: 
✓ File encrypted with random per-file key
✓ File key encrypted with master key
✓ Owner accesses via master key
```

## 4. File Sharing (E2E Protocol)

```
SENDER SIDE                    RECEIVER SIDE              SERVER
─────────────                  ──────────────             ──────

Sender gets:
  • own SK ──┐
  • own PK  │
  • file_id │
             │ (retrieve FK from ownership)
             ├─────→ Decrypt with own MK
             │       │
             │       └─→ file_key

Server provides:
  • Recv PK ←──────────────────────────────── (public, safe to share)

Sender computes:
  file_key ─┐
            │ AES-256-GCM(
  SK_send ──┤   sharing_key derived from:
  PK_recv ──┤   X25519(SK_send, PK_recv)
            │   HKDF(shared_secret, salt)
            │ )
            └──→ fk_for_recipients[recv] ──→ Store on server
                 {salt, nonce, ciphertext, sender_PK}

LATER - Recipient can decrypt because:
          
  SK_recv ──┐
            │ X25519(SK_recv, PK_send)
  PK_send ──┤ (same shared_secret as sender!)
            │
            ├─→ HKDF(shared_secret, salt) [same salt from server]
            │   │
            │   └─→ sharing_key (SAME as sender computed)
            │
  encrypted_FK ──→ Decrypt with sharing_key
                   │
                   └─→ file_key

  encrypted_file ──→ Decrypt with file_key
                     │
                     └─→ PLAINTEXT (success!)

BEAUTY OF ECDH:
✓ Sender: SK_send * PK_recv = shared_secret
✓ Receiver: SK_recv * PK_send = SAME shared_secret
✓ Both can derive identical keys without sharing secrets
```

## 5. File Decryption Paths

```
OWNER DECRYPTION:
────────────────

File ID → get_file_record()
          │
          ├─→ fk_for_owner {nonce, ciphertext}
          │   │
          │   └─ Decrypt with master_key
          │      │
          │      └─→ file_key
          │
          └─→ data {nonce, ciphertext}
              │
              └─ Decrypt with file_key
                 │
                 └─→ PLAINTEXT


RECIPIENT DECRYPTION:
─────────────────────

File ID → get_file_record()
          │
          ├─→ fk_for_recipients[username]
          │   {sender_PK, salt, nonce, ciphertext}
          │   │
          │   ├─ Perform ECDH: X25519(own SK, sender_PK)
          │   │   │
          │   │   └─→ shared_secret
          │   │
          │   ├─ Derive HKDF(shared_secret, salt)
          │   │   │
          │   │   └─→ sharing_key
          │   │
          │   └─ Decrypt with sharing_key
          │      │
          │      └─→ file_key
          │
          └─→ data {nonce, ciphertext}
              │
              └─ Decrypt with file_key
                 │
                 └─→ PLAINTEXT


KEY DIFFERENCE:
Owner: MK → FK (single step)
Recipient: ECDH → HKDF → FK (two steps)
```

## 6. Cryptographic Primitives

```
SCRYPT (Password → Key)
───────────────────────
Input: password, salt, N=2^14, r=8, p=1, length=32
Output: 32-byte key
Purpose: Derive strong key from password
Properties:
  • Memory-hard (resistant to GPU/ASIC attacks)
  • CPU-hard (slow by design - ~100ms-1s)
  • Salted (prevents rainbow tables)

Time: ~100ms per login attempt (security feature)


HKDF-SHA256 (Secret → Key)
──────────────────────────
Input: shared_secret, salt, info="file-key-sharing", length=32
Output: 32-byte key
Purpose: Derive uniform random-looking key from secret
Properties:
  • Extract-expand pattern (HMAC-based)
  • Info parameter for domain separation
  • Fast (<1ms)

Use cases: ECDH secrets, session keys


AES-256-GCM (Encrypt)
─────────────────────
Input: key (32B), plaintext, nonce (12B), aad (optional)
Output: nonce (12B), ciphertext (N bytes), tag (16B)
Properties:
  • Authenticated Encryption with Associated Data
  • Detects tampering
  • Random nonce every time

Time: ~1μs per KB


X25519 ECDH (Key Agreement)
───────────────────────────
Input: private_key (32B), public_key (32B)
Output: shared_secret (32B)
Properties:
  • Elliptic curve Diffie-Hellman
  • Constant-time (resistant to timing attacks)
  • Both parties derive same secret independently
  • Safe to use without prior key verification

Time: <1ms
```

## 7. Key Hierarchy

```
┌──────────────────────────────────────────────────┐
│                   PASSWORD                       │
│            (user memory, never stored)           │
└────────────────────┬─────────────────────────────┘
                     │ Scrypt(salt)
                     ▼
           ┌─────────────────────┐
           │ PASSWORD KEY (PK)   │
           │ (temporary, memory) │
           └─────────┬───────────┘
                     │ Encrypts
                     ▼
      ┌────────────────────────────┐
      │ MASTER KEY encrypted (MK)  │
      │    (on server, wrapped)    │
      └────────────┬───────────────┘
                   │ Decrypted by PK
                   ▼
        ┌──────────────────────┐
        │  MASTER KEY (MK)     │
        │  (in memory, session)│
        └──────────┬───────────┘
                   │ Encrypts
                   ├─────────────────────────┬──────────────────┐
                   ▼                         ▼                  ▼
          ┌──────────────────┐    ┌─────────────────┐  ┌──────────────┐
          │ PRIVATE KEY (SK) │    │ FILE KEYS (FK)  │  │ (Other uses) │
          │ encrypted (on    │    │ encrypted (on   │  │              │
          │ server, wrapped) │    │ server, wrapped)│  │              │
          └──────────────────┘    └─────────────────┘  └──────────────┘
                   │
                   │ Decrypted by MK
                   ▼
         ┌──────────────────────┐
         │ PRIVATE KEY (SK)     │
         │ in memory, session   │
         │ (for ECDH with other │
         │  users' public keys) │
         └──────────────────────┘
                   │
                   │ ECDH with: public_key of recipient
                   ▼
      ┌────────────────────────────┐
      │ SHARED SECRET (temporary)   │
      │ (in memory, use once)       │
      └────────────┬───────────────┘
                   │ HKDF(salt)
                   ▼
       ┌─────────────────────────┐
       │ SHARING KEY (per share) │
       │ temporary, in memory    │
       └────────────┬────────────┘
                    │ Encrypts
                    ▼
     ┌──────────────────────────┐
     │ FILE KEY encrypted for   │
     │ recipient (on server,    │
     │ recipient-specific wrap) │
     └──────────────────────────┘

SECURITY PRINCIPLE: Each layer adds encryption/derivation
                    Only minimum required keys in memory
                    Everything else wrapped on server
```

## 8. State Diagram

```
┌─────────────┐
│  Unlogged   │
│   (App      │
│  Start)     │
└──────┬──────┘
       │ Register(user, pass)
       ▼
┌──────────────────┐
│ User registered  │
│ (no session)     │
└──────┬───────────┘
       │ Login(user, pass)
       │ (decrypt keys)
       ▼
┌──────────────────────┐
│ Logged in / Session  │
│ Active (keys in mem) │
└──────┬───────────────┘
       │
       ├─ EncryptFileForOwner()
       │  └──→ File stored encrypted
       │
       ├─ DecryptFileAsOwner()
       │  └──→ Get plaintext (owner only)
       │
       ├─ ShareFileWithRecipient()
       │  └──→ Recipient can access
       │
       ├─ DecryptFileAsRecipient()
       │  └──→ Get plaintext (shared files)
       │
       └─ Logout()
          (zeroize keys from memory)
          ▼
       ┌──────────────────┐
       │  Logged out      │
       │ (no keys memory) │
       └──────────────────┘
```

---

**Visual Reference Version:** 1.0
**Last Updated:** November 25, 2025

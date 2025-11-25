"""
End-to-End Encrypted File Sharing Demo

Demonstrates a complete e2ee system with:
1. User registration with password-derived master keys
2. File encryption with per-file keys
3. Secure key sharing via X25519 ECDH
4. Recipient decryption of shared files

The system uses:
- Scrypt for password-based key derivation (resistant to brute-force)
- AES-256-GCM for authenticated encryption
- X25519 for elliptic-curve key agreement
- HKDF for deriving sharing keys from secrets
"""

import os
from typing import Optional

# Crypto operations
from src.crypto import (
    kdf_from_password,
    kdf_from_shared_secret,
    aesgcm_encrypt,
    aesgcm_decrypt,
    generate_x25519_keypair,
    serialize_private_key,
    deserialize_private_key,
    serialize_public_key,
    deserialize_public_key,
    x25519_exchange,
    UserSession,
    generate_master_key,
    generate_file_key,
    generate_kdf_salt,
    generate_sharing_salt,
)

# Storage layer
from src.storage import (
    register_user_record,
    get_user_record,
    user_exists,
    create_file_record,
    get_file_record,
    add_recipient_key,
    get_recipient_key,
)


# =================
# USER MANAGEMENT
# =================

def register_user(username: str, password: str) -> None:
    """
    Register a new user with password-based encryption.
    
    Process:
    1. Generate random KDF salt
    2. Derive encryption key from password (using Scrypt)
    3. Generate random master key (MK)
    4. Encrypt MK with password-derived key
    5. Generate X25519 asymmetric keypair
    6. Encrypt private key with MK
    7. Store everything on "server" (except plaintext keys)
    
    Args:
        username: Unique username
        password: User's password
        
    Raises:
        ValueError: If username already exists
    """
    if user_exists(username):
        raise ValueError(f"User '{username}' already exists")
    
    # Generate KDF salt for password derivation
    kdf_salt = generate_kdf_salt()
    pw_key = kdf_from_password(password, kdf_salt)
    
    # Generate random master key
    master_key = generate_master_key()
    
    # Encrypt master key with password-derived key
    mk_encrypted = aesgcm_encrypt(pw_key, master_key)
    
    # Generate X25519 keypair for sharing
    private_key, public_key = generate_x25519_keypair()
    
    # Serialize and encrypt private key
    private_bytes = serialize_private_key(private_key)
    sk_encrypted = aesgcm_encrypt(master_key, private_bytes)
    
    # Serialize public key for storage
    public_bytes = serialize_public_key(public_key)
    
    # Store user record
    register_user_record(
        username=username,
        kdf_salt=kdf_salt,
        mk_encrypted=mk_encrypted,
        sk_encrypted=sk_encrypted,
        public_key=public_bytes,
    )
    
    print(f"[register] User '{username}' registered successfully")


def login(username: str, password: str) -> UserSession:
    """
    Login user and decrypt their keys.
    
    Process:
    1. Retrieve user record from "server"
    2. Re-derive password-based key from stored salt
    3. Decrypt master key
    4. Decrypt and restore X25519 private key
    5. Restore X25519 public key
    
    This simulates the client-side process where keys are unlocked
    into memory only for the duration of the session.
    
    Args:
        username: User's username
        password: User's password
        
    Returns:
        UserSession with decrypted keys in memory
        
    Raises:
        ValueError: If user not found or password incorrect
    """
    user_record = get_user_record(username)
    if not user_record:
        raise ValueError(f"User '{username}' not found")
    
    # Re-derive password-based key
    pw_key = kdf_from_password(password, user_record["kdf_salt"])
    
    # Decrypt master key
    mk_ct = user_record["mk_enc"]
    master_key = aesgcm_decrypt(pw_key, mk_ct["nonce"], mk_ct["ciphertext"])
    
    # Decrypt private key
    sk_ct = user_record["sk_enc"]
    private_bytes = aesgcm_decrypt(master_key, sk_ct["nonce"], sk_ct["ciphertext"])
    private_key = deserialize_private_key(private_bytes)
    
    # Restore public key
    public_key = deserialize_public_key(user_record["public_key"])
    
    session = UserSession(
        username=username,
        master_key=master_key,
        private_key=private_key,
        public_key=public_key,
    )
    
    print(f"[login] User '{username}' logged in")
    return session


# ===================
# FILE OPERATIONS
# ===================

def encrypt_file_for_owner(
    owner: UserSession,
    plaintext: bytes,
    filename: str,
) -> str:
    """
    Encrypt a file owned by the user.
    
    Process:
    1. Generate random per-file key (FK)
    2. Encrypt file contents with FK (AES-256-GCM)
    3. Encrypt FK with owner's master key
    4. Store encrypted file and wrapped keys
    
    Args:
        owner: UserSession of file owner
        plaintext: File contents to encrypt
        filename: Original filename for metadata
        
    Returns:
        File ID for later reference
    """
    # Generate random file key
    file_key = generate_file_key()
    
    # Encrypt file contents
    data_encrypted = aesgcm_encrypt(file_key, plaintext)
    
    # Encrypt file key with owner's master key
    fk_encrypted = aesgcm_encrypt(owner.master_key, file_key)
    
    # Store in database
    file_id = create_file_record(
        owner=owner.username,
        filename=filename,
        data_encrypted=data_encrypted,
        file_key_encrypted=fk_encrypted,
    )
    
    print(f"[encrypt] File '{filename}' encrypted and stored as '{file_id}'")
    return file_id


def decrypt_file_as_owner(user: UserSession, file_id: str) -> bytes:
    """
    Owner decrypts their own file.
    
    Process:
    1. Retrieve file record
    2. Verify ownership
    3. Decrypt file key with owner's master key
    4. Decrypt file contents with file key
    
    Args:
        user: UserSession of owner
        file_id: File identifier
        
    Returns:
        Decrypted file contents
        
    Raises:
        ValueError: If file not found
        PermissionError: If user is not the owner
    """
    file_record = get_file_record(file_id)
    if not file_record:
        raise ValueError(f"File '{file_id}' not found")
    
    if file_record["owner"] != user.username:
        raise PermissionError(f"User '{user.username}' is not the owner of file '{file_id}'")
    
    # Decrypt file key with master key
    fk_ct = file_record["fk_for_owner"]
    file_key = aesgcm_decrypt(user.master_key, fk_ct["nonce"], fk_ct["ciphertext"])
    
    # Decrypt file contents
    data_ct = file_record["data"]
    plaintext = aesgcm_decrypt(file_key, data_ct["nonce"], data_ct["ciphertext"])
    
    print(f"[decrypt_owner] User '{user.username}' decrypted owned file '{file_id}'")
    return plaintext


# =======================
# FILE SHARING (E2E)
# =======================

def share_file_with_recipient(
    sender: UserSession,
    file_id: str,
    recipient_username: str,
) -> None:
    """
    Share an encrypted file with another user.
    
    Process:
    1. Verify sender owns the file
    2. Retrieve recipient's public key
    3. Perform X25519 key agreement (sender_SK + recipient_PK)
    4. Derive sharing key from shared secret via HKDF
    5. Encrypt file key with sharing key
    6. Store recipient-specific encrypted file key
    
    This ensures only the recipient can decrypt the file key.
    
    Args:
        sender: UserSession of file owner/sharer
        file_id: File to share
        recipient_username: Username to share with
        
    Raises:
        ValueError: If file or recipient not found
        PermissionError: If sender doesn't own the file
    """
    file_record = get_file_record(file_id)
    if not file_record:
        raise ValueError(f"File '{file_id}' not found")
    
    if file_record["owner"] != sender.username:
        raise PermissionError(f"Only the owner can share the file")
    
    recipient_record = get_user_record(recipient_username)
    if not recipient_record:
        raise ValueError(f"Recipient '{recipient_username}' not found")
    
    # Get recipient's public key
    recipient_pub_key = deserialize_public_key(recipient_record["public_key"])
    
    # Step 1: Decrypt file key as owner
    fk_ct = file_record["fk_for_owner"]
    file_key = aesgcm_decrypt(sender.master_key, fk_ct["nonce"], fk_ct["ciphertext"])
    
    # Step 2: X25519 key agreement
    shared_secret = x25519_exchange(sender.private_key, recipient_pub_key)
    
    # Step 3: Derive symmetric key from shared secret
    salt = generate_sharing_salt()
    sharing_key = kdf_from_shared_secret(shared_secret, salt)
    
    # Step 4: Encrypt file key with sharing key
    fk_encrypted = aesgcm_encrypt(sharing_key, file_key)
    
    # Step 5: Store for recipient
    add_recipient_key(
        file_id=file_id,
        recipient_username=recipient_username,
        salt=salt,
        nonce=fk_encrypted["nonce"],
        ciphertext=fk_encrypted["ciphertext"],
        sender_public_key=serialize_public_key(sender.public_key),
    )
    
    print(f"[share] File '{file_id}' shared: '{sender.username}' -> '{recipient_username}'")


def decrypt_file_as_recipient(
    recipient: UserSession,
    file_id: str,
) -> bytes:
    """
    Recipient decrypts a file shared with them.
    
    Process:
    1. Retrieve file record and recipient-specific key wrapper
    2. Get sender's public key from wrapper
    3. Perform X25519 key agreement (recipient_SK + sender_PK)
    4. Derive sharing key from shared secret via HKDF
    5. Decrypt file key with sharing key
    6. Decrypt file contents with file key
    
    Args:
        recipient: UserSession of recipient
        file_id: File identifier
        
    Returns:
        Decrypted file contents
        
    Raises:
        ValueError: If file not found
        PermissionError: If file not shared with recipient
    """
    file_record = get_file_record(file_id)
    if not file_record:
        raise ValueError(f"File '{file_id}' not found")
    
    # Get recipient-specific encrypted file key
    fk_info = get_recipient_key(file_id, recipient.username)
    if not fk_info:
        raise PermissionError(f"File '{file_id}' is not shared with '{recipient.username}'")
    
    # Restore sender's public key
    sender_pub_key = deserialize_public_key(fk_info["sender_pub_key"])
    
    # X25519 key agreement
    shared_secret = x25519_exchange(recipient.private_key, sender_pub_key)
    
    # Derive sharing key
    sharing_key = kdf_from_shared_secret(shared_secret, fk_info["salt"])
    
    # Decrypt file key
    file_key = aesgcm_decrypt(
        sharing_key,
        fk_info["nonce"],
        fk_info["ciphertext"],
    )
    
    # Decrypt file contents
    data_ct = file_record["data"]
    plaintext = aesgcm_decrypt(file_key, data_ct["nonce"], data_ct["ciphertext"])
    
    print(f"[decrypt_recipient] User '{recipient.username}' decrypted shared file '{file_id}'")
    return plaintext


# =======================
# DEMO
# =======================

def run_demo():
    """
    Run the complete end-to-end file encryption demo.
    
    Demonstrates:
    1. User registration
    2. Login and key unwrapping
    3. File encryption
    4. Owner file decryption
    5. File sharing with another user
    6. Recipient file decryption
    """
    print("\n" + "=" * 60)
    print("END-TO-END ENCRYPTED FILE SHARING DEMO")
    print("=" * 60 + "\n")
    
    # Step 1: Register two users
    print("--- STEP 1: User Registration ---")
    register_user("alice", "alice_password123")
    register_user("bob", "bob_secret456")
    
    # Step 2: Login
    print("\n--- STEP 2: User Login ---")
    alice = login("alice", "alice_password123")
    bob = login("bob", "bob_secret456")
    
    # Step 3: Alice encrypts a file
    print("\n--- STEP 3: File Encryption ---")
    original_data = b"Top secret file content: Hello from Alice!"
    file_id = encrypt_file_for_owner(alice, original_data, filename="secret.txt")
    
    # Step 4: Alice reads her own file
    print("\n--- STEP 4: Owner Decryption ---")
    recovered_by_alice = decrypt_file_as_owner(alice, file_id)
    print(f"Alice recovered: {recovered_by_alice}")
    assert recovered_by_alice == original_data, "Data mismatch for Alice!"
    
    # Step 5: Alice shares the file with Bob
    print("\n--- STEP 5: File Sharing (E2E) ---")
    share_file_with_recipient(alice, file_id, "bob")
    
    # Step 6: Bob decrypts the shared file
    print("\n--- STEP 6: Recipient Decryption ---")
    recovered_by_bob = decrypt_file_as_recipient(bob, file_id)
    print(f"Bob recovered: {recovered_by_bob}")
    assert recovered_by_bob == original_data, "Data mismatch for Bob!"
    
    # Verification
    print("\n--- VERIFICATION ---")
    print(f"✓ Alice's recovery matches original: {recovered_by_alice == original_data}")
    print(f"✓ Bob's recovery matches original: {recovered_by_bob == original_data}")
    print(f"✓ Alice and Bob recovered same data: {recovered_by_alice == recovered_by_bob}")
    
    print("\n" + "=" * 60)
    print("END-TO-END ENCRYPTION DEMO COMPLETED SUCCESSFULLY")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    run_demo()

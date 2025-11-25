"""
Key Derivation Functions (KDF) module.

Provides functions to derive cryptographic keys from passwords and shared secrets.
"""

from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes


def kdf_from_password(password: str, salt: bytes) -> bytes:
    """
    Derive a strong symmetric key from a password using Scrypt.
    
    This is used to encrypt/decrypt the user's master key (MK).
    Scrypt is chosen for its memory-hard properties, making it resistant to
    brute-force and GPU attacks.
    
    Args:
        password: User's plaintext password
        salt: Random salt (typically 16 bytes)
        
    Returns:
        32-byte derived key suitable for AES-256
    """
    kdf = Scrypt(
        salt=salt,
        length=32,
        n=2**14,  # Cost parameter (2^14 = 16384)
        r=8,      # Block size parameter
        p=1,      # Parallelization parameter
    )
    return kdf.derive(password.encode("utf-8"))


def kdf_from_shared_secret(secret: bytes, salt: bytes) -> bytes:
    """
    Derive a symmetric key from an X25519 shared secret using HKDF.
    
    This is used for sender<->recipient file-key encryption in the
    end-to-end file sharing protocol.
    
    HKDF (HMAC-based Key Derivation Function) provides:
    - Domain separation via the 'info' parameter
    - Cryptographic strength through HMAC-SHA256
    - Flexibility to derive keys for different purposes
    
    Args:
        secret: Shared secret from X25519 key agreement (32 bytes)
        salt: Random salt (typically 16 bytes)
        
    Returns:
        32-byte derived key suitable for AES-256
    """
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"file-key-sharing",  # Domain separation constant
    )
    return hkdf.derive(secret)

"""
Cryptographic utilities module.

High-level functions combining KDF, envelope encryption, and ECDH
operations for the e2ee file encryption system.
"""

import os
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import x25519

from .kdf import kdf_from_password, kdf_from_shared_secret
from .envelope import aesgcm_encrypt, aesgcm_decrypt
from .ecdh import (
    generate_x25519_keypair,
    serialize_private_key,
    deserialize_private_key,
    serialize_public_key,
    deserialize_public_key,
    x25519_exchange,
)


@dataclass
class UserSession:
    """
    Represents a logged-in user on the client side.
    
    Contains plaintext cryptographic keys that should NEVER be transmitted
    to the server in a real system. These keys are only held in memory
    during the user's session.
    
    Attributes:
        username: User's unique identifier
        master_key: 32-byte symmetric key for encrypting file keys
        private_key: X25519 private key for key agreement
        public_key: X25519 public key (shared with other users)
    """
    username: str
    master_key: bytes
    private_key: x25519.X25519PrivateKey
    public_key: x25519.X25519PublicKey


def generate_master_key() -> bytes:
    """
    Generate a random master key for a user.
    
    Returns:
        32-byte cryptographically random key
    """
    return os.urandom(32)


def generate_file_key() -> bytes:
    """
    Generate a random file key for encrypting file contents.
    
    Returns:
        32-byte cryptographically random key
    """
    return os.urandom(32)


def generate_kdf_salt() -> bytes:
    """
    Generate a random salt for password-based key derivation.
    
    Returns:
        16-byte cryptographically random salt
    """
    return os.urandom(16)


def generate_sharing_salt() -> bytes:
    """
    Generate a random salt for shared-secret key derivation.
    
    Returns:
        16-byte cryptographically random salt
    """
    return os.urandom(16)

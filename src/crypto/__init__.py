"""
Cryptographic operations module.

Provides key derivation, envelope encryption, and ECDH operations
for end-to-end encrypted file sharing.
"""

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
from .crypto_utils import (
    UserSession,
    generate_master_key,
    generate_file_key,
    generate_kdf_salt,
    generate_sharing_salt,
)

__all__ = [
    "kdf_from_password",
    "kdf_from_shared_secret",
    "aesgcm_encrypt",
    "aesgcm_decrypt",
    "generate_x25519_keypair",
    "serialize_private_key",
    "deserialize_private_key",
    "serialize_public_key",
    "deserialize_public_key",
    "x25519_exchange",
    "UserSession",
    "generate_master_key",
    "generate_file_key",
    "generate_kdf_salt",
    "generate_sharing_salt",
]

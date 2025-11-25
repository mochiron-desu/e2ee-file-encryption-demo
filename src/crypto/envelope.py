"""
Envelope encryption module.

Provides AES-GCM symmetric encryption/decryption operations for data.
AES-GCM provides authenticated encryption with associated data (AEAD).
"""

import os
from typing import Dict

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def aesgcm_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> Dict[str, bytes]:
    """
    Encrypt data using AES-256-GCM.
    
    AES-GCM provides:
    - Confidentiality: AES-256 encryption
    - Authenticity: GCM authentication tag
    - Associated data support: Can authenticate metadata without encrypting it
    
    Args:
        key: 32-byte encryption key (for AES-256)
        plaintext: Data to encrypt
        aad: Optional associated authenticated data
        
    Returns:
        Dictionary with:
            - nonce: 12-byte random nonce (for GCM)
            - ciphertext: Encrypted data + authentication tag
    """
    aes = AESGCM(key)
    nonce = os.urandom(12)
    ciphertext = aes.encrypt(nonce, plaintext, aad)
    return {"nonce": nonce, "ciphertext": ciphertext}


def aesgcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
    """
    Decrypt data encrypted with AES-256-GCM.
    
    Verifies the authentication tag and raises an exception if tampering
    is detected.
    
    Args:
        key: 32-byte decryption key (must match encryption key)
        nonce: 12-byte nonce used during encryption
        ciphertext: Encrypted data + authentication tag
        aad: Optional associated authenticated data (must match encryption)
        
    Returns:
        Decrypted plaintext
        
    Raises:
        cryptography.exceptions.InvalidTag: If authentication tag is invalid
    """
    aes = AESGCM(key)
    return aes.decrypt(nonce, ciphertext, aad)

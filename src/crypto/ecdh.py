"""
Elliptic-Curve Diffie-Hellman (ECDH) key agreement module.

Provides X25519 key pair generation and key agreement for secure
key exchange between parties.
"""

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives import serialization


def generate_x25519_keypair() -> tuple[x25519.X25519PrivateKey, x25519.X25519PublicKey]:
    """
    Generate a new X25519 key pair for ECDH.
    
    X25519 provides:
    - 128-bit symmetric equivalent security level
    - Constant-time operations (resistant to timing attacks)
    - Simple and efficient elliptic curve
    - Forward secrecy capability when keys are ephemeral
    
    Returns:
        Tuple of (private_key, public_key)
    """
    private_key = x25519.X25519PrivateKey.generate()
    public_key = private_key.public_key()
    return private_key, public_key


def serialize_private_key(private_key: x25519.X25519PrivateKey) -> bytes:
    """
    Serialize an X25519 private key to raw bytes (32 bytes).
    
    Args:
        private_key: X25519 private key
        
    Returns:
        32-byte raw private key material
    """
    return private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption()
    )


def deserialize_private_key(key_bytes: bytes) -> x25519.X25519PrivateKey:
    """
    Reconstruct an X25519 private key from raw bytes.
    
    Args:
        key_bytes: 32-byte raw private key material
        
    Returns:
        X25519 private key object
    """
    return x25519.X25519PrivateKey.from_private_bytes(key_bytes)


def serialize_public_key(public_key: x25519.X25519PublicKey) -> bytes:
    """
    Serialize an X25519 public key to raw bytes (32 bytes).
    
    Args:
        public_key: X25519 public key
        
    Returns:
        32-byte raw public key material
    """
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )


def deserialize_public_key(key_bytes: bytes) -> x25519.X25519PublicKey:
    """
    Reconstruct an X25519 public key from raw bytes.
    
    Args:
        key_bytes: 32-byte raw public key material
        
    Returns:
        X25519 public key object
    """
    return x25519.X25519PublicKey.from_public_bytes(key_bytes)


def x25519_exchange(private_key: x25519.X25519PrivateKey, 
                    public_key: x25519.X25519PublicKey) -> bytes:
    """
    Perform X25519 key agreement.
    
    Given your private key and the other party's public key, compute
    a shared secret. This shared secret is the same when both parties
    perform the exchange with each other's keys.
    
    Args:
        private_key: Your X25519 private key
        public_key: Other party's X25519 public key
        
    Returns:
        32-byte shared secret
    """
    return private_key.exchange(public_key)

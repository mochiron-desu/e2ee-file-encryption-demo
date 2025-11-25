"""
User database module.

Manages storage and retrieval of user records with encrypted keys.
This is a simple in-memory implementation for demonstration purposes.
"""

from typing import Dict, Any, Optional


# In-memory database for users
_USERS_DB: Dict[str, Dict[str, Any]] = {}


def register_user_record(
    username: str,
    kdf_salt: bytes,
    mk_encrypted: Dict[str, bytes],
    sk_encrypted: Dict[str, bytes],
    public_key: bytes,
) -> None:
    """
    Store a new user record in the database.
    
    Args:
        username: Unique user identifier
        kdf_salt: Salt for password-based key derivation
        mk_encrypted: Encrypted master key (nonce + ciphertext dict)
        sk_encrypted: Encrypted private key (nonce + ciphertext dict)
        public_key: User's X25519 public key in raw bytes
        
    Raises:
        ValueError: If user already exists
    """
    if username in _USERS_DB:
        raise ValueError(f"User '{username}' already exists")
    
    _USERS_DB[username] = {
        "kdf_salt": kdf_salt,
        "mk_enc": mk_encrypted,
        "sk_enc": sk_encrypted,
        "public_key": public_key,
    }


def get_user_record(username: str) -> Optional[Dict[str, Any]]:
    """
    Retrieve a user record from the database.
    
    Args:
        username: User identifier to look up
        
    Returns:
        User record dict or None if not found
    """
    return _USERS_DB.get(username)


def user_exists(username: str) -> bool:
    """
    Check if a user exists in the database.
    
    Args:
        username: User identifier to check
        
    Returns:
        True if user exists, False otherwise
    """
    return username in _USERS_DB


def list_all_users() -> list[str]:
    """
    Get list of all registered users.
    
    Returns:
        List of usernames
    """
    return list(_USERS_DB.keys())


def clear_database() -> None:
    """
    Clear all user records from the database.
    
    WARNING: This is for testing/demo purposes only!
    """
    _USERS_DB.clear()

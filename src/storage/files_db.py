"""
Files database module.

Manages storage and retrieval of encrypted files and their sharing metadata.
This is a simple in-memory implementation for demonstration purposes.
"""

from typing import Dict, Any, Optional


# In-memory database for files
_FILES_DB: Dict[str, Dict[str, Any]] = {}
_FILE_COUNTER = 0


def create_file_record(
    owner: str,
    filename: str,
    data_encrypted: Dict[str, bytes],
    file_key_encrypted: Dict[str, bytes],
) -> str:
    """
    Create a new file record in the database.
    
    Args:
        owner: Username of file owner
        filename: Original filename
        data_encrypted: Encrypted file data (nonce + ciphertext dict)
        file_key_encrypted: File key encrypted with owner's master key
        
    Returns:
        Unique file ID
    """
    global _FILE_COUNTER
    _FILE_COUNTER += 1
    file_id = f"file_{_FILE_COUNTER}"
    
    _FILES_DB[file_id] = {
        "filename": filename,
        "owner": owner,
        "data": data_encrypted,
        "fk_for_owner": file_key_encrypted,
        "fk_for_recipients": {},  # username -> {salt, nonce, ciphertext, sender_pub_key}
    }
    
    return file_id


def get_file_record(file_id: str) -> Optional[Dict[str, Any]]:
    """
    Retrieve a file record from the database.
    
    Args:
        file_id: File identifier
        
    Returns:
        File record dict or None if not found
    """
    return _FILES_DB.get(file_id)


def file_exists(file_id: str) -> bool:
    """
    Check if a file exists in the database.
    
    Args:
        file_id: File identifier
        
    Returns:
        True if file exists, False otherwise
    """
    return file_id in _FILES_DB


def add_recipient_key(
    file_id: str,
    recipient_username: str,
    salt: bytes,
    nonce: bytes,
    ciphertext: bytes,
    sender_public_key: bytes,
) -> None:
    """
    Add a file key encrypted for a recipient.
    
    Args:
        file_id: File identifier
        recipient_username: Username of recipient
        salt: Salt used for HKDF
        nonce: Nonce from encryption
        ciphertext: Encrypted file key
        sender_public_key: Sender's X25519 public key (raw bytes)
        
    Raises:
        ValueError: If file not found
    """
    record = _FILES_DB.get(file_id)
    if not record:
        raise ValueError(f"File '{file_id}' not found")
    
    record["fk_for_recipients"][recipient_username] = {
        "salt": salt,
        "nonce": nonce,
        "ciphertext": ciphertext,
        "sender_pub_key": sender_public_key,
    }


def get_recipient_key(file_id: str, recipient_username: str) -> Optional[Dict[str, bytes]]:
    """
    Get the encrypted file key for a specific recipient.
    
    Args:
        file_id: File identifier
        recipient_username: Username of recipient
        
    Returns:
        Dict with salt, nonce, ciphertext, sender_pub_key, or None if not shared
    """
    record = _FILES_DB.get(file_id)
    if not record:
        return None
    
    return record["fk_for_recipients"].get(recipient_username)


def list_files_for_owner(owner: str) -> list[str]:
    """
    Get list of all files owned by a user.
    
    Args:
        owner: Username of owner
        
    Returns:
        List of file IDs
    """
    return [fid for fid, record in _FILES_DB.items() if record["owner"] == owner]


def list_files_shared_with_user(username: str) -> list[str]:
    """
    Get list of all files shared with a user.
    
    Args:
        username: Username of recipient
        
    Returns:
        List of file IDs
    """
    return [
        fid
        for fid, record in _FILES_DB.items()
        if username in record["fk_for_recipients"]
    ]


def clear_database() -> None:
    """
    Clear all file records from the database.
    
    WARNING: This is for testing/demo purposes only!
    """
    global _FILE_COUNTER
    _FILES_DB.clear()
    _FILE_COUNTER = 0

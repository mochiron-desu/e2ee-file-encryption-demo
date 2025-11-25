"""
Storage layer for user and file management.

Provides database abstraction for storing encrypted user keys and files.
"""

from .users_db import (
    register_user_record,
    get_user_record,
    user_exists,
    list_all_users,
    clear_database as clear_users_db,
)

from .files_db import (
    create_file_record,
    get_file_record,
    file_exists,
    add_recipient_key,
    get_recipient_key,
    list_files_for_owner,
    list_files_shared_with_user,
    clear_database as clear_files_db,
)

__all__ = [
    "register_user_record",
    "get_user_record",
    "user_exists",
    "list_all_users",
    "clear_users_db",
    "create_file_record",
    "get_file_record",
    "file_exists",
    "add_recipient_key",
    "get_recipient_key",
    "list_files_for_owner",
    "list_files_shared_with_user",
    "clear_files_db",
]

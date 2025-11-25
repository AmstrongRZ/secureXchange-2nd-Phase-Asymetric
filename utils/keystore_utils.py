"""
KeyStore Utilities using TinyDB (NoSQL)
Separate database for storing cryptographic keys securely
"""
from typing import Optional, Tuple
from tinydb import TinyDB, Query
from config import KEYSTORE_PATH


def get_keystore_db():
    """Get TinyDB connection for keystore"""
    return TinyDB(KEYSTORE_PATH)


def store_user_keypair(user_id: int, public_key: bytes, encrypted_private_key: bytes) -> bool:
    """
    Store user's RSA keypair in keystore
    
    Args:
        user_id: User ID from main database
        public_key: Public key in PEM format
        encrypted_private_key: Private key encrypted with user's passphrase
        
    Returns:
        True if successful
    """
    db = get_keystore_db()
    keys_table = db.table('keys')
    
    User = Query()
    
    # Check if keypair already exists
    existing = keys_table.search(User.user_id == user_id)
    
    if existing:
        # Update existing keypair
        keys_table.update(
            {
                'public_key': public_key.hex(),
                'encrypted_private_key': encrypted_private_key.hex()
            },
            User.user_id == user_id
        )
    else:
        # Insert new keypair
        keys_table.insert({
            'user_id': user_id,
            'public_key': public_key.hex(),
            'encrypted_private_key': encrypted_private_key.hex()
        })
    
    db.close()
    return True


def get_user_public_key(user_id: int) -> Optional[bytes]:
    """
    Retrieve user's public key from keystore
    
    Args:
        user_id: User ID
        
    Returns:
        Public key in PEM format or None if not found
    """
    db = get_keystore_db()
    keys_table = db.table('keys')
    
    User = Query()
    result = keys_table.search(User.user_id == user_id)
    
    db.close()
    
    if result:
        return bytes.fromhex(result[0]['public_key'])
    return None


def get_user_encrypted_private_key(user_id: int) -> Optional[bytes]:
    """
    Retrieve user's encrypted private key from keystore
    
    Args:
        user_id: User ID
        
    Returns:
        Encrypted private key or None if not found
    """
    db = get_keystore_db()
    keys_table = db.table('keys')
    
    User = Query()
    result = keys_table.search(User.user_id == user_id)
    
    db.close()
    
    if result:
        return bytes.fromhex(result[0]['encrypted_private_key'])
    return None


def get_user_keypair(user_id: int) -> Optional[Tuple[bytes, bytes]]:
    """
    Retrieve user's complete keypair
    
    Args:
        user_id: User ID
        
    Returns:
        Tuple of (public_key, encrypted_private_key) or None if not found
    """
    db = get_keystore_db()
    keys_table = db.table('keys')
    
    User = Query()
    result = keys_table.search(User.user_id == user_id)
    
    db.close()
    
    if result:
        return (
            bytes.fromhex(result[0]['public_key']),
            bytes.fromhex(result[0]['encrypted_private_key'])
        )
    return None


def user_has_keypair(user_id: int) -> bool:
    """
    Check if user has a keypair stored
    
    Args:
        user_id: User ID
        
    Returns:
        True if keypair exists
    """
    db = get_keystore_db()
    keys_table = db.table('keys')
    
    User = Query()
    result = keys_table.search(User.user_id == user_id)
    
    db.close()
    
    return len(result) > 0


def store_encrypted_symmetric_key(
    file_id: str, 
    from_user_id: int, 
    to_user_id: int, 
    encrypted_key: bytes,
    algorithm: str,
    mode: Optional[str],
    salt: bytes,
    iv_or_nonce: Optional[bytes]
) -> bool:
    """
    Store encrypted symmetric key for file sharing
    
    Args:
        file_id: File ID
        from_user_id: Organization (sender) user ID
        to_user_id: Consultant (receiver) user ID
        encrypted_key: Symmetric key encrypted with receiver's public key
        algorithm: Encryption algorithm used
        mode: Encryption mode used
        salt: Salt used for key derivation
        iv_or_nonce: IV or nonce used
        
    Returns:
        True if successful
    """
    db = get_keystore_db()
    shared_keys_table = db.table('shared_keys')
    
    shared_keys_table.insert({
        'file_id': file_id,
        'from_user_id': from_user_id,
        'to_user_id': to_user_id,
        'encrypted_symmetric_key': encrypted_key.hex(),
        'algorithm': algorithm,
        'mode': mode,
        'salt': salt.hex(),
        'iv_or_nonce': iv_or_nonce.hex() if iv_or_nonce else None
    })
    
    db.close()
    return True


def get_encrypted_symmetric_key(file_id: str, user_id: int) -> Optional[dict]:
    """
    Get encrypted symmetric key for a file shared with user
    
    Args:
        file_id: File ID
        user_id: User ID (consultant)
        
    Returns:
        Dictionary with key information or None
    """
    db = get_keystore_db()
    shared_keys_table = db.table('shared_keys')
    
    Key = Query()
    result = shared_keys_table.search(
        (Key.file_id == file_id) & (Key.to_user_id == user_id)
    )
    
    db.close()
    
    if result:
        key_data = result[0]
        return {
            'encrypted_symmetric_key': bytes.fromhex(key_data['encrypted_symmetric_key']),
            'algorithm': key_data['algorithm'],
            'mode': key_data['mode'],
            'salt': bytes.fromhex(key_data['salt']),
            'iv_or_nonce': bytes.fromhex(key_data['iv_or_nonce']) if key_data['iv_or_nonce'] else None
        }
    return None


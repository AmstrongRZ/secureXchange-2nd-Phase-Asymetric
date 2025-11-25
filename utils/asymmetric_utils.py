"""
Asymmetric Cryptography Utilities (RSA)
Handles RSA key generation, encryption, and decryption for secure key exchange
"""
from typing import Tuple
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Random import get_random_bytes
import base64


def generate_rsa_keypair(key_size: int = 2048) -> Tuple[bytes, bytes]:
    """
    Generate RSA public/private key pair
    
    Args:
        key_size: Size of RSA key in bits (default 2048)
        
    Returns:
        Tuple of (public_key_pem, private_key_pem) as bytes
    """
    key = RSA.generate(key_size)
    private_key = key.export_key()
    public_key = key.publickey().export_key()
    return public_key, private_key


def encrypt_with_public_key(data: bytes, public_key_pem: bytes) -> bytes:
    """
    Encrypt data using RSA public key (OAEP padding)
    
    Args:
        data: Data to encrypt (typically a symmetric key)
        public_key_pem: Public key in PEM format
        
    Returns:
        Encrypted data as bytes
    """
    public_key = RSA.import_key(public_key_pem)
    cipher = PKCS1_OAEP.new(public_key)
    encrypted = cipher.encrypt(data)
    return encrypted


def decrypt_with_private_key(encrypted_data: bytes, private_key_pem: bytes) -> bytes:
    """
    Decrypt data using RSA private key (OAEP padding)
    
    Args:
        encrypted_data: Encrypted data to decrypt
        private_key_pem: Private key in PEM format
        
    Returns:
        Decrypted data as bytes
    """
    private_key = RSA.import_key(private_key_pem)
    cipher = PKCS1_OAEP.new(private_key)
    decrypted = cipher.decrypt(encrypted_data)
    return decrypted


def encrypt_private_key(private_key_pem: bytes, passphrase: str) -> bytes:
    """
    Encrypt a private key with a passphrase for secure storage
    
    Args:
        private_key_pem: Private key in PEM format
        passphrase: User's passphrase for encryption
        
    Returns:
        Encrypted private key
    """
    from Crypto.Cipher import AES
    from Crypto.Protocol.KDF import scrypt
    
    # Derive encryption key from passphrase
    salt = get_random_bytes(16)
    key = scrypt(passphrase.encode('utf-8'), salt, 32, N=2**14, r=8, p=1)
    
    # Encrypt private key with AES
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(private_key_pem)
    
    # Return salt + nonce + tag + ciphertext
    return salt + cipher.nonce + tag + ciphertext


def decrypt_private_key(encrypted_key: bytes, passphrase: str) -> bytes:
    """
    Decrypt a private key using passphrase
    
    Args:
        encrypted_key: Encrypted private key (salt + nonce + tag + ciphertext)
        passphrase: User's passphrase
        
    Returns:
        Decrypted private key in PEM format
    """
    from Crypto.Cipher import AES
    from Crypto.Protocol.KDF import scrypt
    
    # Extract components
    salt = encrypted_key[:16]
    nonce = encrypted_key[16:32]
    tag = encrypted_key[32:48]
    ciphertext = encrypted_key[48:]
    
    # Derive decryption key
    key = scrypt(passphrase.encode('utf-8'), salt, 32, N=2**14, r=8, p=1)
    
    # Decrypt
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    private_key_pem = cipher.decrypt_and_verify(ciphertext, tag)
    
    return private_key_pem


def encode_key_for_sharing(key: bytes) -> str:
    """
    Encode key as base64 string for easy sharing
    
    Args:
        key: Key bytes to encode
        
    Returns:
        Base64 encoded string
    """
    return base64.b64encode(key).decode('utf-8')


def decode_shared_key(encoded_key: str) -> bytes:
    """
    Decode base64 encoded key
    
    Args:
        encoded_key: Base64 encoded key string
        
    Returns:
        Key as bytes
    """
    return base64.b64decode(encoded_key.encode('utf-8'))


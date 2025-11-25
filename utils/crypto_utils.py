import time
from dataclasses import dataclass
from typing import Optional, Tuple

from Crypto.Cipher import AES, DES, ARC4
from Crypto.Protocol.KDF import scrypt
from Crypto.Random import get_random_bytes


BLOCK_SIZE_AES = 16
BLOCK_SIZE_DES = 8


@dataclass
class CryptoResult:
    ciphertext: bytes
    iv_or_nonce: Optional[bytes]
    salt: bytes
    algorithm: str
    mode: Optional[str]
    encrypt_time_ms: float
    decrypt_time_ms: Optional[float] = None
    plaintext_size: Optional[int] = None
    ciphertext_size: Optional[int] = None


def _pkcs7_pad(data: bytes, block_size: int) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def _pkcs7_unpad(data: bytes, block_size: int) -> bytes:
    if not data:
        raise ValueError("Invalid padded data")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size:
        raise ValueError("Invalid padding")
    if data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Invalid padding")
    return data[:-pad_len]


def decrypt_with_key(
    ciphertext: bytes,
    symmetric_key: bytes,
    algorithm: str,
    mode: Optional[str],
    iv_or_nonce: Optional[bytes]
) -> Tuple[bytes, float]:
    """
    Decrypt data using a pre-derived symmetric key (for consultant access)
    
    Args:
        ciphertext: Encrypted data
        symmetric_key: Already-derived symmetric key
        algorithm: Algorithm used (AES/DES/RC4)
        mode: Mode used (CBC/CFB/OFB/CTR/None)
        iv_or_nonce: IV or nonce used in encryption
        
    Returns:
        Tuple of (plaintext, decrypt_time_ms)
    """
    import time
    
    algorithm_u = algorithm.upper()
    
    if algorithm_u == "AES":
        block_size = BLOCK_SIZE_AES
        cipher = _get_mode_cipher("AES", mode, symmetric_key, iv_or_nonce)
    elif algorithm_u == "DES":
        block_size = BLOCK_SIZE_DES
        cipher = _get_mode_cipher("DES", mode, symmetric_key, iv_or_nonce)
    elif algorithm_u == "RC4":
        block_size = None
        cipher = _get_mode_cipher("RC4", None, symmetric_key, None)
    else:
        raise ValueError("Unsupported algorithm")
    
    start = time.perf_counter()
    decrypted = cipher.decrypt(ciphertext)
    decrypt_ms = (time.perf_counter() - start) * 1000
    
    # Unpad if CBC mode
    if algorithm_u in {"AES", "DES"} and mode and mode.upper() == "CBC":
        decrypted = _pkcs7_unpad(decrypted, block_size)  # type: ignore[arg-type]
    
    return decrypted, decrypt_ms


def _derive_key(passphrase: str, salt: bytes, key_len: int) -> bytes:
    return scrypt(passphrase.encode("utf-8"), salt, key_len, N=2**14, r=8, p=1)


def _get_mode_cipher(algorithm: str, mode: Optional[str], key: bytes, iv_or_nonce: Optional[bytes]):
    algorithm = algorithm.upper()
    if algorithm == "AES":
        if mode is None:
            raise ValueError("Mode required for AES")
        mode_u = mode.upper()
        if mode_u == "CBC":
            return AES.new(key, AES.MODE_CBC, iv=iv_or_nonce)
        if mode_u == "CFB":
            return AES.new(key, AES.MODE_CFB, iv=iv_or_nonce)
        if mode_u == "OFB":
            return AES.new(key, AES.MODE_OFB, iv=iv_or_nonce)
        if mode_u == "CTR":
            return AES.new(key, AES.MODE_CTR, nonce=iv_or_nonce)
        raise ValueError("Unsupported AES mode")
    elif algorithm == "DES":
        if mode is None:
            raise ValueError("Mode required for DES")
        mode_u = mode.upper()
        if mode_u == "CBC":
            return DES.new(key, DES.MODE_CBC, iv=iv_or_nonce)
        if mode_u == "CFB":
            return DES.new(key, DES.MODE_CFB, iv=iv_or_nonce)
        if mode_u == "OFB":
            return DES.new(key, DES.MODE_OFB, iv=iv_or_nonce)
        if mode_u == "CTR":
            return DES.new(key, DES.MODE_CTR, nonce=iv_or_nonce)
        raise ValueError("Unsupported DES mode")
    elif algorithm == "RC4":
        return ARC4.new(key)
    else:
        raise ValueError("Unsupported algorithm")


def encrypt_bytes(plaintext: bytes, passphrase: str, algorithm: str, mode: Optional[str]) -> CryptoResult:
    algorithm_u = algorithm.upper()
    salt = get_random_bytes(16)

    if algorithm_u == "AES":
        key_len = 32
        key = _derive_key(passphrase, salt, key_len)
        block_size = BLOCK_SIZE_AES
        if mode is None:
            raise ValueError("Mode required for AES")
        mode_u = mode.upper()
        if mode_u in {"CBC", "CFB", "OFB"}:
            iv_or_nonce = get_random_bytes(block_size)
        elif mode_u == "CTR":
            iv_or_nonce = get_random_bytes(8)
        else:
            raise ValueError("Unsupported AES mode")
        cipher = _get_mode_cipher("AES", mode_u, key, iv_or_nonce)
        data_to_encrypt = _pkcs7_pad(plaintext, block_size) if mode_u == "CBC" else plaintext
    elif algorithm_u == "DES":
        key_len = 8
        key = _derive_key(passphrase, salt, key_len)
        block_size = BLOCK_SIZE_DES
        if mode is None:
            raise ValueError("Mode required for DES")
        mode_u = mode.upper()
        if mode_u in {"CBC", "CFB", "OFB"}:
            iv_or_nonce = get_random_bytes(block_size)
        elif mode_u == "CTR":
            iv_or_nonce = get_random_bytes(4)
        else:
            raise ValueError("Unsupported DES mode")
        cipher = _get_mode_cipher("DES", mode_u, key, iv_or_nonce)
        data_to_encrypt = _pkcs7_pad(plaintext, block_size) if mode_u == "CBC" else plaintext
    elif algorithm_u == "RC4":
        key_len = 16
        key = _derive_key(passphrase, salt, key_len)
        iv_or_nonce = None
        cipher = _get_mode_cipher("RC4", None, key, None)
        data_to_encrypt = plaintext
        mode_u = None
    else:
        raise ValueError("Unsupported algorithm")

    start = time.perf_counter()
    ciphertext = cipher.encrypt(data_to_encrypt)
    encrypt_ms = (time.perf_counter() - start) * 1000

    return CryptoResult(
        ciphertext=ciphertext,
        iv_or_nonce=iv_or_nonce,
        salt=salt,
        algorithm=algorithm_u,
        mode=mode_u,
        encrypt_time_ms=encrypt_ms,
        plaintext_size=len(plaintext),
        ciphertext_size=len(ciphertext),
    )


def decrypt_bytes(ciphertext: bytes, passphrase: str, algorithm: str, mode: Optional[str], salt: bytes, iv_or_nonce: Optional[bytes]) -> Tuple[bytes, float]:
    algorithm_u = algorithm.upper()

    if algorithm_u == "AES":
        key = _derive_key(passphrase, salt, 32)
        block_size = BLOCK_SIZE_AES
        cipher = _get_mode_cipher("AES", mode, key, iv_or_nonce)
    elif algorithm_u == "DES":
        key = _derive_key(passphrase, salt, 8)
        block_size = BLOCK_SIZE_DES
        cipher = _get_mode_cipher("DES", mode, key, iv_or_nonce)
    elif algorithm_u == "RC4":
        key = _derive_key(passphrase, salt, 16)
        block_size = None
        cipher = _get_mode_cipher("RC4", None, key, None)
    else:
        raise ValueError("Unsupported algorithm")

    start = time.perf_counter()
    decrypted = cipher.decrypt(ciphertext)
    decrypt_ms = (time.perf_counter() - start) * 1000

    if algorithm_u in {"AES", "DES"} and mode and mode.upper() == "CBC":
        decrypted = _pkcs7_unpad(decrypted, block_size)  # type: ignore[arg-type]

    return decrypted, decrypt_ms


def allowed_modes_for_algo(algorithm: str):
    algorithm_u = algorithm.upper()
    if algorithm_u in {"AES", "DES"}:
        return ["CBC", "CFB", "OFB", "CTR"]
    if algorithm_u == "RC4":
        return ["STREAM"]
    return []

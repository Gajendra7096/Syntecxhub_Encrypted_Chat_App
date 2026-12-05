import base64
import os
from pathlib import Path

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes


def create_key() -> bytes:
    return get_random_bytes(32)


def key_to_text(key: bytes) -> str:
    return base64.b64encode(key).decode("ascii")


def save_key(path: str | os.PathLike[str], key: bytes) -> None:
    destination = Path(path)
    destination.write_text(key_to_text(key), encoding="ascii")


def load_key(path: str | os.PathLike[str]) -> bytes:
    text = Path(path).read_text(encoding="ascii").strip()
    try:
        key = base64.b64decode(text, validate=True)
    except Exception as exc:
        raise ValueError("Key file must contain a base64-encoded 32-byte key") from exc
    if len(key) != 32:
        raise ValueError("AES key must be exactly 32 bytes")
    return key


def encrypt_message(key: bytes, plaintext: str, aad: bytes = b"encrypted-chat-v1") -> dict:
    nonce = get_random_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode("utf-8"))
    return {
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "tag": base64.b64encode(tag).decode("ascii"),
    }


def decrypt_message(key: bytes, packet: dict, aad: bytes = b"encrypted-chat-v1") -> str:
    nonce = base64.b64decode(packet["nonce"], validate=True)
    ciphertext = base64.b64decode(packet["ciphertext"], validate=True)
    tag = base64.b64decode(packet["tag"], validate=True)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(aad)
    return cipher.decrypt_and_verify(ciphertext, tag).decode("utf-8")

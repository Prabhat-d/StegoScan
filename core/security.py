import os
import json
import zlib
import hashlib
import hmac
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidTag

MAGIC_STGO = b'STGO'  # Legacy JSON plaintext
MAGIC_PWS1 = b'PWS1'  # Legacy HMAC-SHA256 CTR JSON
MAGIC_PWS2 = b'PWS2'  # AES-256-GCM JSON
MAGIC_STG2 = b'STG2'  # Zlib-compressed binary envelope (plaintext, zero base64 overhead)
MAGIC_PWS3 = b'PWS3'  # Zlib-compressed binary envelope + AES-256-GCM


def derive_key(password: str, salt: bytes, dklen: int = 32) -> bytes:
    """PBKDF2-HMAC-SHA256 with 200k iterations for cryptographic key stretching."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=dklen,
        salt=salt,
        iterations=200000,
    )
    return kdf.derive(password.encode('utf-8'))


def _legacy_keystream_from_key(key: bytes, salt: bytes, length: int) -> bytes:
    """Legacy counter-mode keystream generator for reading older PWS1 images."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        ctr = counter.to_bytes(4, 'big')
        block = hmac.new(key, salt + ctr, hashlib.sha256).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def pack_envelope(payload_type: str, name: str, mime: str, data_bytes: bytes) -> bytes:
    """
    Pack payload metadata and raw bytes into a compact, optionally zlib-compressed envelope.
    Eliminates +33% base64 bloat for binary files and images.
    """
    meta = json.dumps(
        {"type": payload_type, "name": name, "mime": mime},
        separators=(",", ":"),
    ).encode("utf-8")
    raw_body = len(meta).to_bytes(2, "big") + meta + data_bytes
    comp_body = zlib.compress(raw_body, level=6)
    if len(comp_body) < len(raw_body):
        return b"\x01" + comp_body
    return b"\x00" + raw_body


def unpack_envelope(envelope: bytes) -> dict:
    """Unpack compact binary envelope into standard payload dictionary."""
    if len(envelope) < 4:
        raise ValueError("INVALID_PAYLOAD")
    flag = envelope[0]
    body = zlib.decompress(envelope[1:]) if flag == 1 else envelope[1:]
    if len(body) < 2:
        raise ValueError("INVALID_PAYLOAD")
    meta_len = int.from_bytes(body[:2], "big")
    if len(body) < 2 + meta_len:
        raise ValueError("INVALID_PAYLOAD")
    meta = json.loads(body[2:2 + meta_len].decode("utf-8"))
    raw_data = body[2 + meta_len:]
    ptype = meta.get("type", "text")
    out = {
        "type": ptype,
        "name": meta.get("name", "hidden_file"),
        "mime": meta.get("mime", "application/octet-stream"),
    }
    if ptype == "text":
        out["data"] = raw_data.decode("utf-8")
    else:
        out["raw_bytes"] = raw_data
    return out


def encode_binary_payload(payload_type: str, name: str, mime: str, data_bytes: bytes, password: str = "") -> bytes:
    """Encode payload into compact STG2 or AES-256-GCM encrypted PWS3 format."""
    envelope = pack_envelope(payload_type, name, mime, data_bytes)
    if password:
        salt = os.urandom(16)
        nonce = os.urandom(12)
        key = derive_key(password, salt)
        aesgcm = AESGCM(key)
        ciphertext = aesgcm.encrypt(nonce, envelope, MAGIC_PWS3)
        return MAGIC_PWS3 + salt + nonce + ciphertext
    return MAGIC_STG2 + envelope


def encode_payload(payload_obj: dict, password: str = "") -> bytes:
    """Encode a legacy JSON payload dict or raw-bytes payload cleanly."""
    if "raw_bytes" in payload_obj:
        return encode_binary_payload(
            payload_obj.get("type", "file"),
            payload_obj.get("name", "hidden_file"),
            payload_obj.get("mime", "application/octet-stream"),
            payload_obj["raw_bytes"],
            password,
        )
    data_val = payload_obj.get("data", "")
    data_bytes = data_val.encode("utf-8") if isinstance(data_val, str) else bytes(data_val)
    return encode_binary_payload(
        payload_obj.get("type", "text"),
        payload_obj.get("name", "message.txt"),
        payload_obj.get("mime", "text/plain"),
        data_bytes,
        password,
    )


def decode_payload(payload: bytes, password: str = "") -> dict:
    """Decode STG2, PWS3 (AES-GCM), or legacy STGO / PWS1 / PWS2 payloads."""
    if payload.startswith(MAGIC_PWS3):
        if not password:
            raise ValueError('PASSWORD_REQUIRED')
        if len(payload) < 48:
            raise ValueError('PASSWORD_INCORRECT')
        salt = payload[4:20]
        nonce = payload[20:32]
        ciphertext = payload[32:]
        key = derive_key(password, salt)
        try:
            envelope = AESGCM(key).decrypt(nonce, ciphertext, MAGIC_PWS3)
            return unpack_envelope(envelope)
        except InvalidTag:
            raise ValueError('PASSWORD_INCORRECT')
        except Exception:
            raise ValueError('INVALID_PAYLOAD')

    if payload.startswith(MAGIC_STG2):
        try:
            return unpack_envelope(payload[4:])
        except Exception:
            raise ValueError('INVALID_PAYLOAD')

    if payload.startswith(MAGIC_PWS2):
        if not password:
            raise ValueError('PASSWORD_REQUIRED')
        if len(payload) < 48:
            raise ValueError('PASSWORD_INCORRECT')
        salt = payload[4:20]
        nonce = payload[20:32]
        ciphertext = payload[32:]
        key = derive_key(password, salt)
        try:
            raw = AESGCM(key).decrypt(nonce, ciphertext, MAGIC_PWS2)
        except InvalidTag:
            raise ValueError('PASSWORD_INCORRECT')

    elif payload.startswith(MAGIC_PWS1):
        if not password:
            raise ValueError('PASSWORD_REQUIRED')
        if len(payload) < 4 + 16 + 32:
            raise ValueError('PASSWORD_INCORRECT')
        salt = payload[4:20]
        ciphertext = payload[20:]
        key = derive_key(password, salt)
        ks = _legacy_keystream_from_key(key, salt, len(ciphertext))
        plain = bytes(c ^ ks[i] for i, c in enumerate(ciphertext))
        mac = plain[:32]
        raw = plain[32:]
        verify = hmac.new(key, raw, hashlib.sha256).digest()
        if not hmac.compare_digest(mac, verify):
            raise ValueError('PASSWORD_INCORRECT')

    elif payload.startswith(MAGIC_STGO):
        raw = payload[4:]
    else:
        raw = payload

    try:
        return json.loads(raw.decode("utf-8"))
    except Exception:
        raise ValueError("INVALID_PAYLOAD")

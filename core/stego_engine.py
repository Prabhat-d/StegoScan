import io
import math
import base64
import numpy as np
from PIL import Image
from flask import jsonify


def img_to_base64(img: Image.Image, fmt: str = 'PNG') -> str:
    """Serialize PIL Image into base64 string for JSON API responses."""
    buf = io.BytesIO()
    img.save(buf, format=fmt)
    return base64.b64encode(buf.getvalue()).decode()


def bytes_to_bit_array(payload: bytes) -> np.ndarray:
    """Convert raw payload bytes into a 32-bit length-prefixed uint8 bit array."""
    payload_bits = np.unpackbits(np.frombuffer(payload, dtype=np.uint8))
    bit_len = len(payload_bits)
    len_bytes = bit_len.to_bytes(4, "big")
    len_bits = np.unpackbits(np.frombuffer(len_bytes, dtype=np.uint8))
    return np.concatenate([len_bits, payload_bits])


def embed_lsb_bits(flat: np.ndarray, bits_vec: np.ndarray, bpc: int = 1) -> np.ndarray:
    """
    Embed `bits_vec` (length divisible by `bpc`) sequentially using `bpc` LSBs per channel (1, 2, or 4).
    """
    n_elems = len(bits_vec) // bpc
    if bpc == 1:
        flat[:n_elems] = (flat[:n_elems] & 0xFE) | bits_vec
    else:
        grouped = bits_vec.reshape(n_elems, bpc)
        weights = (1 << np.arange(bpc - 1, -1, -1, dtype=np.uint8))
        vals = (grouped * weights).sum(axis=1, dtype=np.uint8)
        clear_mask = 0xFF ^ ((1 << bpc) - 1)
        flat[:n_elems] = (flat[:n_elems] & clear_mask) | vals
    return flat


def extract_lsb_bytes(flat: np.ndarray, start_elem: int, num_bits: int, bpc: int = 1) -> bytes:
    """Extract `num_bits` sequentially starting at `start_elem` with `bpc` bits per channel."""
    n_elems = num_bits // bpc
    vals = flat[start_elem:start_elem + n_elems] & ((1 << bpc) - 1)
    if bpc == 1:
        return np.packbits(vals).tobytes()
    shifts = np.arange(bpc - 1, -1, -1, dtype=np.uint8)
    bits = ((vals[:, None] >> shifts) & 1).ravel()
    return np.packbits(bits).tobytes()


def build_text_payload(message: str) -> dict:
    return {
        "type": "text",
        "name": "message.txt",
        "mime": "text/plain",
        "raw_bytes": message.encode("utf-8"),
    }


def build_file_payload(file_storage) -> dict:
    file_bytes = file_storage.read()
    return {
        "type": "file",
        "name": file_storage.filename or "hidden_file",
        "mime": file_storage.mimetype or "application/octet-stream",
        "raw_bytes": file_bytes,
    }


def build_image_payload(file_storage) -> dict:
    file_bytes = file_storage.read()
    return {
        "type": "image",
        "name": file_storage.filename or "hidden_image.png",
        "mime": file_storage.mimetype or "image/png",
        "raw_bytes": file_bytes,
    }


def optimize_cover_image(img: Image.Image, total_bits_needed: int):
    """
    Scale down huge cover images only when downscaled 1-bit capacity still comfortably
    exceeds `total_bits_needed`. Never shrinks an image below required payload capacity.
    """
    original_size = img.size
    width, height = img.size
    payload_mb = total_bits_needed / 8 / (1024 * 1024)

    if payload_mb < 0.5:
        max_size = 1800
    elif payload_mb < 2.0:
        max_size = 2500
    else:
        max_size = max(width, height)

    if max(width, height) > max_size:
        # Compute candidate downscaled dimensions before deciding
        scale = max_size / max(width, height)
        cand_w = max(1, int(round(width * scale)))
        cand_h = max(1, int(round(height * scale)))
        cand_1bit_capacity = cand_w * cand_h * 3
        if cand_1bit_capacity >= total_bits_needed * 1.15:
            optimized_img = img.copy()
            optimized_img.thumbnail((max_size, max_size), Image.LANCZOS)
            return optimized_img, True, original_size, False

    return img.copy(), False, original_size, True


def payload_to_response(message: dict):
    """Format decoded payload dictionary into API response format."""
    ptype = message.get("type", "text")
    if ptype == "text":
        return jsonify({
            "found": True,
            "payload_type": "text",
            "message": message.get("data", ""),
        })

    filename = message.get("name", "download.bin")
    mime = message.get("mime", "application/octet-stream")

    if "raw_bytes" in message:
        file_bytes = message["raw_bytes"]
    else:
        data_b64 = message.get("data", "")
        if not data_b64:
            return jsonify({"found": False, "error": "EMPTY_PAYLOAD"}), 400
        file_bytes = base64.b64decode(data_b64)

    if not file_bytes:
        return jsonify({"found": False, "error": "EMPTY_PAYLOAD"}), 400

    return {
        "found": True,
        "payload_type": ptype,
        "filename": filename,
        "mime": mime,
        "file_bytes": file_bytes,
    }

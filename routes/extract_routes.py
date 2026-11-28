import os
import gc
import io
import numpy as np
from flask import Blueprint, request, jsonify, send_file
from PIL import Image, ImageOps
from core.security import decode_payload, MAGIC_STGO, MAGIC_PWS1, MAGIC_PWS2, MAGIC_STG2, MAGIC_PWS3
from core.stego_engine import payload_to_response, extract_lsb_bytes

ALLOWED_LOSSLESS_FORMATS = {'png', 'bmp', 'tiff', 'tif', 'webp'}
LOSSY_FORMATS = {'jpg', 'jpeg'}
MAX_UPLOAD_MB = int(os.environ.get("MAX_UPLOAD_MB", 100))
MAX_FILE_SIZE_BYTES = MAX_UPLOAD_MB * 1024 * 1024

KNOWN_MAGICS = (MAGIC_STG2, MAGIC_PWS3, MAGIC_STGO, MAGIC_PWS1, MAGIC_PWS2)

extract_bp = Blueprint('extract_bp', __name__)


def _attempt_decode_bpc(flat: np.ndarray, total_pixels: int, password: str, bpc: int):
    """Attempt to read length header and decode payload at `bpc` bits per channel."""
    head_elems = 32 // bpc
    magic_elems = 32 // bpc
    if total_pixels < head_elems + magic_elems:
        return None, None

    len_bytes = extract_lsb_bytes(flat, 0, 32, bpc)
    payload_length = int.from_bytes(len_bytes, "big")
    max_bits = (total_pixels - head_elems) * bpc
    if payload_length < 32 or payload_length > max_bits or payload_length % 8 != 0:
        return None, None

    magic = extract_lsb_bytes(flat, head_elems, 32, bpc)
    # For multi-bit depths (2/4-bit) require known magic header to prevent noise false matches
    if bpc > 1 and magic not in KNOWN_MAGICS:
        return None, None
    if bpc == 1 and magic not in KNOWN_MAGICS and not magic.startswith(b'{'):
        return None, None

    payload_bytes = extract_lsb_bytes(flat, head_elems, payload_length, bpc)
    if not payload_bytes:
        return None, None

    try:
        message = decode_payload(payload_bytes, password)
        if isinstance(message, dict):
            return message, None
        return None, None
    except ValueError as exc:
        code = str(exc)
        if code in ('PASSWORD_REQUIRED', 'PASSWORD_INCORRECT'):
            return None, code
        return None, None


@extract_bp.route('/extract', methods=['POST'])
def extract():
    try:
        file = request.files['image']
        password = request.form.get('password', '').strip()

        file.seek(0, 2)
        size_bytes = file.tell()
        file.seek(0)
        if size_bytes > MAX_FILE_SIZE_BYTES:
            size_mb = round(size_bytes / (1024 * 1024), 1)
            return jsonify({'error': f'Image size ({size_mb} MB) exceeds the {MAX_UPLOAD_MB} MB limit. Please upload a smaller image.'}), 400

        filename = file.filename or ''
        ext = filename.rsplit('.', 1)[-1].lower() if '.' in filename else ''
        if ext in LOSSY_FORMATS:
            return jsonify({'error': f'Lossy format ({ext.upper()}) destroys LSB bits. Please upload a lossless PNG or BMP stego image.'}), 400
        if ext not in ALLOWED_LOSSLESS_FORMATS:
            friendly = ext.upper() if ext else 'Unknown'
            return jsonify({'error': f'Unsupported file format: {friendly}. Please upload a PNG or BMP image.'}), 400

        try:
            img = Image.open(file)
            img.verify()
            file.seek(0)
            img = Image.open(file)
        except Exception:
            return jsonify({'error': 'Could not read the image. The file may be corrupt or not a valid image.'}), 400

        img = ImageOps.exif_transpose(img)
        img = img.convert("RGB")
        arr = np.array(img)
        flat = arr.flatten()
        total_pixels = flat.size

        if total_pixels < 64:
            return jsonify({'message': '', 'found': False, 'password_required': False})

        message, err_code = None, None
        for bpc in (1, 2, 4):
            message, err_code = _attempt_decode_bpc(flat, total_pixels, password, bpc)
            if message is not None or err_code is not None:
                break

        if err_code == 'PASSWORD_REQUIRED':
            return jsonify({'message': '', 'found': False, 'password_required': True})
        if err_code == 'PASSWORD_INCORRECT':
            return jsonify({'message': '', 'found': False, 'password_required': False, 'password_incorrect': True})
        if message is None:
            return jsonify({'message': '', 'found': False, 'password_required': False})

        result = payload_to_response(message)
        if isinstance(result, tuple):
            return result

        # Stream binary attachment directly to browser if payload is file or image
        if isinstance(result, dict) and result.get("payload_type") in ("file", "image"):
            bio = io.BytesIO(result["file_bytes"])
            bio.seek(0)
            return send_file(
                bio,
                as_attachment=True,
                download_name=result["filename"],
                mimetype=result["mime"]
            )

        return result
    except Exception as e:
        return jsonify({'error': str(e)}), 500
    finally:
        gc.collect()

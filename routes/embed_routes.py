import os
import gc
import numpy as np
from flask import Blueprint, request, jsonify
from PIL import Image, ImageOps
from core.security import encode_payload
from core.stego_engine import (
    build_text_payload, build_file_payload, build_image_payload,
    optimize_cover_image, img_to_base64, bytes_to_bit_array, embed_lsb_bits
)

ALLOWED_FORMATS = {'png', 'jpg', 'jpeg', 'webp', 'bmp', 'tiff', 'tif'}
MAX_UPLOAD_MB = int(os.environ.get("MAX_UPLOAD_MB", 100))
MAX_FILE_SIZE_BYTES = MAX_UPLOAD_MB * 1024 * 1024

embed_bp = Blueprint('embed_bp', __name__)


@embed_bp.route('/embed', methods=['POST'])
def embed():
    try:
        file = request.files['image']

        filename = file.filename or ''
        ext = filename.rsplit('.', 1)[-1].lower() if '.' in filename else ''
        if ext not in ALLOWED_FORMATS:
            friendly = ext.upper() if ext else 'Unknown'
            return jsonify({'error': f'Unsupported file format: {friendly}. Please upload a PNG, JPG, WEBP, or BMP image.'}), 400

        file.seek(0, 2)
        size_bytes = file.tell()
        file.seek(0)
        original_file_mb = size_bytes / (1024 * 1024)
        if size_bytes > MAX_FILE_SIZE_BYTES:
            return jsonify({'error': f'Cover image size ({original_file_mb:.1f} MB) exceeds the {MAX_UPLOAD_MB} MB limit. Please upload a smaller image.'}), 400

        message = request.form.get('message', '')
        password = request.form.get('password', '').strip()
        payload_type = request.form.get('payload_type', 'text').strip().lower()

        try:
            img = Image.open(file)
            img.verify()
            file.seek(0)
            img = Image.open(file)
        except Exception:
            return jsonify({'error': 'Could not read the image. The file may be corrupt or not a valid image.'}), 400

        img = ImageOps.exif_transpose(img)

        if payload_type == "text":
            payload_obj = build_text_payload(message)
        elif payload_type == "file":
            hidden_file = request.files.get('hidden_file')
            if not hidden_file:
                return jsonify({'error': 'hidden_file is required for file payload'}), 400
            payload_obj = build_file_payload(hidden_file)
        elif payload_type == "image":
            hidden_image = request.files.get('hidden_image')
            if not hidden_image:
                return jsonify({'error': 'hidden_image is required for image payload'}), 400
            payload_obj = build_image_payload(hidden_image)
        else:
            return jsonify({'error': 'Invalid payload_type. Use text, file, or image.'}), 400

        payload = encode_payload(payload_obj, password)
        bits_vec = bytes_to_bit_array(payload)
        total_bits_needed = len(bits_vec)

        img, optimized, original_size, preserved = optimize_cover_image(img, total_bits_needed)

        # Standardize color space to RGB to ensure bitplane alignment across platforms
        img = img.convert("RGB")
        arr = np.array(img)

        # Select minimum LSB bit depth (1-bit invisible, 2-bit extended, 4-bit max capacity)
        selected_bpc = None
        for bpc in (1, 2, 4):
            if total_bits_needed <= arr.size * bpc:
                selected_bpc = bpc
                break

        if selected_bpc is None:
            max_1bit_mb = (arr.size / 8) / (1024 * 1024)
            max_4bit_mb = (arr.size * 4 / 8) / (1024 * 1024)
            required_mb = (total_bits_needed / 8) / (1024 * 1024)
            return jsonify({
                "error": (
                    f"Compressed hidden data requires {required_mb:.2f} MB, exceeding even 4-bit max LSB capacity. "
                    f"This cover image holds up to {max_1bit_mb:.2f} MB (1-bit invisible) or {max_4bit_mb:.2f} MB (4-bit max). "
                    f"Please use a higher-resolution cover image or a smaller file."
                )
            }), 400

        flat = arr.flatten().copy()
        embed_lsb_bits(flat, bits_vec, bpc=selected_bpc)

        stego_arr = flat.reshape(arr.shape)
        stego_img = Image.fromarray(stego_arr.astype(np.uint8))
        stego_b64 = img_to_base64(stego_img)

        return jsonify({
            'stego': stego_b64,
            'bits_used': total_bits_needed,
            'capacity': int(arr.size * selected_bpc),
            'capacity_1bit': int(arr.size),
            'bit_depth': selected_bpc,
            'optimized': optimized,
            'original_file_mb': round(original_file_mb, 2),
            'new_mb': round((img.size[0] * img.size[1] * 3) / (1024 * 1024), 2),
            'original_size': original_size,
            'new_size': img.size,
            'preserved': preserved,
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500
    finally:
        gc.collect()

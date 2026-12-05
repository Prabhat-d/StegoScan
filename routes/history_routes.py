import re
from bson import ObjectId
from flask import Blueprint, request, jsonify
from pymongo import DESCENDING

from core.db import get_db, utc_now, serialize_history_item
from core.storage import (
    MAX_CLOUD_FILE_BYTES,
    is_storage_configured,
    sanitize_filename,
    verify_user_owns_path,
    create_signed_upload_url,
    create_signed_download_url,
    delete_storage_object,
)
from routes.auth_routes import get_current_user

history_bp = Blueprint("history_bp", __name__)

VALID_ACTIONS = {"embed", "extract", "detect"}


def _sanitize_details(action: str, raw: dict) -> dict:
    """Keep structured forensic/stego metadata clean while stripping any secret passwords."""
    if not isinstance(raw, dict):
        return {}
    safe = {}
    allowed_keys = {
        "embed": {
            "payload_type", "secret_name", "bit_depth", "bits_used",
            "capacity", "capacity_pct", "password_protected",
        },
        "extract": {
            "found", "payload_type", "recovered_name", "password_protected",
            "message_length", "message_excerpt",
        },
        "detect": {
            "score", "status", "est_payload_ratio", "rs_payload_ratio",
            "spa_payload_ratio", "ws_payload_ratio", "flat_anomaly_ratio",
            "signature_detected", "sig_type", "sequential_detected", "reasons",
        },
    }[action]

    for k in allowed_keys:
        if k in raw:
            val = raw[k]
            if k == "reasons" and isinstance(val, list):
                safe[k] = [str(x)[:280] for x in val[:10]]
            elif k == "message_excerpt" and isinstance(val, str):
                safe[k] = val[:160]
            elif isinstance(val, (str, int, float, bool)) or val is None:
                safe[k] = val[:180] if isinstance(val, str) else val
    return safe


@history_bp.route("/api/history/prepare-upload", methods=["POST"])
def prepare_upload():
    user = get_current_user()
    if not user:
        return jsonify({"error": "Authentication required."}), 401

    if not is_storage_configured():
        return jsonify({
            "upload_needed": False,
            "reason": "Cloud storage not configured; saving preview thumbnail + metadata.",
        }), 200

    data = request.get_json(silent=True) or {}
    filename = sanitize_filename(data.get("filename") or "image.png")
    try:
        byte_size = int(data.get("byte_size") or 0)
    except (TypeError, ValueError):
        byte_size = 0

    if byte_size > MAX_CLOUD_FILE_BYTES:
        mb = round(byte_size / (1024 * 1024), 1)
        return jsonify({
            "upload_needed": False,
            "reason": f"Image ({mb} MB) exceeds the 48 MB cloud file cap; saved thumbnail + full metadata instead.",
        }), 200

    try:
        info = create_signed_upload_url(str(user["_id"]), filename)
        return jsonify({"upload_needed": True, **info}), 200
    except Exception as exc:
        return jsonify({
            "upload_needed": False,
            "reason": f"Cloud upload URL unavailable ({exc}); saved thumbnail + metadata.",
        }), 200


@history_bp.route("/api/history", methods=["POST"])
def create_history():
    user = get_current_user()
    if not user:
        return jsonify({"error": "Authentication required."}), 401

    user_id = str(user["_id"])
    data = request.get_json(silent=True) or {}
    action = (data.get("action") or "").strip().lower()
    if action not in VALID_ACTIONS:
        return jsonify({"error": "Invalid action type."}), 400

    storage_path = (data.get("storage_path") or "").strip()
    if storage_path and not verify_user_owns_path(user_id, storage_path):
        return jsonify({"error": "Invalid storage path ownership."}), 403

    preview = (data.get("preview_data_url") or "").strip()
    if preview and (not preview.startswith("data:image/") or len(preview) > 220_000):
        preview = ""

    def _safe_int(v):
        try:
            return max(0, int(v))
        except (TypeError, ValueError):
            return 0

    doc = {
        "user_id": user_id,
        "action": action,
        "filename": sanitize_filename(data.get("filename") or "image.png", "image.png"),
        "output_filename": sanitize_filename(data.get("output_filename") or "", "") if data.get("output_filename") else "",
        "width": _safe_int(data.get("width")),
        "height": _safe_int(data.get("height")),
        "file_size_bytes": _safe_int(data.get("file_size_bytes")),
        "storage_path": storage_path,
        "storage_note": str(data.get("storage_note") or "")[:180],
        "preview_data_url": preview,
        "details": _sanitize_details(action, data.get("details") or {}),
        "created_at": utc_now(),
    }

    try:
        db = get_db()
        res = db.history.insert_one(doc)
        doc["_id"] = res.inserted_id
        return jsonify({"ok": True, "item": serialize_history_item(doc)}), 201
    except Exception as exc:
        return jsonify({"error": f"Could not save history: {exc}"}), 500


@history_bp.route("/api/history", methods=["GET"])
def list_history():
    user = get_current_user()
    if not user:
        return jsonify({"error": "Authentication required."}), 401

    user_id = str(user["_id"])
    action = (request.args.get("action") or "all").strip().lower()
    q_text = (request.args.get("q") or "").strip()

    try:
        limit = min(max(1, int(request.args.get("limit", 50))), 100)
        offset = max(0, int(request.args.get("offset", 0)))
    except ValueError:
        limit, offset = 50, 0

    query = {"user_id": user_id}
    if action in VALID_ACTIONS:
        query["action"] = action
    if q_text:
        safe_q = re.escape(q_text[:80])
        query["$or"] = [
            {"filename": {"$regex": safe_q, "$options": "i"}},
            {"output_filename": {"$regex": safe_q, "$options": "i"}},
        ]

    try:
        db = get_db()
        cursor = db.history.find(query).sort("created_at", DESCENDING).skip(offset).limit(limit)
        items = [serialize_history_item(doc) for doc in cursor]

        # Per-user lifetime counts and storage footprint via single aggregation pipeline
        pipeline = [
            {"$match": {"user_id": user_id}},
            {
                "$group": {
                    "_id": "$action",
                    "count": {"$sum": 1},
                    "bytes": {
                        "$sum": {
                            "$cond": [{"$ne": ["$storage_path", ""]}, "$file_size_bytes", 0]
                        }
                    },
                }
            },
        ]
        counts = {"all": 0, "embed": 0, "extract": 0, "detect": 0}
        cloud_bytes = 0
        for row in db.history.aggregate(pipeline):
            act = row.get("_id")
            cnt = int(row.get("count", 0))
            if act in VALID_ACTIONS:
                counts[act] = cnt
                counts["all"] += cnt
            cloud_bytes += int(row.get("bytes", 0))

        return jsonify({
            "ok": True,
            "items": items,
            "counts": counts,
            "cloud_bytes_used": cloud_bytes,
        }), 200
    except Exception as exc:
        return jsonify({"error": f"Could not load history: {exc}"}), 500


@history_bp.route("/api/history/<item_id>/download", methods=["GET"])
def download_history_file(item_id):
    user = get_current_user()
    if not user:
        return jsonify({"error": "Authentication required."}), 401

    user_id = str(user["_id"])
    try:
        oid = ObjectId(item_id)
    except Exception:
        return jsonify({"error": "Invalid history item ID."}), 400

    db = get_db()
    doc = db.history.find_one({"_id": oid, "user_id": user_id})
    if not doc:
        return jsonify({"error": "History item not found."}), 404

    storage_path = doc.get("storage_path") or ""
    if not storage_path or not verify_user_owns_path(user_id, storage_path):
        return jsonify({"error": "Original file was not stored in cloud storage for this entry."}), 404

    dl_name = doc.get("output_filename") or doc.get("filename") or "stegoscan_image.png"
    signed_url = create_signed_download_url(storage_path, expires_in=300, download_name=dl_name)
    raw_url = create_signed_download_url(storage_path, expires_in=300, download_name=None)
    if not signed_url:
        return jsonify({"error": "Failed to generate secure download link from cloud storage."}), 502

    return jsonify({
        "ok": True,
        "download_url": signed_url,
        "fetch_url": raw_url or signed_url,
        "filename": dl_name,
    }), 200


@history_bp.route("/api/history/<item_id>", methods=["DELETE"])
def delete_history_item(item_id):
    user = get_current_user()
    if not user:
        return jsonify({"error": "Authentication required."}), 401

    user_id = str(user["_id"])
    try:
        oid = ObjectId(item_id)
    except Exception:
        return jsonify({"error": "Invalid history item ID."}), 400

    db = get_db()
    doc = db.history.find_one({"_id": oid, "user_id": user_id})
    if not doc:
        return jsonify({"error": "History item not found."}), 404

    storage_path = doc.get("storage_path") or ""
    if storage_path and verify_user_owns_path(user_id, storage_path):
        delete_storage_object(storage_path)

    db.history.delete_one({"_id": oid, "user_id": user_id})
    return jsonify({"ok": True, "deleted": True}), 200

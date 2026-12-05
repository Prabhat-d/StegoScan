import re
from bson import ObjectId
from flask import Blueprint, request, jsonify
from pymongo import DESCENDING

from core.db import (
    get_db,
    is_user_admin,
    is_root_admin_email,
    serialize_user,
    serialize_history_item,
)
from core.mailer import is_smtp_configured
from core.storage import (
    is_storage_configured,
    create_signed_download_url,
    delete_storage_object,
)
from routes.auth_routes import get_current_user, _google_config

admin_bp = Blueprint("admin_bp", __name__)

VALID_ACTIONS = {"embed", "extract", "detect"}


def _require_admin():
    user = get_current_user()
    if not user:
        return None, (jsonify({"error": "Authentication required."}), 401)
    if not is_user_admin(user):
        return None, (jsonify({"error": "Admin privileges required."}), 403)
    return user, None


@admin_bp.route("/api/admin/overview", methods=["GET"])
def admin_overview():
    _, err = _require_admin()
    if err:
        return err

    try:
        db = get_db()
        total_users = db.users.count_documents({})
        suspended_users = db.users.count_documents({"suspended": True})
        google_users = db.users.count_documents({"auth_provider": {"$in": ["google", "both"]}})
        pending_otps = db.pending_signups.count_documents({})
        active_sessions = db.user_sessions.count_documents({})

        # Admin counts across DB users + env root emails
        admin_count = 0
        for u in db.users.find({}, {"email": 1, "role": 1, "suspended": 1}):
            if is_user_admin(u):
                admin_count += 1

        # Global history & cloud storage totals
        counts = {"all": 0, "embed": 0, "extract": 0, "detect": 0}
        cloud_bytes_used = 0
        cloud_file_count = 0
        pipeline = [
            {
                "$group": {
                    "_id": "$action",
                    "count": {"$sum": 1},
                    "bytes": {
                        "$sum": {
                            "$cond": [{"$ne": ["$storage_path", ""]}, "$file_size_bytes", 0]
                        }
                    },
                    "files": {
                        "$sum": {
                            "$cond": [{"$ne": ["$storage_path", ""]}, 1, 0]
                        }
                    },
                }
            }
        ]
        for row in db.history.aggregate(pipeline):
            act = row.get("_id")
            cnt = int(row.get("count", 0))
            if act in VALID_ACTIONS:
                counts[act] = cnt
                counts["all"] += cnt
            cloud_bytes_used += int(row.get("bytes", 0))
            cloud_file_count += int(row.get("files", 0))

        _, _, google_ok = _google_config()
        return jsonify({
            "ok": True,
            "stats": {
                "total_users": total_users,
                "admin_count": admin_count,
                "suspended_users": suspended_users,
                "google_users": google_users,
                "pending_otps": pending_otps,
                "active_sessions": active_sessions,
                "history_counts": counts,
                "cloud_bytes_used": cloud_bytes_used,
                "cloud_file_count": cloud_file_count,
            },
            "services": {
                "mongodb": True,
                "supabase_storage": is_storage_configured(),
                "google_oauth": google_ok,
                "smtp_otp": is_smtp_configured(),
            },
        }), 200
    except Exception as exc:
        return jsonify({"error": f"Failed to load admin overview: {exc}"}), 500


@admin_bp.route("/api/admin/users", methods=["GET"])
def admin_list_users():
    _, err = _require_admin()
    if err:
        return err

    q_text = (request.args.get("q") or "").strip()
    role_filter = (request.args.get("role") or "all").strip().lower()
    try:
        limit = min(max(1, int(request.args.get("limit", 100))), 200)
    except ValueError:
        limit = 100

    query = {}
    if q_text:
        safe_q = re.escape(q_text[:80])
        query["$or"] = [
            {"email": {"$regex": safe_q, "$options": "i"}},
            {"name": {"$regex": safe_q, "$options": "i"}},
        ]

    try:
        db = get_db()
        users_raw = list(db.users.find(query).sort("created_at", DESCENDING).limit(limit))
        uids = [str(u["_id"]) for u in users_raw]

        # Per-user history & cloud storage counts + active session counts in two fast aggregations
        hist_stats = {}
        if uids:
            for row in db.history.aggregate([
                {"$match": {"user_id": {"$in": uids}}},
                {"$group": {
                    "_id": "$user_id",
                    "count": {"$sum": 1},
                    "embed_count": {"$sum": {"$cond": [{"$eq": ["$action", "embed"]}, 1, 0]}},
                    "bytes": {"$sum": {"$cond": [{"$ne": ["$storage_path", ""]}, "$file_size_bytes", 0]}},
                }},
            ]):
                hist_stats[row["_id"]] = row

        sess_counts = {}
        if uids:
            for row in db.user_sessions.aggregate([
                {"$match": {"user_id": {"$in": uids}}},
                {"$group": {"_id": "$user_id", "count": {"$sum": 1}}},
            ]):
                sess_counts[row["_id"]] = int(row.get("count", 0))

        out = []
        for u in users_raw:
            ser = serialize_user(u)
            if role_filter == "admin" and not ser["is_admin"]:
                continue
            if role_filter == "suspended" and not ser["suspended"]:
                continue
            if role_filter == "user" and (ser["is_admin"] or ser["suspended"]):
                continue
            hs = hist_stats.get(ser["id"], {})
            ser["history_count"] = int(hs.get("count", 0))
            ser["embed_count"] = int(hs.get("embed_count", 0))
            ser["cloud_bytes_used"] = int(hs.get("bytes", 0))
            ser["active_sessions"] = sess_counts.get(ser["id"], 0)
            out.append(ser)

        return jsonify({"ok": True, "users": out}), 200
    except Exception as exc:
        return jsonify({"error": f"Could not load users: {exc}"}), 500


@admin_bp.route("/api/admin/users/<uid>/role", methods=["PATCH"])
def admin_update_user_role(uid):
    admin_user, err = _require_admin()
    if err:
        return err

    try:
        oid = ObjectId(uid)
    except Exception:
        return jsonify({"error": "Invalid user ID."}), 400

    data = request.get_json(silent=True) or {}
    new_role = (data.get("role") or "").strip().lower()
    if new_role not in ("admin", "user"):
        return jsonify({"error": "Role must be 'admin' or 'user'."}), 400

    db = get_db()
    target = db.users.find_one({"_id": oid})
    if not target:
        return jsonify({"error": "User not found."}), 404

    if str(admin_user["_id"]) == uid and new_role != "admin":
        return jsonify({"error": "You cannot demote your own current admin account."}), 400
    if is_root_admin_email(target.get("email", "")) and new_role != "admin":
        return jsonify({"error": "Root admin accounts configured via ADMIN_EMAILS cannot be demoted."}), 400

    db.users.update_one({"_id": oid}, {"$set": {"role": new_role}})
    updated = db.users.find_one({"_id": oid})
    return jsonify({"ok": True, "user": serialize_user(updated)}), 200


@admin_bp.route("/api/admin/users/<uid>/status", methods=["PATCH"])
def admin_update_user_status(uid):
    admin_user, err = _require_admin()
    if err:
        return err

    try:
        oid = ObjectId(uid)
    except Exception:
        return jsonify({"error": "Invalid user ID."}), 400

    data = request.get_json(silent=True) or {}
    if "suspended" not in data:
        return jsonify({"error": "Missing 'suspended' boolean."}), 400
    suspend_flag = bool(data.get("suspended"))

    db = get_db()
    target = db.users.find_one({"_id": oid})
    if not target:
        return jsonify({"error": "User not found."}), 404

    if str(admin_user["_id"]) == uid and suspend_flag:
        return jsonify({"error": "You cannot suspend your own account."}), 400
    if is_root_admin_email(target.get("email", "")) and suspend_flag:
        return jsonify({"error": "Root admin accounts cannot be suspended."}), 400

    db.users.update_one({"_id": oid}, {"$set": {"suspended": suspend_flag}})
    if suspend_flag:
        db.user_sessions.delete_many({"user_id": uid})

    updated = db.users.find_one({"_id": oid})
    return jsonify({"ok": True, "user": serialize_user(updated)}), 200


@admin_bp.route("/api/admin/users/<uid>/revoke-sessions", methods=["POST"])
def admin_revoke_user_sessions(uid):
    admin_user, err = _require_admin()
    if err:
        return err

    try:
        oid = ObjectId(uid)
    except Exception:
        return jsonify({"error": "Invalid user ID."}), 400

    if str(admin_user["_id"]) == uid:
        return jsonify({"error": "Use normal Logout to sign out your own current tab."}), 400

    db = get_db()
    res = db.user_sessions.delete_many({"user_id": uid})
    return jsonify({"ok": True, "revoked_count": int(res.deleted_count)}), 200


@admin_bp.route("/api/admin/users/<uid>", methods=["DELETE"])
def admin_delete_user(uid):
    admin_user, err = _require_admin()
    if err:
        return err

    try:
        oid = ObjectId(uid)
    except Exception:
        return jsonify({"error": "Invalid user ID."}), 400

    db = get_db()
    target = db.users.find_one({"_id": oid})
    if not target:
        return jsonify({"error": "User not found."}), 404

    if str(admin_user["_id"]) == uid:
        return jsonify({"error": "You cannot delete your own active admin account."}), 400
    if is_root_admin_email(target.get("email", "")):
        return jsonify({"error": "Root admin accounts configured via ADMIN_EMAILS cannot be deleted."}), 400

    # Delete all Supabase objects belonging to this user first
    deleted_files = 0
    for item in db.history.find({"user_id": uid}, {"storage_path": 1}):
        sp = item.get("storage_path") or ""
        if sp:
            delete_storage_object(sp)
            deleted_files += 1

    hist_res = db.history.delete_many({"user_id": uid})
    sess_res = db.user_sessions.delete_many({"user_id": uid})
    db.auth_handoffs.delete_many({"user_id": uid})
    db.pending_signups.delete_many({"email": target.get("email", "")})
    db.users.delete_one({"_id": oid})

    return jsonify({
        "ok": True,
        "deleted": True,
        "deleted_history": int(hist_res.deleted_count),
        "deleted_cloud_files": deleted_files,
        "revoked_sessions": int(sess_res.deleted_count),
    }), 200


@admin_bp.route("/api/admin/history", methods=["GET"])
def admin_list_history():
    _, err = _require_admin()
    if err:
        return err

    action = (request.args.get("action") or "all").strip().lower()
    user_id_filter = (request.args.get("user_id") or "").strip()
    q_text = (request.args.get("q") or "").strip()
    try:
        limit = min(max(1, int(request.args.get("limit", 60))), 120)
        offset = max(0, int(request.args.get("offset", 0)))
    except ValueError:
        limit, offset = 60, 0

    db = get_db()
    query = {}
    if action in VALID_ACTIONS:
        query["action"] = action
    if user_id_filter:
        query["user_id"] = user_id_filter
    if q_text:
        safe_q = re.escape(q_text[:80])
        matched_uids = [
            str(u["_id"])
            for u in db.users.find(
                {"$or": [{"email": {"$regex": safe_q, "$options": "i"}}, {"name": {"$regex": safe_q, "$options": "i"}}]},
                {"_id": 1},
            )
        ]
        or_clauses = [
            {"filename": {"$regex": safe_q, "$options": "i"}},
            {"output_filename": {"$regex": safe_q, "$options": "i"}},
        ]
        if matched_uids:
            or_clauses.append({"user_id": {"$in": matched_uids}})
        query["$or"] = or_clauses

    try:
        docs = list(db.history.find(query).sort("created_at", DESCENDING).skip(offset).limit(limit))
        uid_oids = []
        for d in docs:
            try:
                uid_oids.append(ObjectId(d.get("user_id", "")))
            except Exception:
                pass
        owner_map = {}
        if uid_oids:
            for u in db.users.find({"_id": {"$in": list(set(uid_oids))}}, {"name": 1, "email": 1}):
                owner_map[str(u["_id"])] = u

        items = [serialize_history_item(d, owner_map.get(d.get("user_id", ""))) for d in docs]
        return jsonify({"ok": True, "items": items}), 200
    except Exception as exc:
        return jsonify({"error": f"Failed to load global history: {exc}"}), 500


@admin_bp.route("/api/admin/history/<item_id>/download", methods=["GET"])
def admin_download_history(item_id):
    _, err = _require_admin()
    if err:
        return err

    try:
        oid = ObjectId(item_id)
    except Exception:
        return jsonify({"error": "Invalid history item ID."}), 400

    db = get_db()
    doc = db.history.find_one({"_id": oid})
    if not doc:
        return jsonify({"error": "History item not found."}), 404

    storage_path = doc.get("storage_path") or ""
    if not storage_path:
        return jsonify({"error": "Original file was not stored in cloud storage."}), 404

    dl_name = doc.get("output_filename") or doc.get("filename") or "stegoscan_image.png"
    signed_url = create_signed_download_url(storage_path, expires_in=300, download_name=dl_name)
    raw_url = create_signed_download_url(storage_path, expires_in=300, download_name=None)
    if not signed_url:
        return jsonify({"error": "Could not generate cloud download link."}), 502

    return jsonify({
        "ok": True,
        "download_url": signed_url,
        "fetch_url": raw_url or signed_url,
        "filename": dl_name,
    }), 200


@admin_bp.route("/api/admin/history/<item_id>", methods=["DELETE"])
def admin_delete_history(item_id):
    _, err = _require_admin()
    if err:
        return err

    try:
        oid = ObjectId(item_id)
    except Exception:
        return jsonify({"error": "Invalid history item ID."}), 400

    db = get_db()
    doc = db.history.find_one({"_id": oid})
    if not doc:
        return jsonify({"error": "History item not found."}), 404

    storage_path = doc.get("storage_path") or ""
    if storage_path:
        delete_storage_object(storage_path)

    db.history.delete_one({"_id": oid})
    return jsonify({"ok": True, "deleted": True}), 200


@admin_bp.route("/api/admin/cleanup", methods=["POST"])
def admin_cleanup():
    """Purge stale pending OTP signups and expired auth handoffs cleanly."""
    _, err = _require_admin()
    if err:
        return err

    db = get_db()
    p_res = db.pending_signups.delete_many({})
    h_res = db.auth_handoffs.delete_many({})
    return jsonify({
        "ok": True,
        "purged_pending_otps": int(p_res.deleted_count),
        "purged_handoffs": int(h_res.deleted_count),
    }), 200

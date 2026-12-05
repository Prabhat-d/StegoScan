import os
import re
import hmac
import hashlib
import secrets
from datetime import timedelta
from urllib.parse import urlencode
import requests as http_requests
from bson import ObjectId
from flask import Blueprint, request, jsonify, session, redirect, url_for, current_app
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from werkzeug.security import generate_password_hash, check_password_hash
from pymongo.errors import DuplicateKeyError
from google.oauth2 import id_token as google_id_token
from google.auth.transport import requests as google_auth_requests

from core.db import get_db, utc_now, serialize_user, is_root_admin_email
from core.mailer import is_smtp_configured, send_signup_otp_email
from core.storage import is_storage_configured

auth_bp = Blueprint("auth_bp", __name__)

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
OTP_RE = re.compile(r"^\d{6}$")
TOKEN_MAX_AGE_SECONDS = 14 * 24 * 3600
OTP_TTL_MINUTES = 10
OTP_RESEND_COOLDOWN_SECONDS = 30
OTP_MAX_ATTEMPTS = 5


def _secret_bytes() -> bytes:
    secret = current_app.secret_key
    if isinstance(secret, bytes):
        return secret
    return str(secret).encode("utf-8", errors="ignore")


def _serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(_secret_bytes(), salt="stegoscan-tab-auth-v1")


def _hash_otp(email: str, otp_code: str) -> str:
    msg = f"{email.lower()}:{otp_code}".encode("utf-8")
    return hmac.new(_secret_bytes(), msg, hashlib.sha256).hexdigest()


def _extract_bearer_token() -> str:
    hdr = request.headers.get("Authorization") or ""
    if hdr.startswith("Bearer "):
        return hdr[7:].strip()
    return ""


def _google_config():
    cid = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
    csec = os.environ.get("GOOGLE_CLIENT_SECRET", "").strip()
    valid = (
        cid.endswith(".apps.googleusercontent.com")
        and bool(csec)
        and not csec.endswith(".apps.googleusercontent.com")
    )
    return cid, csec, valid


def _issue_tab_token(user_doc: dict) -> str:
    """Create a strictly per-tab signed Bearer token backed by a revocable MongoDB session."""
    now = utc_now()
    sid = secrets.token_hex(16)
    uid = str(user_doc["_id"])
    db = get_db()
    db.user_sessions.insert_one({
        "_id": sid,
        "user_id": uid,
        "created_at": now,
        "expires_at": now + timedelta(seconds=TOKEN_MAX_AGE_SECONDS),
    })
    return _serializer().dumps({"uid": uid, "sid": sid})


def get_current_user():
    """Authenticate strictly via the caller tab's Bearer token (zero cross-tab cookie leakage)."""
    token = _extract_bearer_token()
    if not token:
        return None
    try:
        data = _serializer().loads(token, max_age=TOKEN_MAX_AGE_SECONDS)
        uid = data.get("uid", "")
        sid = data.get("sid", "")
        if not uid or not sid:
            return None
        db = get_db()
        sess = db.user_sessions.find_one({"_id": sid, "user_id": uid})
        if not sess:
            return None
        user = db.users.find_one({"_id": ObjectId(uid)})
        if not user or user.get("suspended"):
            return None
        return user
    except (BadSignature, SignatureExpired, Exception):
        return None


@auth_bp.route("/auth/me", methods=["GET"])
def auth_me():
    _, _, google_ok = _google_config()
    try:
        user = get_current_user()
    except Exception as exc:
        return jsonify({
            "authenticated": False,
            "user": None,
            "google_configured": google_ok,
            "storage_configured": is_storage_configured(),
            "smtp_configured": is_smtp_configured(),
            "db_error": str(exc),
        }), 200

    return jsonify({
        "authenticated": bool(user),
        "user": serialize_user(user) if user else None,
        "google_configured": google_ok,
        "storage_configured": is_storage_configured(),
        "smtp_configured": is_smtp_configured(),
    }), 200


@auth_bp.route("/auth/signup", methods=["POST"])
def signup():
    """
    Step 1 of Sign Up: Validate fields, ensure email isn't already registered,
    stage temporarily in pending_signups (TTL 10 min) and email a 6-digit OTP.
    No user document is inserted into db.users until OTP is verified.
    """
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if len(name) < 2 or len(name) > 80:
        return jsonify({"error": "Please enter your name (2–80 characters)."}), 400
    if not EMAIL_RE.match(email) or len(email) > 160:
        return jsonify({"error": "Please enter a valid email address."}), 400
    if len(password) < 8 or len(password) > 128:
        return jsonify({"error": "Password must be 8–128 characters long."}), 400

    if not is_smtp_configured():
        return jsonify({
            "error": "Email OTP verification is not configured on the server. Please use 'Continue with Google' or configure SMTP credentials."
        }), 503

    try:
        db = get_db()
        if db.users.find_one({"email": email}, {"_id": 1}):
            return jsonify({
                "error": "An account with this email already exists. Please sign in or continue with Google."
            }), 409

        now = utc_now()
        existing_pending = db.pending_signups.find_one({"email": email})
        if existing_pending and existing_pending.get("last_sent_at"):
            elapsed = (now - existing_pending["last_sent_at"]).total_seconds()
            if elapsed < OTP_RESEND_COOLDOWN_SECONDS:
                wait_sec = max(1, int(OTP_RESEND_COOLDOWN_SECONDS - elapsed))
                return jsonify({
                    "error": f"A verification code was just sent. Please wait {wait_sec}s before requesting a new code.",
                    "otp_required": True,
                    "email": email,
                    "cooldown_seconds": wait_sec,
                }), 429

        otp_code = f"{secrets.randbelow(900000) + 100000}"
        pending_doc = {
            "email": email,
            "name": name,
            "password_hash": generate_password_hash(password),
            "otp_hash": _hash_otp(email, otp_code),
            "attempts": 0,
            "last_sent_at": now,
            "expires_at": now + timedelta(minutes=OTP_TTL_MINUTES),
        }

        db.pending_signups.replace_one({"email": email}, pending_doc, upsert=True)
        try:
            send_signup_otp_email(email, name, otp_code, OTP_TTL_MINUTES)
        except Exception as mail_exc:
            db.pending_signups.delete_one({"email": email})
            return jsonify({"error": f"Could not send verification email: {mail_exc}"}), 502

        return jsonify({
            "otp_required": True,
            "email": email,
            "expires_minutes": OTP_TTL_MINUTES,
            "cooldown_seconds": OTP_RESEND_COOLDOWN_SECONDS,
            "message": f"Verification code sent to {email}.",
        }), 202
    except Exception as exc:
        return jsonify({"error": f"Database error during signup: {exc}"}), 500


@auth_bp.route("/auth/verify-signup-otp", methods=["POST"])
def verify_signup_otp():
    """
    Step 2 of Sign Up: Verify 6-digit OTP, then create the verified user in db.users
    and issue an isolated per-tab Bearer token.
    """
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    otp = re.sub(r"\s+", "", str(data.get("otp") or ""))

    if not EMAIL_RE.match(email):
        return jsonify({"error": "Invalid email address."}), 400
    if not OTP_RE.match(otp):
        return jsonify({"error": "Please enter the valid 6-digit verification code."}), 400

    try:
        db = get_db()
        pending = db.pending_signups.find_one({"email": email})
        now = utc_now()
        if not pending or (pending.get("expires_at") and pending["expires_at"] <= now):
            if pending:
                db.pending_signups.delete_one({"email": email})
            return jsonify({
                "error": "Verification code expired or not found. Please request a new code."
            }), 400

        attempts = int(pending.get("attempts") or 0)
        if attempts >= OTP_MAX_ATTEMPTS:
            db.pending_signups.delete_one({"email": email})
            return jsonify({
                "error": "Too many incorrect codes. Please sign up again for a fresh code."
            }), 429

        expected_hash = pending.get("otp_hash") or ""
        if not hmac.compare_digest(_hash_otp(email, otp), expected_hash):
            new_attempts = attempts + 1
            if new_attempts >= OTP_MAX_ATTEMPTS:
                db.pending_signups.delete_one({"email": email})
                return jsonify({
                    "error": "Too many incorrect codes. Please sign up again for a fresh code."
                }), 429
            db.pending_signups.update_one({"_id": pending["_id"]}, {"$set": {"attempts": new_attempts}})
            left = OTP_MAX_ATTEMPTS - new_attempts
            return jsonify({
                "error": f"Incorrect verification code. {left} attempt(s) remaining."
            }), 400

        doc = {
            "email": email,
            "name": pending.get("name", email.split("@")[0]),
            "avatar_url": "",
            "auth_provider": "local",
            "role": "admin" if is_root_admin_email(email) else "user",
            "suspended": False,
            "email_verified": True,
            "password_hash": pending["password_hash"],
            "created_at": now,
            "last_login_at": now,
        }
        try:
            res = db.users.insert_one(doc)
            doc["_id"] = res.inserted_id
        except DuplicateKeyError:
            db.pending_signups.delete_one({"email": email})
            return jsonify({
                "error": "An account with this email already exists. Please sign in."
            }), 409

        db.pending_signups.delete_one({"email": email})
        token = _issue_tab_token(doc)
        session.pop("user_id", None)
        return jsonify({"authenticated": True, "token": token, "user": serialize_user(doc)}), 201
    except Exception as exc:
        return jsonify({"error": f"Could not verify email code: {exc}"}), 500


@auth_bp.route("/auth/resend-signup-otp", methods=["POST"])
def resend_signup_otp():
    """Resend a fresh 6-digit OTP to an active pending signup without re-entering fields."""
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    if not EMAIL_RE.match(email):
        return jsonify({"error": "Invalid email address."}), 400

    if not is_smtp_configured():
        return jsonify({"error": "Email OTP verification is not configured."}), 503

    try:
        db = get_db()
        pending = db.pending_signups.find_one({"email": email})
        if not pending:
            return jsonify({"error": "No active signup found for this email. Please submit Sign Up again."}), 404

        now = utc_now()
        last_sent = pending.get("last_sent_at")
        if last_sent:
            elapsed = (now - last_sent).total_seconds()
            if elapsed < OTP_RESEND_COOLDOWN_SECONDS:
                wait_sec = max(1, int(OTP_RESEND_COOLDOWN_SECONDS - elapsed))
                return jsonify({
                    "error": f"Please wait {wait_sec}s before resending.",
                    "cooldown_seconds": wait_sec,
                }), 429

        otp_code = f"{secrets.randbelow(900000) + 100000}"
        send_signup_otp_email(email, pending.get("name", ""), otp_code, OTP_TTL_MINUTES)
        db.pending_signups.update_one(
            {"_id": pending["_id"]},
            {"$set": {
                "otp_hash": _hash_otp(email, otp_code),
                "attempts": 0,
                "last_sent_at": now,
                "expires_at": now + timedelta(minutes=OTP_TTL_MINUTES),
            }},
        )
        return jsonify({
            "ok": True,
            "cooldown_seconds": OTP_RESEND_COOLDOWN_SECONDS,
            "message": f"Sent a fresh verification code to {email}.",
        }), 200
    except Exception as exc:
        return jsonify({"error": f"Failed to resend code: {exc}"}), 502


@auth_bp.route("/auth/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if not EMAIL_RE.match(email) or not password:
        return jsonify({"error": "Please enter your email and password."}), 400

    try:
        db = get_db()
        user = db.users.find_one({"email": email})
    except Exception as exc:
        return jsonify({"error": f"Database error during login: {exc}"}), 500

    if not user:
        return jsonify({"error": "Invalid email or password."}), 401

    pw_hash = user.get("password_hash") or ""
    if not pw_hash:
        return jsonify({
            "error": "This account was created with Google Sign-In. Please click 'Continue with Google'."
        }), 401

    if not check_password_hash(pw_hash, password):
        return jsonify({"error": "Invalid email or password."}), 401

    if user.get("suspended") and not is_root_admin_email(email):
        return jsonify({"error": "This account has been suspended by an administrator."}), 403

    db.users.update_one({"_id": user["_id"]}, {"$set": {"last_login_at": utc_now()}})
    token = _issue_tab_token(user)
    session.pop("user_id", None)
    return jsonify({"authenticated": True, "token": token, "user": serialize_user(user)}), 200


@auth_bp.route("/auth/logout", methods=["POST"])
def logout():
    """Revoke ONLY the requesting tab's session token without disturbing other tabs."""
    token = _extract_bearer_token()
    if token:
        try:
            data = _serializer().loads(token, max_age=TOKEN_MAX_AGE_SECONDS)
            sid = data.get("sid")
            uid = data.get("uid")
            if sid and uid:
                get_db().user_sessions.delete_one({"_id": sid, "user_id": uid})
        except Exception:
            pass
    session.clear()
    return jsonify({"authenticated": False, "ok": True}), 200


@auth_bp.route("/auth/google/login", methods=["GET"])
def google_login():
    cid, csec, valid = _google_config()
    if not valid:
        msg = (
            "Google OAuth credentials in .env / server environment are incomplete "
            "(GOOGLE_CLIENT_ID must end with .apps.googleusercontent.com and GOOGLE_CLIENT_SECRET must be the OAuth secret)."
        )
        return redirect("/?" + urlencode({"auth_error": msg}))

    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    next_tab = (request.args.get("next_tab") or "").strip()
    if next_tab not in ("embed", "extract", "detect", "history"):
        next_tab = ""

    states = session.get("oauth_states") or {}
    if not isinstance(states, dict):
        states = {}
    if len(states) >= 5:
        oldest_key = next(iter(states))
        states.pop(oldest_key, None)
    states[state] = [nonce, next_tab]
    session["oauth_states"] = states
    session.pop("user_id", None)
    session.modified = True

    redirect_uri = url_for("auth_bp.google_callback", _external=True)
    params = {
        "client_id": cid,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": "openid email profile",
        "state": state,
        "nonce": nonce,
        "prompt": "select_account",
        "access_type": "online",
    }
    return redirect("https://accounts.google.com/o/oauth2/v2/auth?" + urlencode(params))


@auth_bp.route("/auth/google/callback", methods=["GET"])
def google_callback():
    err = request.args.get("error")
    if err:
        return redirect("/?" + urlencode({"auth_error": f"Google sign-in cancelled or failed: {err}"}))

    state = request.args.get("state", "")
    states = session.get("oauth_states") or {}
    entry = None
    if isinstance(states, dict):
        for k in list(states.keys()):
            if secrets.compare_digest(state, k):
                entry = states.pop(k)
                break
    session["oauth_states"] = states
    if not states:
        session.clear()

    if not entry:
        return redirect("/?" + urlencode({"auth_error": "Security verification failed (OAuth state mismatch). Please try signing in again."}))

    expected_nonce, next_tab = entry[0], entry[1]
    code = request.args.get("code", "")
    if not code:
        return redirect("/?" + urlencode({"auth_error": "Missing authorization code from Google."}))

    cid, csec, valid = _google_config()
    if not valid:
        return redirect("/?" + urlencode({"auth_error": "Google OAuth server configuration is invalid."}))

    redirect_uri = url_for("auth_bp.google_callback", _external=True)
    try:
        tok_resp = http_requests.post(
            "https://oauth2.googleapis.com/token",
            data={
                "code": code,
                "client_id": cid,
                "client_secret": csec,
                "redirect_uri": redirect_uri,
                "grant_type": "authorization_code",
            },
            timeout=15,
        )
        tok_json = tok_resp.json()
        if tok_resp.status_code != 200 or "id_token" not in tok_json:
            desc = tok_json.get("error_description") or tok_json.get("error") or "Token exchange failed"
            return redirect("/?" + urlencode({"auth_error": f"Google sign-in failed: {desc}"}))

        idinfo = google_id_token.verify_oauth2_token(
            tok_json["id_token"],
            google_auth_requests.Request(),
            cid,
        )
        if idinfo.get("iss") not in ("accounts.google.com", "https://accounts.google.com"):
            raise ValueError("Invalid token issuer.")
        if expected_nonce and idinfo.get("nonce") != expected_nonce:
            raise ValueError("ID token nonce mismatch.")
        if not idinfo.get("email_verified"):
            raise ValueError("Google email address is not verified.")

        sub = str(idinfo["sub"])
        email = str(idinfo["email"]).strip().lower()
        name = (idinfo.get("name") or email.split("@")[0]).strip()[:80]
        picture = (idinfo.get("picture") or "").strip()

        db = get_db()
        now = utc_now()
        user = db.users.find_one({"google_sub": sub})
        if not user:
            user = db.users.find_one({"email": email})
            if user:
                provider = "both" if user.get("auth_provider") == "local" else "google"
                db.users.update_one(
                    {"_id": user["_id"]},
                    {"$set": {
                        "google_sub": sub,
                        "auth_provider": provider,
                        "email_verified": True,
                        "avatar_url": picture or user.get("avatar_url", ""),
                        "name": user.get("name") or name,
                        "last_login_at": now,
                    }},
                )
                user = db.users.find_one({"_id": user["_id"]})
            else:
                doc = {
                    "email": email,
                    "name": name,
                    "avatar_url": picture,
                    "auth_provider": "google",
                    "role": "admin" if is_root_admin_email(email) else "user",
                    "suspended": False,
                    "email_verified": True,
                    "google_sub": sub,
                    "password_hash": "",
                    "created_at": now,
                    "last_login_at": now,
                }
                res = db.users.insert_one(doc)
                doc["_id"] = res.inserted_id
                user = doc
        else:
            db.users.update_one(
                {"_id": user["_id"]},
                {"$set": {
                    "last_login_at": now,
                    "email_verified": True,
                    "avatar_url": picture or user.get("avatar_url", ""),
                }},
            )
            user = db.users.find_one({"_id": user["_id"]})

        if user.get("suspended") and not is_root_admin_email(email):
            return redirect("/?" + urlencode({"auth_error": "This account has been suspended by an administrator."}))

        handoff_code = secrets.token_urlsafe(32)
        db.auth_handoffs.insert_one({
            "_id": handoff_code,
            "user_id": str(user["_id"]),
            "created_at": now,
        })

        redir_params = {"auth": "google_ok", "auth_code": handoff_code}
        if next_tab:
            redir_params["tab"] = next_tab
        return redirect("/?" + urlencode(redir_params))
    except Exception as exc:
        return redirect("/?" + urlencode({"auth_error": f"Google verification error: {exc}"}))


@auth_bp.route("/auth/exchange-code", methods=["POST"])
def exchange_code():
    """Atomically exchange a one-time Google handoff code for a per-tab Bearer token."""
    data = request.get_json(silent=True) or {}
    code = (data.get("code") or "").strip()
    if not code:
        return jsonify({"error": "Missing auth handoff code."}), 400

    try:
        db = get_db()
        handoff = db.auth_handoffs.find_one_and_delete({"_id": code})
        if not handoff:
            return jsonify({"error": "Auth code expired or already used. Please sign in again."}), 400
        user = db.users.find_one({"_id": ObjectId(handoff["user_id"])})
        if not user:
            return jsonify({"error": "Account not found."}), 404
        if user.get("suspended") and not is_root_admin_email(user.get("email", "")):
            return jsonify({"error": "This account has been suspended by an administrator."}), 403
        token = _issue_tab_token(user)
        return jsonify({"authenticated": True, "token": token, "user": serialize_user(user)}), 200
    except Exception as exc:
        return jsonify({"error": f"Could not complete sign-in: {exc}"}), 500

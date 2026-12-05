import os
from datetime import datetime, timezone
from pymongo import MongoClient, DESCENDING, ASCENDING

_client = None
_indexes_ready = False


def get_client() -> MongoClient:
    """Return a shared MongoClient configured for both local and Vercel serverless."""
    global _client
    uri = os.environ.get("MONGODB_URI", "").strip()
    if not uri:
        raise RuntimeError("MONGODB_URI environment variable is not configured.")
    if _client is None:
        _client = MongoClient(
            uri,
            maxPoolSize=5,
            serverSelectionTimeoutMS=8000,
            connectTimeoutMS=8000,
            tz_aware=True,
        )
    return _client


def get_db():
    """Return the StegoScan MongoDB database and ensure indexes once per process."""
    global _indexes_ready
    client = get_client()
    db = client.get_default_database("stegoscan")
    if not _indexes_ready:
        db.users.create_index([("email", ASCENDING)], unique=True)
        db.users.create_index([("google_sub", ASCENDING)], unique=True, sparse=True)
        db.history.create_index([("user_id", ASCENDING), ("created_at", DESCENDING)])
        db.history.create_index([("user_id", ASCENDING), ("action", ASCENDING), ("created_at", DESCENDING)])
        db.user_sessions.create_index([("expires_at", ASCENDING)], expireAfterSeconds=0)
        db.auth_handoffs.create_index([("created_at", ASCENDING)], expireAfterSeconds=120)
        db.pending_signups.create_index([("email", ASCENDING)], unique=True)
        db.pending_signups.create_index([("expires_at", ASCENDING)], expireAfterSeconds=0)
        _indexes_ready = True
    return db


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def serialize_user(doc: dict) -> dict:
    """Serialize a MongoDB user document safely (never exposes password hashes)."""
    if not doc:
        return None
    return {
        "id": str(doc["_id"]),
        "email": doc.get("email", ""),
        "name": doc.get("name", ""),
        "avatar_url": doc.get("avatar_url", ""),
        "auth_provider": doc.get("auth_provider", "local"),
        "created_at": doc["created_at"].isoformat() if doc.get("created_at") else None,
    }


def serialize_history_item(doc: dict) -> dict:
    """Serialize a MongoDB history document safely for the client."""
    return {
        "id": str(doc["_id"]),
        "user_id": doc.get("user_id", ""),
        "action": doc.get("action", "detect"),
        "filename": doc.get("filename", "image.png"),
        "output_filename": doc.get("output_filename", ""),
        "width": doc.get("width", 0),
        "height": doc.get("height", 0),
        "file_size_bytes": doc.get("file_size_bytes", 0),
        "has_full_file": bool(doc.get("storage_path")),
        "storage_note": doc.get("storage_note", ""),
        "preview_data_url": doc.get("preview_data_url", ""),
        "details": doc.get("details", {}),
        "created_at": doc["created_at"].isoformat() if doc.get("created_at") else None,
    }

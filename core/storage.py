import os
import re
import uuid
import requests
from urllib.parse import urlparse, quote

MAX_CLOUD_FILE_BYTES = 48 * 1024 * 1024  # Safe cap under Supabase Free 50 MB single-file limit


def _supabase_config():
    raw_url = os.environ.get("SUPABASE_URL", "").strip()
    key = os.environ.get("SUPABASE_SERVICE_ROLE_KEY", "").strip()
    bucket = os.environ.get("SUPABASE_BUCKET", "stegoscan-history").strip() or "stegoscan-history"
    if not raw_url or not key:
        return None, None, None
    parsed = urlparse(raw_url)
    if not parsed.scheme or not parsed.netloc:
        return None, None, None
    base_url = f"{parsed.scheme}://{parsed.netloc}"
    return base_url, key, bucket


def is_storage_configured() -> bool:
    base_url, key, bucket = _supabase_config()
    return bool(base_url and key and bucket)


def _auth_headers(service_key: str) -> dict:
    return {
        "Authorization": f"Bearer {service_key}",
        "apikey": service_key,
    }


def sanitize_filename(name: str, default_name: str = "image.png") -> str:
    base = os.path.basename((name or "").strip()) or default_name
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", base).strip("._")
    if not cleaned:
        cleaned = default_name
    return cleaned[:100]


def make_user_object_path(user_id: str, filename: str) -> str:
    safe_uid = re.sub(r"[^A-Za-z0-9_-]", "", str(user_id))
    safe_name = sanitize_filename(filename)
    uid = uuid.uuid4().hex
    return f"users/{safe_uid}/{uid}_{safe_name}"


def verify_user_owns_path(user_id: str, storage_path: str) -> bool:
    if not storage_path or ".." in storage_path:
        return False
    safe_uid = re.sub(r"[^A-Za-z0-9_-]", "", str(user_id))
    return storage_path.startswith(f"users/{safe_uid}/")


def create_signed_upload_url(user_id: str, filename: str) -> dict:
    """Create a one-time Supabase Storage signed upload URL scoped strictly to user_id."""
    base_url, service_key, bucket = _supabase_config()
    if not base_url:
        raise RuntimeError("Supabase Storage is not configured.")

    object_path = make_user_object_path(user_id, filename)
    encoded_path = quote(object_path, safe="/")
    resp = requests.post(
        f"{base_url}/storage/v1/object/upload/sign/{bucket}/{encoded_path}",
        headers={**_auth_headers(service_key), "Content-Type": "application/json"},
        json={"upsert": True},
        timeout=12,
    )
    if resp.status_code != 200:
        raise RuntimeError(f"Failed to create upload URL ({resp.status_code}): {resp.text[:200]}")

    rel = resp.json().get("url", "")
    if not rel:
        raise RuntimeError("Supabase did not return a signed upload URL.")
    if rel.startswith("/object/"):
        signed_url = f"{base_url}/storage/v1{rel}"
    elif rel.startswith("/"):
        signed_url = f"{base_url}{rel}"
    else:
        signed_url = rel

    return {
        "signed_url": signed_url,
        "storage_path": object_path,
        "bucket": bucket,
        "max_bytes": MAX_CLOUD_FILE_BYTES,
    }


def create_signed_download_url(storage_path: str, expires_in: int = 300, download_name: str = None) -> str:
    """Create a short-lived signed download URL for a private Supabase Storage object."""
    base_url, service_key, bucket = _supabase_config()
    if not base_url or not storage_path:
        return ""

    encoded_path = quote(storage_path, safe="/")
    resp = requests.post(
        f"{base_url}/storage/v1/object/sign/{bucket}/{encoded_path}",
        headers={**_auth_headers(service_key), "Content-Type": "application/json"},
        json={"expiresIn": int(expires_in)},
        timeout=12,
    )
    if resp.status_code != 200:
        return ""

    rel = resp.json().get("signedURL", "")
    if not rel:
        return ""
    if rel.startswith("/object/"):
        url = f"{base_url}/storage/v1{rel}"
    elif rel.startswith("/"):
        url = f"{base_url}{rel}"
    else:
        url = rel

    if download_name:
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}download={quote(sanitize_filename(download_name))}"
    return url


def delete_storage_object(storage_path: str) -> bool:
    """Delete an object from Supabase Storage (returns True cleanly if deleted or missing)."""
    base_url, service_key, bucket = _supabase_config()
    if not base_url or not storage_path:
        return False

    encoded_path = quote(storage_path, safe="/")
    try:
        resp = requests.delete(
            f"{base_url}/storage/v1/object/{bucket}/{encoded_path}",
            headers=_auth_headers(service_key),
            timeout=12,
        )
        return resp.status_code in (200, 204, 404)
    except Exception:
        return False

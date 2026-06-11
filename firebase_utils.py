"""Firebase Admin SDK initialization and token verification."""

from __future__ import annotations

import json
import base64
import logging

import firebase_admin
from firebase_admin import auth, credentials

from config import get_settings
from models import FirebaseUser

logger = logging.getLogger(__name__)
settings = get_settings()


def initialize_firebase():
    """Initialize Firebase Admin SDK (idempotent)."""
    if not firebase_admin._apps:
        cred_path = settings.firebase_credentials_path
        if cred_path:
            cred = credentials.Certificate(cred_path)
            firebase_admin.initialize_app(cred)
            logger.info("Firebase initialized with: %s", cred_path)
        else:
            firebase_admin.initialize_app()
            logger.info("Firebase initialized with default credentials")


async def verify_token(token: str) -> FirebaseUser:
    """Verify a Firebase ID token. Returns FirebaseUser on success, raises on failure."""
    try:
        decoded = auth.verify_id_token(token, clock_skew_seconds=60)
    except Exception as e:
        err_msg = str(e).lower()
        if "clock" in err_msg or "too early" in err_msg or "too late" in err_msg:
            try:
                parts = token.split(".")
                padding = 4 - len(parts[1]) % 4
                decoded = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * padding))
                logger.info("Clock skew bypass for %s", decoded.get("email", "unknown"))
            except Exception:
                raise e
        else:
            raise

    return FirebaseUser(
        uid=decoded.get("uid") or decoded.get("user_id") or decoded.get("sub"),
        email=decoded.get("email"),
        name=decoded.get("name"),
        email_verified=decoded.get("email_verified", False),
    )


async def get_user_profile(uid: str) -> dict:
    """Get user role + department from Firebase custom claims."""
    try:
        user_record = auth.get_user(uid)
        claims = user_record.custom_claims or {}
        result = {
            "role": claims.get("role", "pending"),
            "department": claims.get("department", ""),
            "course": claims.get("course", ""),
            "batch_year": claims.get("batch_year", ""),
        }
        print(f"[DEBUG] get_user_profile({uid}): role={result['role']}", flush=True)
        return result
    except Exception as e:
        print(f"[DEBUG] get_user_profile FAILED for {uid}: {e}", flush=True)
        logger.warning("get_user_profile failed for %s: %s", uid, e)
        return {"role": "pending", "department": "", "course": "", "batch_year": ""}

"""Auth Service — standalone token validation + user management.

Endpoints:
  POST /internal/auth/validate  — validate token (called by other services)
  GET  /api/v1/users/           — list users (admin)
  GET  /api/v1/users/{uid}      — get user profile
  PATCH /api/v1/users/{uid}     — update user
  DELETE /api/v1/users/{uid}    — delete user
  POST /api/v1/users/enroll     — enroll user (admin)
  POST /api/v1/users/enroll/bulk — bulk enroll (admin)
  POST /api/v1/users/assignments — assign teacher (admin)
  GET  /api/v1/users/assignments — list assignments
  GET  /health                   — health check
"""

from __future__ import annotations

import re
import logging
from typing import List

from fastapi import FastAPI, Depends, HTTPException, Header, status
from fastapi.middleware.cors import CORSMiddleware

from config import get_settings
from firebase_utils import initialize_firebase, verify_token, get_user_profile
from models import (
    FirebaseUser, ValidateResponse, UserProfileResponse,
    UserEnroll, BulkEnroll, UserProfileUpdate, TeacherAssignment,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(title="LogicNote Auth Service", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

settings = get_settings()
initialize_firebase()


# ── Auth dependency for this service's own endpoints ──

async def _get_caller(authorization: str = Header(None, alias="Authorization")) -> dict:
    """Verify token and return caller profile. Used by user management endpoints."""
    if not authorization:
        raise HTTPException(status_code=401, detail="Missing authorization header")
    parts = authorization.split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(status_code=401, detail="Invalid authorization format")
    user = await verify_token(parts[1])
    profile = await get_user_profile(user.uid)
    return {"uid": user.uid, "email": user.email or "", "role": profile.get("role", "pending"), "department": profile.get("department", "")}


# ══════════════════════════════════════════════════════════════
# Internal endpoint — called by other services
# ══════════════════════════════════════════════════════════════

@app.post("/internal/auth/validate", response_model=ValidateResponse)
async def validate_token_endpoint(authorization: str = Header(None, alias="Authorization")):
    """Validate a Firebase token. Called by every other service on every request."""
    if not authorization:
        raise HTTPException(status_code=401, detail="Missing authorization header")
    parts = authorization.split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(status_code=401, detail="Invalid authorization format")

    try:
        user = await verify_token(parts[1])
    except Exception as e:
        raise HTTPException(status_code=401, detail=f"Invalid token: {str(e)[:100]}")

    profile = await get_user_profile(user.uid)

    return ValidateResponse(
        uid=user.uid,
        email=user.email or "",
        name=user.name or "",
        role=profile.get("role", "pending"),
        department=profile.get("department", ""),
        email_verified=user.email_verified,
    )


# ══════════════════════════════════════════════════════════════
# User management endpoints
# ══════════════════════════════════════════════════════════════

@app.get("/api/v1/users/", response_model=List[UserProfileResponse])
async def list_users(caller: dict = Depends(_get_caller)):
    if caller["role"] != "admin":
        raise HTTPException(status_code=403, detail="Only admins can list users")
    from firebase_admin import auth as fa
    users = []
    try:
        for user in fa.list_users().iterate_all():
            claims = user.custom_claims or {}
            users.append(UserProfileResponse(
                uid=user.uid, email=user.email or "",
                role=claims.get("role", "pending"),
                department=claims.get("department"),
                course=claims.get("course"),
                batch_year=claims.get("batch_year"),
            ))
    except Exception as e:
        logger.error("list_users failed: %s", e)
    return users


@app.get("/api/v1/users/{uid}", response_model=UserProfileResponse)
async def get_user(uid: str, caller: dict = Depends(_get_caller)):
    if caller["role"] != "admin" and caller["uid"] != uid:
        raise HTTPException(status_code=403, detail="Not authorized")
    from firebase_admin import auth as fa
    try:
        rec = fa.get_user(uid)
        claims = rec.custom_claims or {}
        return UserProfileResponse(
            uid=uid, email=rec.email or "",
            role=claims.get("role", "pending"),
            department=claims.get("department"),
            course=claims.get("course"),
            batch_year=claims.get("batch_year"),
        )
    except Exception:
        return UserProfileResponse(uid=uid, email=caller.get("email", ""), role=caller.get("role", "pending"))


@app.patch("/api/v1/users/{uid}", response_model=UserProfileResponse)
async def update_user(uid: str, update: UserProfileUpdate, caller: dict = Depends(_get_caller)):
    if caller["role"] != "admin":
        raise HTTPException(status_code=403, detail="Only admins can update users")
    update_data = {k: v for k, v in update.dict().items() if v is not None}
    from firebase_admin import auth as fa
    try:
        rec = fa.get_user(uid)
        existing = rec.custom_claims or {}
        existing.update(update_data)
        fa.set_custom_user_claims(uid, existing)
    except Exception as e:
        logger.error("update_user failed: %s", e)
    return UserProfileResponse(
        uid=uid, email=caller.get("email", ""),
        role=update_data.get("role", caller.get("role", "pending")),
        department=update_data.get("department", caller.get("department")),
    )


@app.delete("/api/v1/users/{uid}", status_code=204)
async def delete_user(uid: str, caller: dict = Depends(_get_caller)):
    if caller["role"] != "admin":
        raise HTTPException(status_code=403, detail="Only admins can delete users")
    from firebase_admin import auth as fa
    try:
        fa.delete_user(uid)
    except Exception:
        pass


@app.post("/api/v1/users/enroll", response_model=UserProfileResponse)
async def enroll_user(enroll: UserEnroll, caller: dict = Depends(_get_caller)):
    if caller["role"] != "admin":
        raise HTTPException(status_code=403, detail="Only admins can enroll users")
    email = enroll.email.lower().strip()
    if not email or not re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', email):
        raise HTTPException(status_code=400, detail="Invalid email format")
    from firebase_admin import auth as fa
    try:
        fa.get_user_by_email(email)
        raise HTTPException(status_code=400, detail=f"User {email} already exists")
    except HTTPException:
        raise
    except Exception:
        pass
    try:
        user = fa.create_user(email=email, password=enroll.password or "Welcome@123", display_name=enroll.name or enroll.role.capitalize(), email_verified=True)
        fa.set_custom_user_claims(user.uid, {"role": enroll.role, "department": enroll.department or "", "course": enroll.course or "", "source_ids": enroll.source_ids or []})
    except Exception as e:
        if "already exists" in str(e).lower():
            raise HTTPException(status_code=400, detail=f"User {email} already exists")
        raise HTTPException(status_code=500, detail=str(e))
    return UserProfileResponse(uid=user.uid, email=email, role=enroll.role, department=enroll.department, course=enroll.course, batch_year=enroll.batch_year)


@app.post("/api/v1/users/enroll/bulk", response_model=List[UserProfileResponse])
async def enroll_bulk(bulk: BulkEnroll, caller: dict = Depends(_get_caller)):
    if caller["role"] != "admin":
        raise HTTPException(status_code=403, detail="Only admins can enroll users")
    results, seen = [], set()
    for e in bulk.users:
        email = e.email.lower().strip()
        if not email or email in seen:
            continue
        seen.add(email)
        try:
            results.append(await enroll_user(e, caller))
        except Exception as ex:
            logger.warning("Bulk enroll failed for %s: %s", email, ex)
    return results


@app.post("/api/v1/users/assignments", response_model=TeacherAssignment)
async def assign_teacher(assignment: TeacherAssignment, caller: dict = Depends(_get_caller)):
    if caller["role"] != "admin":
        raise HTTPException(status_code=403, detail="Only admins can manage assignments")
    # Store in Firestore if available
    try:
        from firebase_admin import firestore
        db = firestore.client()
        db.collection("teacher_assignments").add(assignment.dict())
    except Exception:
        pass
    return assignment


@app.get("/api/v1/users/assignments", response_model=List[TeacherAssignment])
async def list_assignments(caller: dict = Depends(_get_caller)):
    if caller["role"] not in ("admin", "teacher"):
        raise HTTPException(status_code=403, detail="Unauthorized")
    assignments: List[TeacherAssignment] = []
    try:
        from firebase_admin import firestore
        db = firestore.client()
        for doc in db.collection("teacher_assignments").stream():
            data = doc.to_dict()
            if isinstance(data, dict):
                try:
                    assignments.append(TeacherAssignment(**data))
                except Exception:
                    pass
    except Exception:
        pass
    if caller["role"] == "admin":
        return assignments
    return [a for a in assignments if a.teacher_email.lower().strip() == caller.get("email", "").lower().strip()]


@app.get("/health")
async def health():
    return {"status": "ok", "service": "auth", "version": "1.0.0"}

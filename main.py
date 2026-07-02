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
    BulkStudentRequest, BulkEnrollResult,
    TeacherEnroll, BulkTeacherRequest, BulkTeacherResult,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Roles that are considered admin-level for authorization checks
ADMIN_ROLES = {"admin", "superadmin"}

# Departments that ALL admins automatically have access to
COMMON_DEPARTMENTS = {"Mathematics", "English"}


def _get_admin_allowed_departments(caller: dict) -> list | None:
    """Return allowed departments. superadmin=None (all), admin=assigned+common."""
    if caller.get("role") == "superadmin":
        return None
    department = caller.get("department", "")
    allowed = set(COMMON_DEPARTMENTS)
    if department:
        allowed.add(department)
    return list(allowed)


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
    if caller["role"] not in ADMIN_ROLES:
        raise HTTPException(status_code=403, detail="Only admins can list users")
    allowed_departments = _get_admin_allowed_departments(caller)
    from firebase_admin import auth as fa
    users = []
    try:
        for user in fa.list_users().iterate_all():
            claims = user.custom_claims or {}
            user_dept = claims.get("department", "")
            if allowed_departments is not None and user_dept:
                if user_dept not in allowed_departments:
                    continue
            # For teachers, extract course/section from assignments array
            course_val = claims.get("course")
            section_val = claims.get("section")
            if claims.get("role") == "teacher" and not course_val:
                assignments = claims.get("assignments") or []
                if assignments:
                    courses = list({a.get("course", "") for a in assignments if a.get("course")})
                    sections = list({a.get("section", "") for a in assignments if a.get("section")})
                    course_val = ", ".join(courses) if courses else None
                    section_val = ", ".join(sorted(sections)) if sections else None
            users.append(UserProfileResponse(
                uid=user.uid, email=user.email or "",
                role=claims.get("role", "pending"),
                department=claims.get("department"),
                course=course_val,
                batch_year=claims.get("batch_year"),
                semester=claims.get("semester"),
                section=section_val,
                register_number=claims.get("register_number") or claims.get("teacher_id"),
                phone=claims.get("phone"),
            ))
    except Exception as e:
        logger.error("list_users failed: %s", e)
    return users


@app.get("/api/v1/users/{uid}", response_model=UserProfileResponse)
async def get_user(uid: str, caller: dict = Depends(_get_caller)):
    if caller["role"] not in ADMIN_ROLES and caller["uid"] != uid:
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
    if caller["role"] not in ADMIN_ROLES:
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
    if caller["role"] not in ADMIN_ROLES:
        raise HTTPException(status_code=403, detail="Only admins can delete users")
    from firebase_admin import auth as fa
    # Regular admins cannot delete admin/superadmin accounts
    allowed_departments = _get_admin_allowed_departments(caller)
    if allowed_departments is not None:
        try:
            target = fa.get_user(uid)
            target_claims = target.custom_claims or {}
            if target_claims.get("role") in ("admin", "superadmin"):
                raise HTTPException(status_code=403, detail="Cannot delete admin accounts")
            target_dept = target_claims.get("department", "")
            if target_dept and target_dept not in allowed_departments:
                raise HTTPException(status_code=403, detail="Cannot delete users outside your department")
        except HTTPException:
            raise
        except Exception:
            pass
    try:
        fa.delete_user(uid)
    except Exception:
        pass


@app.post("/api/v1/users/enroll", response_model=UserProfileResponse)
async def enroll_user(enroll: UserEnroll, caller: dict = Depends(_get_caller)):
    if caller["role"] not in ADMIN_ROLES:
        raise HTTPException(status_code=403, detail="Only admins can enroll users")
    # Admins cannot create other admins
    if caller["role"] == "admin" and enroll.role == "admin":
        raise HTTPException(status_code=403, detail="Only Super Admin can create admin accounts")
    # Department-based access control
    allowed_departments = _get_admin_allowed_departments(caller)
    if allowed_departments is not None and enroll.department:
        if enroll.department not in allowed_departments:
            raise HTTPException(status_code=403, detail=f"You do not have access to the '{enroll.department}' department")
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
        fa.set_custom_user_claims(user.uid, {
            "role": enroll.role, "department": enroll.department or "",
            "course": enroll.course or "", "source_ids": enroll.source_ids or [],
            "semester": enroll.semester or "", "section": enroll.section or "",
            "register_number": enroll.register_number or "", "phone": enroll.phone or "",
            "batch_year": enroll.batch_year or enroll.batch_no or "",
        })
    except Exception as e:
        if "already exists" in str(e).lower():
            raise HTTPException(status_code=400, detail=f"User {email} already exists")
        raise HTTPException(status_code=500, detail=str(e))
    return UserProfileResponse(uid=user.uid, email=email, role=enroll.role, department=enroll.department, course=enroll.course, batch_year=enroll.batch_year, semester=enroll.semester, section=enroll.section, register_number=enroll.register_number, phone=enroll.phone)


@app.post("/api/v1/users/enroll/bulk", response_model=List[UserProfileResponse])
async def enroll_bulk(bulk: BulkEnroll, caller: dict = Depends(_get_caller)):
    if caller["role"] not in ADMIN_ROLES:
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


VALID_SECTIONS = {"A", "B", "C", "D", "E", "F"}

@app.post("/api/v1/users/enroll/students/bulk", response_model=BulkEnrollResult)
async def enroll_students_bulk(request: BulkStudentRequest, caller: dict = Depends(_get_caller)):
    """Bulk enroll students with validation."""
    if caller["role"] not in ADMIN_ROLES:
        raise HTTPException(status_code=403, detail="Only admins can enroll users")

    allowed_departments = _get_admin_allowed_departments(caller)
    errors: List[str] = []
    created: List[str] = []
    success = 0
    failed = 0
    seen_reg: dict = {}
    seen_email: dict = {}

    from firebase_admin import auth as fa

    for idx, student in enumerate(request.students, start=1):
        row_errors: List[str] = []

        if not student.register_number.strip():
            row_errors.append("REG_NO is empty")
        if not student.name.strip():
            row_errors.append("NAME is empty")
        if not student.email.strip():
            row_errors.append("EMAIL is empty")
        elif not re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', student.email.strip()):
            row_errors.append("EMAIL format is invalid")
        if not student.phone.strip():
            row_errors.append("PHONE_NO is empty")
        if not student.department.strip():
            row_errors.append("DEPARTMENT is empty")
        if not student.course.strip():
            row_errors.append("COURSE is empty")
        if not student.batch.strip():
            row_errors.append("BATCH is empty")
        if not student.semester.strip():
            row_errors.append("SEMESTER is empty")
        if not student.section.strip():
            row_errors.append("SECTION is empty")
        elif student.section.strip().upper() not in VALID_SECTIONS:
            row_errors.append(f"SECTION '{student.section}' is not valid (must be A-F)")

        reg = student.register_number.strip().upper()
        email = student.email.strip().lower()
        if reg in seen_reg:
            row_errors.append(f"Duplicate REG_NO '{reg}' (same as row {seen_reg[reg]})")
        else:
            seen_reg[reg] = idx
        if email in seen_email:
            row_errors.append(f"Duplicate EMAIL '{email}' (same as row {seen_email[email]})")
        else:
            seen_email[email] = idx

        if allowed_departments is not None and student.department.strip():
            if student.department.strip() not in allowed_departments:
                row_errors.append(f"No access to department '{student.department}'")

        if row_errors:
            errors.append(f"Row {idx} ({reg or email}): {'; '.join(row_errors)}")
            failed += 1
            continue

        try:
            fa.get_user_by_email(email)
            errors.append(f"Row {idx} ({email}): User already exists")
            failed += 1
            continue
        except Exception:
            pass

        try:
            user = fa.create_user(email=email, password="Welcome@123", display_name=student.name.strip(), email_verified=True)
            fa.set_custom_user_claims(user.uid, {
                "role": "student",
                "department": student.department.strip(),
                "course": student.course.strip(),
                "batch_year": student.batch.strip(),
                "semester": student.semester.strip(),
                "section": student.section.strip().upper(),
                "register_number": reg,
                "phone": student.phone.strip(),
            })
            created.append(email)
            success += 1
        except Exception as e:
            errors.append(f"Row {idx} ({email}): Creation failed - {str(e)[:80]}")
            failed += 1

    return BulkEnrollResult(success=success, failed=failed, errors=errors, created=created)


@app.post("/api/v1/users/assignments", response_model=TeacherAssignment)
async def assign_teacher(assignment: TeacherAssignment, caller: dict = Depends(_get_caller)):
    if caller["role"] not in ADMIN_ROLES:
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
    if caller["role"] not in ADMIN_ROLES and caller["role"] != "teacher":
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
    if caller["role"] in ADMIN_ROLES:
        return assignments
    return [a for a in assignments if a.teacher_email.lower().strip() == caller.get("email", "").lower().strip()]


VALID_TEACHER_SECTIONS = {"A", "B", "C", "D", "E", "F"}
VALID_TEACHER_STATUS = {"ACTIVE", "INACTIVE"}


@app.post("/api/v1/users/enroll/teachers/bulk", response_model=BulkTeacherResult)
async def enroll_teachers_bulk(request: BulkTeacherRequest, caller: dict = Depends(_get_caller)):
    """Bulk enroll teachers with multi-assignment support."""
    if caller["role"] not in ADMIN_ROLES:
        raise HTTPException(status_code=403, detail="Only admins can enroll teachers")

    allowed_departments = _get_admin_allowed_departments(caller)
    errors: List[str] = []
    created_teachers: List[str] = []
    created_assignments = 0
    success = 0
    failed = 0

    # Group rows by teacher_id to handle multi-assignment
    from collections import defaultdict
    teacher_rows: dict = defaultdict(list)
    for idx, row in enumerate(request.teachers, start=1):
        teacher_rows[row.teacher_id.strip().upper()].append((idx, row))

    from firebase_admin import auth as fa

    for teacher_id, rows in teacher_rows.items():
        first_idx, first_row = rows[0]
        row_errors: List[str] = []

        # Validate teacher-level fields from first row
        if not teacher_id:
            row_errors.append("TEACHER_ID is empty")
        if not first_row.name.strip():
            row_errors.append("FULL_NAME is empty")
        if not first_row.email.strip():
            row_errors.append("EMAIL is empty")
        elif not re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', first_row.email.strip()):
            row_errors.append("EMAIL format is invalid")
        if not first_row.phone.strip():
            row_errors.append("PHONE is empty")
        if not first_row.department.strip():
            row_errors.append("DEPARTMENT is empty")
        if first_row.status.strip().upper() not in VALID_TEACHER_STATUS:
            row_errors.append(f"STATUS '{first_row.status}' is invalid (must be ACTIVE or INACTIVE)")

        # Department access control
        if allowed_departments is not None and first_row.department.strip():
            if first_row.department.strip() not in allowed_departments:
                row_errors.append(f"No access to department '{first_row.department}'")

        if row_errors:
            errors.append(f"Teacher {teacher_id} (row {first_idx}): {'; '.join(row_errors)}")
            failed += len(rows)
            continue

        # Validate each assignment row
        assignments_valid = True
        assignment_data = []
        for idx, row in rows:
            a_errors: List[str] = []
            if not row.course.strip():
                a_errors.append("COURSE is empty")
            if not row.semester.strip():
                a_errors.append("SEMESTER is empty")
            if not row.section.strip():
                a_errors.append("SECTION is empty")
            else:
                # Allow multi-section like "A/B" or "A,B" — validate each part
                section_parts = [s.strip().upper() for s in row.section.replace(",", "/").split("/") if s.strip()]
                invalid_parts = [s for s in section_parts if s not in VALID_TEACHER_SECTIONS]
                if invalid_parts:
                    a_errors.append(f"SECTION '{row.section}' contains invalid values: {invalid_parts}")
            if not row.subject.strip():
                a_errors.append("SUBJECT is empty")
            if a_errors:
                errors.append(f"Row {idx} ({teacher_id}): {'; '.join(a_errors)}")
                assignments_valid = False
            else:
                # Expand multi-section (A/B) into separate assignments
                section_parts = [s.strip().upper() for s in row.section.replace(",", "/").split("/") if s.strip()]
                for sec in section_parts:
                    assignment_data.append({
                        "course": row.course.strip(),
                        "semester": row.semester.strip(),
                        "section": sec,
                        "subject": row.subject.strip(),
                    })

        if not assignments_valid:
            failed += len(rows)
            continue

        # Create or update teacher in Firebase
        email = first_row.email.strip().lower()
        teacher_uid = None
        is_new = False
        try:
            existing = fa.get_user_by_email(email)
            teacher_uid = existing.uid
        except Exception:
            # Create new teacher
            try:
                user = fa.create_user(
                    email=email, password="Welcome@123",
                    display_name=first_row.name.strip(), email_verified=True,
                )
                teacher_uid = user.uid
                is_new = True
            except Exception as e:
                errors.append(f"Teacher {teacher_id} ({email}): Creation failed - {str(e)[:80]}")
                failed += len(rows)
                continue

        # Set custom claims with assignments
        try:
            fa.set_custom_user_claims(teacher_uid, {
                "role": "teacher",
                "teacher_id": teacher_id,
                "department": first_row.department.strip(),
                "designation": first_row.designation.strip(),
                "phone": first_row.phone.strip(),
                "status": first_row.status.strip().upper(),
                "assignments": assignment_data,
            })
        except Exception as e:
            errors.append(f"Teacher {teacher_id}: Claims update failed - {str(e)[:80]}")
            failed += len(rows)
            continue

        # Store assignments in Firestore
        try:
            from firebase_admin import firestore
            db = firestore.client()
            # Clear old assignments for this teacher
            old_docs = db.collection("teacher_assignments").where("teacher_email", "==", email).stream()
            for doc in old_docs:
                doc.reference.delete()
            # Add new assignments
            for a in assignment_data:
                db.collection("teacher_assignments").add({
                    "teacher_email": email,
                    "teacher_id": teacher_id,
                    "department": first_row.department.strip(),
                    "course": a["course"],
                    "semester": a["semester"],
                    "section": a["section"],
                    "subject": a["subject"],
                })
        except Exception:
            pass

        if is_new:
            created_teachers.append(email)
        created_assignments += len(assignment_data)
        success += len(rows)

    return BulkTeacherResult(
        success=success, failed=failed, errors=errors,
        created_teachers=created_teachers, created_assignments=created_assignments,
    )


@app.get("/health")
async def health():
    return {"status": "ok", "service": "auth", "version": "1.0.0"}

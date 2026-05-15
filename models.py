"""Auth Service Pydantic models."""

from pydantic import BaseModel
from typing import Optional, List


class FirebaseUser(BaseModel):
    uid: str
    email: Optional[str] = None
    name: Optional[str] = None
    email_verified: bool = False


class ValidateResponse(BaseModel):
    uid: str
    email: str
    name: str
    role: str
    department: str
    email_verified: bool


class UserProfileResponse(BaseModel):
    uid: str
    email: str
    role: str
    department: Optional[str] = None
    course: Optional[str] = None
    batch_year: Optional[str] = None


class UserEnroll(BaseModel):
    email: str = ""
    name: str = ""
    role: str
    password: str = "Welcome@123"
    course: Optional[str] = None
    batch_year: Optional[str] = None
    batch_no: Optional[str] = None
    department: Optional[str] = None
    source_ids: Optional[List[str]] = None


class BulkEnroll(BaseModel):
    users: List[UserEnroll]


class UserProfileUpdate(BaseModel):
    role: Optional[str] = None
    department: Optional[str] = None
    course: Optional[str] = None
    batch_year: Optional[str] = None


class TeacherAssignment(BaseModel):
    teacher_email: str
    batch_year: str
    semester: str
    department: str
    course: Optional[str] = None
    subject: Optional[str] = None

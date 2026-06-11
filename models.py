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
    semester: Optional[str] = None
    section: Optional[str] = None
    register_number: Optional[str] = None
    phone: Optional[str] = None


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
    register_number: Optional[str] = None
    phone: Optional[str] = None
    semester: Optional[str] = None
    section: Optional[str] = None


class BulkEnroll(BaseModel):
    users: List[UserEnroll]


class UserProfileUpdate(BaseModel):
    role: Optional[str] = None
    department: Optional[str] = None
    course: Optional[str] = None
    batch_year: Optional[str] = None


class TeacherAssignment(BaseModel):
    teacher_email: str
    teacher_id: Optional[str] = None
    batch_year: str = ""
    semester: str
    department: str
    course: Optional[str] = None
    subject: Optional[str] = None
    section: Optional[str] = None


class TeacherEnroll(BaseModel):
    """Full teacher enrollment with assignment."""
    teacher_id: str
    name: str
    email: str
    phone: str
    designation: str = "Assistant Professor"
    department: str
    course: str
    semester: str
    section: str
    subject: str
    status: str = "ACTIVE"


class BulkTeacherRequest(BaseModel):
    teachers: List[TeacherEnroll]


class BulkTeacherResult(BaseModel):
    success: int = 0
    failed: int = 0
    errors: List[str] = []
    created_teachers: List[str] = []
    created_assignments: int = 0


class BulkStudentEnroll(BaseModel):
    register_number: str
    name: str
    email: str
    phone: str
    department: str
    course: str
    batch: str
    semester: str
    section: str


class BulkStudentRequest(BaseModel):
    students: List[BulkStudentEnroll]


class BulkEnrollResult(BaseModel):
    success: int = 0
    failed: int = 0
    errors: List[str] = []
    created: List[str] = []

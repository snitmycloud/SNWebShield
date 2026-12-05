from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


def _clean_email(value) -> str:
    return str(value).strip().lower()


class AdminLogin(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class SignUp(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)
    full_name: str = Field(default="", max_length=150)

    @field_validator("email")
    @classmethod
    def normalise_email(cls, value):
        return _clean_email(value)


class EmailOnly(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: EmailStr

    @field_validator("email")
    @classmethod
    def normalise_email(cls, value):
        return _clean_email(value)


class TokenOnly(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=10, max_length=200)


class ResetPassword(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=10, max_length=200)
    new_password: str = Field(min_length=1, max_length=128)


class ChangePassword(BaseModel):
    model_config = ConfigDict(extra="forbid")
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=1, max_length=128)


class AdminRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: EmailStr
    full_name: str
    role: str
    is_active: bool
    plan: str
    email_verified_at: datetime | None
    last_login_at: datetime | None
    delete_after: datetime | None = None


class SessionRead(BaseModel):
    """After sign-in: the CSRF value for this session and its limits. The session itself is only in the HttpOnly cookie."""
    csrf_token: str
    expires_at: str
    idle_minutes: int
    admin: AdminRead
    mfa_setup_required: bool = False


class CodeLogin(BaseModel):
    model_config = ConfigDict(extra="forbid")
    challenge: str = Field(min_length=10, max_length=200)
    code: str = Field(min_length=6, max_length=40)


class MfaPassword(BaseModel):
    """Changing two-factor settings needs the password again; replacing or removing a working setup also needs a code."""
    model_config = ConfigDict(extra="forbid")
    password: str = Field(min_length=1, max_length=128)
    code: str = Field(default="", max_length=40)


class Reconfirm(BaseModel):
    model_config = ConfigDict(extra="forbid")
    password: str = Field(default="", max_length=128)
    code: str = Field(default="", max_length=40)


class EmailChangeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    new_email: EmailStr
    password: str = Field(min_length=1, max_length=128)
    code: str = Field(default="", max_length=40)


class MfaCode(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: str = Field(min_length=6, max_length=40)

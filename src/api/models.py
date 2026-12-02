# =============================================================================
# src/api/models.py - Pydantic schemas cho SIEM API (Giai đoạn 3)
# =============================================================================

from pydantic import BaseModel, EmailStr, Field
from typing import Optional, List, Dict, Any
from datetime import datetime


# -----------------------------------------------------------------------------
# Auth schemas
# -----------------------------------------------------------------------------
class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"


class TokenData(BaseModel):
    username: Optional[str] = None
    org_id: Optional[int] = None


class UserLogin(BaseModel):
    username: str
    password: str


class UserRegister(BaseModel):
    username: str
    email: EmailStr
    password: str
    org_slug: Optional[str] = None


class UserOut(BaseModel):
    id: int
    username: str
    email: str
    role: str
    org_id: int
    org_name: str
    is_active: bool

    class Config:
        from_attributes = True


# -----------------------------------------------------------------------------
# Organization schemas
# -----------------------------------------------------------------------------
class OrganizationBase(BaseModel):
    name: str
    slug: str
    plan: str = "starter"


class OrganizationCreate(OrganizationBase):
    pass


class OrganizationOut(OrganizationBase):
    id: int
    status: str
    created_at: datetime

    class Config:
        from_attributes = True


# -----------------------------------------------------------------------------
# Quota schemas
# -----------------------------------------------------------------------------
class QuotaBase(BaseModel):
    daily_log_limit: int = Field(default=100000, ge=0)
    daily_alert_limit: int = Field(default=1000, ge=0)
    retention_days: int = Field(default=30, ge=1)


class QuotaOut(QuotaBase):
    id: int
    org_id: int
    updated_at: datetime

    class Config:
        from_attributes = True


# -----------------------------------------------------------------------------
# Event schemas
# -----------------------------------------------------------------------------
class EventBase(BaseModel):
    timestamp_utc: datetime
    source_node: Optional[str] = None
    log_type: Optional[str] = None
    src_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_ip: Optional[str] = None
    dst_port: Optional[int] = None
    user_name: Optional[str] = None
    action: Optional[str] = None
    status: Optional[str] = None
    uri: Optional[str] = None
    predicted_class: Optional[str] = None
    confidence: Optional[float] = None
    reason: Optional[str] = None
    raw_message: Optional[str] = None


class EventCreate(EventBase):
    pass


class EventOut(EventBase):
    id: int
    org_id: int
    minio_object_name: Optional[str] = None
    created_at: datetime

    class Config:
        from_attributes = True


# -----------------------------------------------------------------------------
# Usage / Stats schemas
# -----------------------------------------------------------------------------
class DailyUsageOut(BaseModel):
    log_date: str
    total_logs: int
    alert_logs: int


class StatsOut(BaseModel):
    total_events: int
    normal_count: int
    scan_probe_count: int
    real_attack_count: int
    top_source_ips: List[Dict[str, Any]]
    events_by_hour: List[Dict[str, Any]]


# -----------------------------------------------------------------------------
# API Key schemas
# -----------------------------------------------------------------------------
class ApiKeyCreate(BaseModel):
    name: str


class ApiKeyOut(BaseModel):
    id: int
    name: str
    key: str  # chỉ trả về lúc tạo
    is_active: bool
    created_at: datetime

    class Config:
        from_attributes = True


class ApiKeyList(BaseModel):
    id: int
    name: str
    is_active: bool
    last_used_at: Optional[datetime]
    created_at: datetime

    class Config:
        from_attributes = True


# -----------------------------------------------------------------------------
# Device schemas
# -----------------------------------------------------------------------------
class DeviceBase(BaseModel):
    name: str
    device_type: str
    ip_address: str
    syslog_port: int = Field(default=514, ge=1, le=65535)
    syslog_protocol: str = Field(default="UDP", pattern="^(UDP|TCP|TLS)$")
    config: Optional[Dict[str, Any]] = None


class DeviceCreate(DeviceBase):
    pass


class DeviceUpdate(BaseModel):
    name: Optional[str] = None
    device_type: Optional[str] = None
    ip_address: Optional[str] = None
    syslog_port: Optional[int] = Field(default=None, ge=1, le=65535)
    syslog_protocol: Optional[str] = Field(default=None, pattern="^(UDP|TCP|TLS)$")
    status: Optional[str] = None
    is_active: Optional[bool] = None
    config: Optional[Dict[str, Any]] = None


class DeviceOut(DeviceBase):
    id: int
    org_id: int
    status: str
    last_heartbeat: Optional[datetime] = None
    total_events: int
    alert_events: int
    is_active: bool
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


class DeviceHeartbeatOut(BaseModel):
    id: int
    device_id: int
    timestamp_utc: datetime
    status: str
    message: Optional[str] = None
    created_at: datetime

    class Config:
        from_attributes = True


class DeviceStatusUpdate(BaseModel):
    status: str
    message: Optional[str] = None


# -----------------------------------------------------------------------------
# Standard Rules schemas
# -----------------------------------------------------------------------------
class StandardRuleBase(BaseModel):
    rule_name: str
    rule_type: str
    pattern: str
    technique: Optional[str] = None
    predicted_class: str
    confidence: float = Field(default=0.90, ge=0, le=1)
    description: Optional[str] = None


class StandardRuleCreate(StandardRuleBase):
    pass


class StandardRuleUpdate(BaseModel):
    rule_name: Optional[str] = None
    rule_type: Optional[str] = None
    pattern: Optional[str] = None
    technique: Optional[str] = None
    predicted_class: Optional[str] = None
    confidence: Optional[float] = Field(default=None, ge=0, le=1)
    description: Optional[str] = None
    is_active: Optional[bool] = None


class StandardRuleOut(StandardRuleBase):
    id: int
    is_active: bool
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


# -----------------------------------------------------------------------------
# User Detection Rules schemas
# -----------------------------------------------------------------------------
class UserDetectionRuleBase(BaseModel):
    rule_name: str
    rule_type: str
    pattern: str
    threshold_value: Optional[int] = Field(default=None, ge=1)
    window_sec: Optional[int] = Field(default=15, ge=1)
    technique: Optional[str] = None
    predicted_class: str
    confidence: float = Field(default=0.85, ge=0, le=1)
    description: Optional[str] = None


class UserDetectionRuleCreate(UserDetectionRuleBase):
    pass


class UserDetectionRuleUpdate(BaseModel):
    rule_name: Optional[str] = None
    rule_type: Optional[str] = None
    pattern: Optional[str] = None
    threshold_value: Optional[int] = Field(default=None, ge=1)
    window_sec: Optional[int] = Field(default=None, ge=1)
    technique: Optional[str] = None
    predicted_class: Optional[str] = None
    confidence: Optional[float] = Field(default=None, ge=0, le=1)
    description: Optional[str] = None
    is_active: Optional[bool] = None


class UserDetectionRuleOut(UserDetectionRuleBase):
    id: int
    org_id: int
    threshold_value: Optional[int] = None
    window_sec: Optional[int] = None
    is_active: bool
    created_by: Optional[int] = None
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True

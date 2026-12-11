"""
Schematy walidacji i serializacji Pydantic v2 dla systemu miniSIEM (app/schemas/siem.py).

Gotowy wzorzec w starterze:
- Schematy `HostCreate`, `HostUpdate`, `HostResponse` (przykład użycia `Field`, `Literal[...]`,
  `@field_validator` z modułem `ipaddress` oraz `ConfigDict(from_attributes=True)`).

TODO (Etap 1):
Wzorując się na schematach `Host*`, zaimplementuj pozostałe schematy (`IOCCreate`, `IOCUpdate`,
`IOCResponse`, `TelemetryResponse`, `LogFetchResponse`, `AlertResponse`) zgodnie z kontraktem
w `miniSIEM_specyfikacja.md` (Sekcja 3.2).
"""
import ipaddress
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


# =====================================================================
# 1. WZORZEC GOTOWY: Schematy dla monitorowanych maszyn (Host)
# =====================================================================

class HostCreate(BaseModel):
    hostname: str = Field(..., min_length=2, max_length=100)
    ip_address: str
    os_type: Literal["WINDOWS", "LINUX", "MACOS"] = "WINDOWS"
    connection_mode: Literal["LOCAL", "SSH"] = "LOCAL"
    ssh_user: str | None = Field(default=None, max_length=64)
    ssh_port: int = Field(default=22, ge=1, le=65535)
    is_active: bool = True

    @field_validator("ip_address")
    @classmethod
    def validate_ip_address(cls, value: str) -> str:
        """Waliduje i normalizuje adres IPv4/IPv6 (ValueError -> HTTP 422 w FastAPI)."""
        return str(ipaddress.ip_address(value.strip()))


class HostUpdate(BaseModel):
    hostname: str | None = Field(default=None, min_length=2, max_length=100)
    ip_address: str | None = None
    os_type: Literal["WINDOWS", "LINUX", "MACOS"] | None = None
    connection_mode: Literal["LOCAL", "SSH"] | None = None
    ssh_user: str | None = Field(default=None, max_length=64)
    ssh_port: int | None = Field(default=None, ge=1, le=65535)
    is_active: bool | None = None

    @field_validator("ip_address")
    @classmethod
    def validate_ip_address(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return str(ipaddress.ip_address(value.strip()))


class HostResponse(BaseModel):
    id: int
    hostname: str
    ip_address: str
    os_type: str
    connection_mode: str
    ssh_user: str | None
    ssh_port: int
    is_active: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


# =====================================================================
# 2. Schematy Rejestru Reputacji Adresów IP — IOCCreate, IOCUpdate, IOCResponse
# =====================================================================

class IOCCreate(BaseModel):
    """Schemat wejściowy tworzenia nowego wpisu w rejestrze reputacji IP (`IPRegistry`)."""

    ip_address: str
    status: Literal["TRUSTED", "BANNED", "UNKNOWN"] = "UNKNOWN"
    notes: str | None = Field(default=None, max_length=255)

    @field_validator("ip_address")
    @classmethod
    def validate_ip_address(cls, value: str) -> str:
        """Waliduje i normalizuje adres IPv4/IPv6 (odrzuca wstrzyknięcia komend przez HTTP 422)."""
        return str(ipaddress.ip_address(value.strip()))


class IOCUpdate(BaseModel):
    """Schemat częściowej aktualizacji statusu lub notatki dla istniejącego wpisu IP."""

    status: Literal["TRUSTED", "BANNED", "UNKNOWN"] | None = None
    notes: str | None = Field(default=None, max_length=255)


class IOCResponse(BaseModel):
    """Schemat wyjściowy wpisu rejestru reputacji IP serializowany z obiektu ORM."""

    id: int
    ip_address: str
    status: str
    notes: str | None
    last_seen: datetime

    model_config = ConfigDict(from_attributes=True)


# =====================================================================
# 3. Schematy telemetrii, potoku logów i alertów SOC
# =====================================================================

class TelemetryResponse(BaseModel):
    """Bieżące metryki kondycji maszyny zwracane do karty hosta w UI (bez tabeli ORM)."""

    host_id: int
    hostname: str
    os_type: str
    connection_mode: str
    cpu_percent: float = Field(..., ge=0.0, le=100.0)
    ram_percent: float = Field(..., ge=0.0, le=100.0)
    disk_percent: float = Field(..., ge=0.0, le=100.0)
    uptime: str
    status: Literal["OK", "WARNING", "OFFLINE"]
    checked_at: datetime


class LogFetchResponse(BaseModel):
    """Podsumowanie pojedynczego uruchomienia potoku pobrania, archiwizacji Parquet i analizy logów."""

    host_id: int
    fetched_records: int = Field(..., ge=0)
    archive_file: str | None = None  # None, gdy kolektor nie znalazł nowych zdarzeń
    alerts_created: int = Field(..., ge=0)


class AlertResponse(BaseModel):
    """Schemat wyjściowy pojedynczego incydentu bezpieczeństwa (`Alert`) dla tabeli i modala `raw_log`."""

    id: int
    host_id: int
    timestamp: datetime
    alert_type: str
    source_ip: str
    target_user: str
    severity: str
    message: str
    raw_log: str

    model_config = ConfigDict(from_attributes=True)

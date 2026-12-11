"""
Modele relacyjne SQLAlchemy 2.0 dla systemu miniSIEM (app/models/siem.py).

Gotowy wzorzec w starterze:
- `Host` (`hosts`) — rejestr monitorowanych maszyn (`LOCAL` / `SSH`; `WINDOWS` / `LINUX` / `MACOS`).

TODO (Etap 1):
Zaimplementuj 4 pozostałe modele ORM (`LogSource`, `LogArchive`, `IPRegistry`, `Alert`)
oraz relacje kaskadowe w modelu `Host` zgodnie z kontraktem w `miniSIEM_specyfikacja.md` (Sekcja 3.1).
"""
from datetime import datetime, timezone
from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utc_now() -> datetime:
    """Zwraca bieżący znacznik czasu UTC świadomy strefy czasowej."""
    return datetime.now(timezone.utc)


class Host(Base):
    """Wzorcowy model ORM monitorowanej maszyny (tabela `hosts`)."""

    __tablename__ = "hosts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    hostname: Mapped[str] = mapped_column(String(100), nullable=False)
    ip_address: Mapped[str] = mapped_column(String(45), index=True, nullable=False)
    os_type: Mapped[str] = mapped_column(String(20), nullable=False)  # WINDOWS | LINUX | MACOS
    connection_mode: Mapped[str] = mapped_column(String(20), nullable=False, default="LOCAL")  # LOCAL | SSH
    ssh_user: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ssh_port: Mapped[int] = mapped_column(Integer, nullable=False, default=22)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    # Relacje kaskadowe: usunięcie maszyny automatycznie usuwa powiązany stan źródła, archiwa i alerty
    log_source: Mapped["LogSource | None"] = relationship(
        back_populates="host",
        cascade="all, delete-orphan",
        uselist=False,  # Relacja 1:1 — jedna maszyna ma maksymalnie jeden znacznik przyrostowy
    )
    log_archives: Mapped[list["LogArchive"]] = relationship(
        back_populates="host",
        cascade="all, delete-orphan",
    )
    alerts: Mapped[list["Alert"]] = relationship(
        back_populates="host",
        cascade="all, delete-orphan",
    )


class LogSource(Base):
    """Stan przyrostowego pobierania logów dla monitorowanej maszyny (tabela `log_sources`)."""

    __tablename__ = "log_sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    # unique=True wymusza pojedynczy stan poboru (kursor czasowy) dla danego hosta
    host_id: Mapped[int] = mapped_column(
        ForeignKey("hosts.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )
    log_type: Mapped[str] = mapped_column(String(30), nullable=False, default="security")
    # Znacznik UTC ostatniego udanego pobrania; None oznacza pierwsze uruchomienie kolektora
    last_fetch: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    host: Mapped["Host"] = relationship(back_populates="log_source")


class LogArchive(Base):
    """Rejestr archiwalnych plików Apache Parquet w `backend/storage/` (tabela `log_archives`)."""

    __tablename__ = "log_archives"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    host_id: Mapped[int] = mapped_column(
        ForeignKey("hosts.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    # Sama nazwa pliku w STORAGE_DIR (bez pełnej ścieżki) — weryfikowana później przed Path Traversal
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    record_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    host: Mapped["Host"] = relationship(back_populates="log_archives")


class IPRegistry(Base):
    """Rejestr reputacji adresów IP (tabela `ip_registry`)."""

    __tablename__ = "ip_registry"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    # String(45) mieści zarówno IPv4, jak i pełny adres IPv6
    ip_address: Mapped[str] = mapped_column(String(45), unique=True, index=True, nullable=False)
    # Status nadawany ręcznie (ADMIN) lub automatycznie przez silnik korelacji (np. auto-ban CROSS_HOST_ATTACK)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="UNKNOWN")  # TRUSTED | BANNED | UNKNOWN
    notes: Mapped[str | None] = mapped_column(String(255), nullable=True)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class Alert(Base):
    """Wykryte incydenty bezpieczeństwa prezentowane w panelu SOC (tabela `alerts`)."""

    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    host_id: Mapped[int] = mapped_column(
        ForeignKey("hosts.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    # Indeksowane pola timestamp, source_ip i severity przyspieszają filtrowanie oraz korelację międzyhostową
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True, nullable=False)
    alert_type: Mapped[str] = mapped_column(String(5from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text  # noqa: F401
from sqlalchemy.orm import Mapped, mapped_column, relationship  # noqa: F4010), nullable=False)
    source_ip: Mapped[str] = mapped_column(String(45), index=True, nullable=False)
    # Dane niezaufane (kontrolowane przez atakującego) — bezpiecznie renderowane w UI przez textContent
    target_user: Mapped[str] = mapped_column(String(100), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), index=True, nullable=False)  # INFO | WARNING | CRITICAL
    message: Mapped[str] = mapped_column(String(500), nullable=False)
    # Pełny, niemodyfikowany wpis z dziennika systemu operacyjnego do podglądu w oknie modalnym
    raw_log: Mapped[str] = mapped_column(Text, nullable=False)

    host: Mapped["Host"] = relationship(back_populates="alerts")

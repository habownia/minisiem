"""
Serwis lokalnego i zdalnego odczytu telemetrii oraz dzienników zdarzeń (`LogCollector`).

Szczegółowe kontrakty metod, formaty zapytań systemowych oraz struktura zwracanych rekordów
znajdują się w dokumencie `miniSIEM_specyfikacja.md` (Sekcja 3.3 oraz Etapy 2–3).
"""
import json
import os
import re
import subprocess
import time
from datetime import datetime

import psutil

from app.core.config import (  # noqa: F401
    SSH_DEFAULT_USER,
    SSH_KEY_FILE,
    SSH_PASSWORD,
    SSH_TIMEOUT,
    TELEMETRY_WARN_CPU,
    TELEMETRY_WARN_DISK,
    TELEMETRY_WARN_RAM,
)
from app.models.siem import Host, utc_now
from app.services.remote_client import RemoteClient


class LogCollector:
    """Obsługuje bezpieczne komendy lokalne, odczyt telemetrii (LOCAL/SSH) oraz pobieranie i normalizację logów."""

    # TODO (Etap 3): Zdefiniuj skompilowane wyrażenia regularne dla komunikatów SSH oraz sudo
    # zgodnie z wymaganiami w `miniSIEM_specyfikacja.md` (Sekcja 3.3 i Etap 3).
    LINUX_PATTERNS: dict[str, re.Pattern[str]] = {}

    # =========================================================================
    # ETAP 2: BEZPIECZNE URUCHAMIANIE PROCESÓW LOKALNYCH I TELEMETRIA (LOCAL/SSH)
    # =========================================================================

    @staticmethod
    def run_local_command(args: list[str], timeout: int = 15) -> tuple[str, str]:
        """
        Uruchamia proces lokalny bez udziału powłoki systemowej z limitem czasu `timeout` (OWASP A05:2025).
        Zwraca krotkę `(stdout, stderr)` z oczyszczonymi białymi znakami na końcach; błąd uruchomienia
        lub przekroczenie limitu czasu nie rzuca wyjątku, tylko daje pusty `stdout` i opis w `stderr`.
        """
        if not args:
            return "", "Nie podano polecenia do uruchomienia."
        try:
            result = subprocess.run(
                args,
                shell=False,  # Argumenty trafiają wprost do procesu, więc znaki typu & | ; nie są interpretowane
                stdin=subprocess.DEVNULL,  # Proces nie zawiśnie, czekając na dane z klawiatury
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",  # Niepoprawne bajty zamienia na znak zastępczy zamiast rzucać UnicodeDecodeError
                timeout=timeout,
                check=False,  # Niezerowy kod wyjścia oceniamy na podstawie stderr, a nie wyjątku
            )
        except subprocess.TimeoutExpired:
            return "", f"Przekroczono limit czasu ({timeout} s) polecenia: {args[0]}"
        except (OSError, ValueError) as exc:  # OSError: brak programu lub uprawnień, ValueError: np. bajt NUL w argumencie
            return "", f"Nie udało się uruchomić polecenia {args[0]}: {exc}"
        return result.stdout.strip(), result.stderr.strip()

    @staticmethod
    def run_local_powershell(ps_script: str, timeout: int = 15) -> tuple[str, str]:
        """
        Uruchamia skrypt PowerShell na lokalnym hoście Windows bezpośrednio przez proces `powershell`
        (bez `cmd.exe`), w trybie nieinteraktywnym i z wymuszonym kodowaniem wyjścia UTF-8.
        """
        full_script = (
            "$ProgressPreference = 'SilentlyContinue'; "  # Wyłącza paski postępu, które zaśmiecałyby wyjście
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "  # Domyślna strona kodowa psułaby polskie znaki
            f"{ps_script}"
        )
        return LogCollector.run_local_command(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", full_script],
            timeout=timeout,
        )

    @staticmethod
    def _format_uptime(seconds: float) -> str:
        """Zamienia liczbę sekund na czytelny czas pracy, np. `3d 4h 12m`."""
        minutes_total = max(0, int(seconds)) // 60
        hours_total, minutes = divmod(minutes_total, 60)
        days, hours = divmod(hours_total, 24)
        return f"{days}d {hours}h {minutes}m" if days else f"{hours}h {minutes}m"

    @staticmethod
    def _read_local_metrics() -> dict[str, float]:
        """Odczytuje przez `psutil` metryki maszyny, na której działa backend."""
        if psutil.WINDOWS:
            system_disk = os.environ.get("SystemDrive", "C:") + "\\"
        elif psutil.MACOS and os.path.isdir("/System/Volumes/Data"):
            system_disk = "/System/Volumes/Data"
        else:
            system_disk = "/"
        try:
            return {
                # Bez interwału pierwsze wywołanie cpu_percent() zawsze zwraca 0.0
                "cpu": psutil.cpu_percent(interval=0.5),
                "ram": psutil.virtual_memory().percent,
                "disk": psutil.disk_usage(system_disk).percent,
                "uptime": time.time() - psutil.boot_time(),
            }
        except (psutil.Error, OSError) as exc:
            raise RuntimeError(f"Nie udało się odczytać lokalnej telemetrii: {exc}") from exc

    @staticmethod
    def collect_host_telemetry(host: Host) -> dict:
        """
        Pobiera metryki zasobów maszyny `host` kanałem `LOCAL` lub `SSH`, wyznacza status
        względem progów `TELEMETRY_WARN_*` i zwraca słownik zgodny z `TelemetryResponse`.
        W razie błędu komunikacji SSH zgłasza `ConnectionError` lub `RuntimeError`.
        """
        telemetry = {
            "host_id": host.id,
            "hostname": host.hostname,
            "os_type": host.os_type,
            "connection_mode": host.connection_mode,
            "cpu_percent": 0.0,
            "ram_percent": 0.0,
            "disk_percent": 0.0,
            "uptime": "-",
            "status": "OFFLINE",
            "checked_at": utc_now(),
        }
        if not host.is_active:
            return telemetry  # Z maszyną oznaczoną jako nieaktywna w ogóle się nie łączymy

        if host.connection_mode == "SSH":
            raise NotImplementedError("TODO (Etap 2): Zaimplementuj odczyt telemetrii przez SSH.")
        else:
            metrics = LogCollector._read_local_metrics()

        # Ograniczenie do 0-100 chroni przed odrzuceniem odpowiedzi przez walidację TelemetryResponse
        cpu, ram, disk = (round(min(100.0, max(0.0, metrics[key])), 1) for key in ("cpu", "ram", "disk"))
        is_overloaded = cpu > TELEMETRY_WARN_CPU or ram > TELEMETRY_WARN_RAM or disk > TELEMETRY_WARN_DISK
        telemetry.update(
            cpu_percent=cpu,
            ram_percent=ram,
            disk_percent=disk,
            uptime=LogCollector._format_uptime(metrics["uptime"]),
            status="WARNING" if is_overloaded else "OK",
            checked_at=utc_now(),
        )
        return telemetry

    # =========================================================================
    # ETAP 3: BUDOWANIE ZAPYTAŃ DO DZIENNIKÓW SYSTEMOWYCH
    # =========================================================================

    @staticmethod
    def build_windows_4625_ps_query(last_fetch: datetime | None = None, max_initial: int = 30) -> str:
        """
        TODO (Etap 3):
        Zwraca zapytanie PowerShell pobierające zdarzenia `Event ID 4625` z dziennika `Security`
        (niezależnie od wersji językowej Windows) i serializujące wynik do JSON zgodnie
        z kontraktem w `miniSIEM_specyfikacja.md` (Sekcja 3.3).
        """
        _ = (last_fetch, max_initial)
        raise NotImplementedError("TODO (Etap 3): Zaimplementuj LogCollector.build_windows_4625_ps_query.")

    @staticmethod
    def build_linux_journalctl_args(last_fetch: datetime | None = None, use_sudo: bool = False) -> list[str]:
        """
        TODO (Etap 3):
        Zwraca listę argumentów wywołania `journalctl` dla usług SSH w formacie JSON Lines
        z filtrem czasu od `last_fetch` (UTC) zgodnie z kontraktem w Sekcji 3.3 specyfikacji.
        """
        _ = (last_fetch, use_sudo)
        raise NotImplementedError("TODO (Etap 3): Zaimplementuj LogCollector.build_linux_journalctl_args.")

    @staticmethod
    def build_macos_log_args(last_fetch: datetime | None = None) -> list[str]:
        """
        TODO (Etap 3 — wymagane w przypadku monitorowania maszyny MACOS):
        Zwraca listę argumentów wywołania systemowego narzędzia dziennika zdarzeń macOS
        dla usług uwierzytelniania (SSH / sudo) z filtrem czasu od `last_fetch`
        zgodnie z kontraktem w Sekcji 3.3 specyfikacji.
        """
        _ = last_fetch
        return []

    # =========================================================================
    # ETAP 3: PARSOWANIE I PRZYROSTOWE POBIERANIE LOGÓW
    # =========================================================================

    @staticmethod
    def parse_ssh_message(message: str, timestamp: datetime, raw_entry: str | None = None) -> dict | None:
        """
        TODO (Etap 3):
        Rozpoznaje incydent uwierzytelnienia SSH / sudo na podstawie `LINUX_PATTERNS`
        i zwraca znormalizowany słownik 6 pól (Sekcja 3.3 specyfikacji) lub `None`.
        """
        _ = (message, timestamp, raw_entry)
        return None

    @staticmethod
    def parse_windows_json_output(stdout: str) -> list[dict]:
        """
        TODO (Etap 3):
        Przetwarza wyjście JSON z `build_windows_4625_ps_query` na listę znormalizowanych
        słowników 6 pól zgodnie z kontraktem w Sekcji 3.3 specyfikacji.
        """
        if not stdout or not stdout.strip():
            return []
        _ = json
        return []

    @staticmethod
    def collect_host_logs(
        host: Host,
        last_fetch: datetime | None = None,
        ssh_client: RemoteClient | None = None,
    ) -> list[dict]:
        """
        TODO (Etap 3):
        Pobiera przyrostowo zdarzenia bezpieczeństwa z maszyny `host` (`LOCAL` lub `SSH`,
        odpowiednio dla `WINDOWS`, `LINUX`, `MACOS`) od czasu `last_fetch` i zwraca
        znormalizowaną listę słowników zgodną z Sekcją 3.3 specyfikacji.
        Wskazówka: przy wywołaniu zdalnym `RemoteClient.run(...)` łącz listę argumentów
        za pomocą `shlex.join(args)`, aby bezpiecznie zachować argumenty ze spacjami.
        """
        _ = (host, last_fetch, ssh_client)
        return []

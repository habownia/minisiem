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

from app.core.config import (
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

# Jedno polecenie = jedna sesja SSH; kolejność linii wyjścia odpowiada `_parse_linux_metrics`.
# /proc/stat czytamy dwa razy, bo zawiera liczniki od startu systemu, a obciążenie CPU to ich przyrost.
LINUX_METRICS_COMMAND: str = (
    "head -n 1 /proc/stat; sleep 1; head -n 1 /proc/stat; "
    "grep -E '^(MemTotal|MemAvailable):' /proc/meminfo; "
    "df -P / | tail -n 1; "
    "cat /proc/uptime"
)

# Na macOS `/` to mała partycja systemowa tylko do odczytu, a dane leżą na /System/Volumes/Data.
MACOS_METRICS_COMMAND: str = (
    "top -l 2 -n 0 -s 1 | grep 'CPU usage' | tail -n 1; "  # Pierwsza próbka `top` jest niemiarodajna
    "sysctl -n hw.memsize; "
    "vm_stat; "
    "(df -P /System/Volumes/Data 2>/dev/null || df -P /) | tail -n 1; "
    "sysctl -n kern.boottime; "
    "date +%s"
)

# Klasy CIM mają te same nazwy w każdej wersji językowej Windows (w odróżnieniu od liczników Get-Counter).
WINDOWS_METRICS_SCRIPT: str = (
    "$ErrorActionPreference = 'Stop'; "
    "$os = Get-CimInstance Win32_OperatingSystem; "
    "$cpu = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average; "
    "$disk = Get-CimInstance Win32_LogicalDisk -Filter \"DeviceID='$($os.SystemDrive)'\"; "
    "@{ cpu = [double]$cpu; "
    "ram = [double](100 * (1 - $os.FreePhysicalMemory / $os.TotalVisibleMemorySize)); "
    "disk = [double](100 * (1 - $disk.FreeSpace / $disk.Size)); "
    "uptime = [double]((Get-Date) - $os.LastBootUpTime).TotalSeconds } | ConvertTo-Json -Compress"
)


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
    def _parse_linux_metrics(stdout: str) -> dict[str, float]:
        """Wylicza metryki z wyjścia `LINUX_METRICS_COMMAND` (6 linii w stałej kolejności)."""
        cpu_before, cpu_after, mem_total, mem_available, disk, uptime = stdout.splitlines()

        # Linia "cpu user nice system idle iowait irq softirq steal guest ..."; guest jest już wliczony w user
        before = [int(value) for value in cpu_before.split()[1:9]]
        after = [int(value) for value in cpu_after.split()[1:9]]
        deltas = [new - old for old, new in zip(before, after, strict=True)]
        idle = deltas[3] + deltas[4]  # idle + iowait = czas, w którym procesor nie pracował
        total = sum(deltas)

        return {
            "cpu": 100 * (1 - idle / total) if total > 0 else 0.0,
            # MemAvailable uwzględnia zwalnialną pamięć podręczną, dlatego jest miarodajniejsze niż MemFree
            "ram": 100 * (1 - int(mem_available.split()[1]) / int(mem_total.split()[1])),
            "disk": float(disk.split()[4].rstrip("%")),  # 5. kolumna `df -P` to procent zajętości
            "uptime": float(uptime.split()[0]),
        }

    @staticmethod
    def _parse_macos_metrics(stdout: str) -> dict[str, float]:
        """Wylicza metryki z wyjścia `MACOS_METRICS_COMMAND`."""
        lines = stdout.splitlines()
        vm_stat = "\n".join(lines[2:-3])  # Środkowe linie to vm_stat, 3 ostatnie to df, boottime i date

        def search(pattern: str, text: str) -> float:
            match = re.search(pattern, text)
            if match is None:
                raise ValueError(f"Brak wartości dla wzorca {pattern}")
            return float(match.group(1))

        # vm_stat podaje liczbę stron pamięci, więc mnożymy ją przez rozmiar strony (4 KB Intel / 16 KB Apple Silicon)
        page_size = search(r"page size of (\d+) bytes", vm_stat)
        free_pages = search(r"Pages free:\s+(\d+)", vm_stat) + search(r"Pages inactive:\s+(\d+)", vm_stat)

        return {
            "cpu": 100 - search(r"([\d.]+)% idle", lines[0]),
            "ram": 100 * (1 - free_pages * page_size / int(lines[1])),
            "disk": float(lines[-3].split()[4].rstrip("%")),
            "uptime": float(lines[-1]) - search(r"\bsec = (\d+)", lines[-2]),
        }

    @staticmethod
    def _parse_windows_metrics(stdout: str) -> dict[str, float]:
        """Odczytuje metryki z obiektu JSON zwróconego przez `WINDOWS_METRICS_SCRIPT`."""
        data = json.loads(stdout)
        return {key: float(data[key]) for key in ("cpu", "ram", "disk", "uptime")}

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
    def _read_remote_metrics(host: Host) -> dict[str, float]:
        """Odczytuje metryki zdalnej maszyny w jednej sesji SSH (poświadczenia wyłącznie z `.env`)."""
        with RemoteClient(
            host=host.ip_address,
            user=host.ssh_user or SSH_DEFAULT_USER,
            port=host.ssh_port,
            password=SSH_PASSWORD,
            key_file=SSH_KEY_FILE,
            timeout=SSH_TIMEOUT,
        ) as ssh:
            # RemoteClient nie rzuca wyjątku przy nieudanym połączeniu, tylko zapisuje opis w last_error
            if not ssh.is_connected:
                raise ConnectionError(ssh.last_error or "Nie udało się nawiązać połączenia SSH.")

            if host.os_type == "WINDOWS":
                stdout, stderr = ssh.run_ps(WINDOWS_METRICS_SCRIPT)
                parser = LogCollector._parse_windows_metrics
            elif host.os_type == "MACOS":
                stdout, stderr = ssh.run(MACOS_METRICS_COMMAND)
                parser = LogCollector._parse_macos_metrics
            else:
                stdout, stderr = ssh.run(LINUX_METRICS_COMMAND)
                parser = LogCollector._parse_linux_metrics

        if stdout is None:  # RemoteClient zwraca None, gdy polecenie przerwano (zwykle przez limit czasu, bez opisu)
            raise RuntimeError(f"Przerwano odczyt telemetrii przez SSH (limit czasu: {SSH_TIMEOUT} s). {stderr}")
        if not stdout:
            raise RuntimeError(f"Zdalna maszyna nie zwróciła telemetrii: {(stderr or 'brak danych')[:200]}")
        try:
            return parser(stdout)
        except (ValueError, KeyError, IndexError, TypeError, ZeroDivisionError) as exc:
            # Najczęstsza przyczyna: os_type w konfiguracji nie zgadza się z systemem zdalnej maszyny
            raise RuntimeError(
                f"Nieoczekiwany format telemetrii (sprawdź, czy system maszyny to {host.os_type})."
            ) from exc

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
            metrics = LogCollector._read_remote_metrics(host)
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

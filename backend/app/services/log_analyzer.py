"""
Serwis archiwizacji dowodowej Apache Parquet oraz wielowarstwowej korelacji SOC w `pandas` (`LogAnalyzer`).

Szczegółowe wymagania bezpieczeństwa i reguły detekcji incydentów znajdują się w dokumencie
`miniSIEM_specyfikacja.md` (Sekcja 3.3, Etap 3 oraz Etap 4).
"""
from datetime import datetime, timedelta
# from datetime import datetime, timedelta, timezone
from pathlib import Path
import pandas as pd
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import STORAGE_DIR
from app.models.siem import Alert, IPRegistry, utc_now

EXPECTED_COLUMNS: list[str] = [
    "timestamp",
    "source_ip",
    "alert_type",
    "target_user",
    "message",
    "raw_log",
]

BRUTE_FORCE_THRESHOLD: int = 5
BRUTE_FORCE_WINDOW_MINUTES: int = 5
PRIVILEGED_USERS: set[str] = {"root", "admin", "administrator"}
PRIVILEGED_ATTEMPT_THRESHOLD: int = 3
CROSS_HOST_WINDOW_MINUTES: int = 30
IGNORED_LOCAL_SOURCES: set[str] = {"", "-", "LOCAL", "LOCAL_CONSOLE"}


class LogAnalyzer:
    """Zarządza archiwami Apache Parquet w `STORAGE_DIR` oraz korelacją incydentów w `pandas`."""

    @staticmethod
    def resolve_safe_storage_path(filename: str) -> Path:
        """
        TODO (Etap 3 — Ochrona przed Path Traversal, OWASP A01:2025):
        Wyznacza kanoniczną ścieżkę pliku wewnątrz `STORAGE_DIR` (`resolve()`) i weryfikuje
        za pomocą `is_relative_to(STORAGE_DIR)`, że ścieżka nie wychodzi poza katalog archiwum.
        W przypadku pustej lub niedozwolonej nazwy zgłasza `ValueError`.
        """
        _ = (filename, STORAGE_DIR)
        raise NotImplementedError("TODO (Etap 3): Zaimplementuj LogAnalyzer.resolve_safe_storage_path.")

    @staticmethod
    def save_logs_to_parquet(records: list[dict], host_id: int) -> tuple[str, int]:
        """
        TODO (Etap 3):
        Zapisuje niepustą listę znormalizowanych zdarzeń do skompresowanego pliku `.parquet`
        w `STORAGE_DIR` o schemacie `EXPECTED_COLUMNS`. Zwraca `(filename, record_count)`
        lub `("", 0)` dla pustej paczki.
        """
        _ = (records, host_id)
        return "", 0

    @staticmethod
    def load_logs_from_parquet(filename: str) -> pd.DataFrame:
        """
        TODO (Etap 3):
        Weryfikuje ścieżkę przez `resolve_safe_storage_path` i wczytuje plik `.parquet` do `pd.DataFrame`.
        """
        _ = filename
        return pd.DataFrame(columns=EXPECTED_COLUMNS)

    @staticmethod
    def _sync_ip_registry(
        db: Session,
        unique_ips: list[str],
        now_utc: datetime,
    ) -> dict[str, IPRegistry]:
        """Pobiera wpisy `IPRegistry` dla paczki IP, tworzy brakujące jako `UNKNOWN` i aktualizuje `last_seen`."""
        existing_rows = list(
            db.scalars(select(IPRegistry).where(IPRegistry.ip_address.in_(unique_ips))).all()  # Jedno zapytanie SQL zamiast N zapytań w pętli
        )
        ip_records: dict[str, IPRegistry] = {row.ip_address: row for row in existing_rows}  # Szybki słownik wyszukiwania po adresie IP

        for ip in unique_ips:
            if ip in ip_records:
                ip_records[ip].last_seen = now_utc
            else:
                new_entry = IPRegistry(ip_address=ip, status="UNKNOWN", last_seen=now_utc)
                db.add(new_entry)
                ip_records[ip] = new_entry

        db.flush()  # Wysyła INSERT/UPDATE do transakcji bez jej zamykania (commit robi endpoint)
        return ip_records

    @staticmethod
    def _build_alert(
        *,  # Wymusza przekazywanie argumentów po nazwie dla czytelności wywołań
        host_id: int,
        timestamp: datetime,
        alert_type: str,
        source_ip: str,
        target_user: str,
        severity: str,
        message: str,
        raw_log: str,
    ) -> Alert:
        """Tworzy obiekt ORM `Alert` z zachowaniem limitów długości kolumn w bazie."""
        return Alert(
            host_id=host_id,
            timestamp=timestamp,
            alert_type=alert_type[:50],  # Przycięcie do limitu kolumny String(50) w bazie
            source_ip=source_ip[:45],  # Przycięcie do limitu kolumny String(45) (IPv4/IPv6)
            target_user=(target_user or "unknown")[:100],  # Zabezpieczenie przed pustą nazwą użytkownika
            severity=severity[:20],
            message=message[:500],
            raw_log=raw_log,
        )

    @staticmethod
    def analyze_parquet(db: Session, host_id: int, filename: str) -> list[Alert]:
        """
        Analizuje zapisany plik `.parquet` zgodnie z regułami Etapu 4:
        - odrzuca `IGNORED_LOCAL_SOURCES` i koreluje reputację IP z `IPRegistry`,
        - wykrywa `BRUTE_FORCE` w ruchomym oknie 5 min (`groupby` + `rolling`),
        - chroni konta uprzywilejowane (`PRIVILEGED_ACCOUNT_ATTACK`),
        - wykonuje korelację międzyhostową (`CROSS_HOST_ATTACK`) z automatyczną blokadą IP (`BANNED`).
        """
        df = LogAnalyzer.load_logs_from_parquet(filename)
        if df is None or df.empty:
            return []

        df = df.copy()  # Pracujemy na kopii, aby uniknąć ostrzeżenia SettingWithCopyWarning w pandas
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")  # Błędne daty zamienia na NaT zamiast rzucać wyjątek
        df = df.dropna(subset=["timestamp"])  # Usuwa wiersze z niepoprawną datą (NaT)
        if df.empty:
            return []

        for col in ("source_ip", "alert_type", "target_user", "message", "raw_log"):
            df[col] = df[col].fillna("").astype(str)  # Zamienia NaN/None na pusty napis przed operacjami .str
        df["source_ip"] = df["source_ip"].str.strip()
        df["target_user"] = df["target_user"].str.strip()

        # ~ oznacza logiczną negację maski (zostawiamy tylko rekordy spoza IGNORED_LOCAL_SOURCES)
        df = df[~df["source_ip"].isin(IGNORED_LOCAL_SOURCES)].copy()
        if df.empty:
            return []

        # kind="mergesort" zachowuje kolejność zdarzeń o identycznym timestamp; reset_index porządkuje indeksy 0..N-1
        df = df.sort_values("timestamp", kind="mergesort").reset_index(drop=True)

        now_utc = utc_now()
        unique_ips = sorted(df["source_ip"].unique().tolist())
        ip_records = LogAnalyzer._sync_ip_registry(db, unique_ips, now_utc)

        # Wyciszenie fałszywych alarmów: zaufane adresy IP nie generują alertów ani korelacji
        trusted_ips = {
            ip for ip, rec in ip_records.items() if str(rec.status or "UNKNOWN").upper() == "TRUSTED"
        }
        df = df[~df["source_ip"].isin(trusted_ips)].copy()
        if df.empty:
            return []

        is_login_failure = df["alert_type"].str.upper() != "SUDO_USAGE"  # Zdarzenia SUDO_USAGE nie są nieudanymi logowaniami
        df["_attempt"] = is_login_failure.astype(int)  # 1 dla nieudanego logowania (wliczane do Brute-Force), 0 dla SUDO_USAGE
        df["_is_priv"] = (
            is_login_failure & df["target_user"].str.lower().isin(PRIVILEGED_USERS)
        ).astype(int)  # 1 tylko dla nieudanego logowania na konto z PRIVILEGED_USERS

        # Obliczenie liczby prób w ruchomym oknie czasowym (domyślnie 5 min) osobno dla każdego IP
        window_spec = f"{BRUTE_FORCE_WINDOW_MINUTES}min"
        ip_rolling = (
            df.groupby("source_ip", sort=False)  # sort=False zachowuje kolejność grup z posortowanego chronologicznie DataFrame
            .rolling(window_spec, on="timestamp")["_attempt"]  # Ruchome okno po kolumnie timestamp (zwraca MultiIndex [source_ip, timestamp])
            .sum()
        )
        priv_rolling = (
            df.groupby("source_ip", sort=False)
            .rolling(window_spec, on="timestamp")["_is_priv"]  # Sumuje w oknie 5 min tylko próby wymierzone w konta z PRIVILEGED_USERS
            .sum()
        )

        alerts: list[Alert] = []
        cross_host_delta = timedelta(minutes=CROSS_HOST_WINDOW_MINUTES)

        for ip, group_df in df.groupby("source_ip", sort=False):
            ip_str = str(ip)
            ip_rec = ip_records[ip_str]
            ip_status = str(ip_rec.status or "UNKNOWN").upper()

            # 0. Korelacja międzyhostowa (obustronne okno 30 min na innych maszynach) -> auto-ban BANNED + alert CRITICAL
            earliest_ts = group_df["timestamp"].iloc[0].to_pydatetime()
            latest_row = group_df.iloc[-1]  # Ostatni chronologicznie wpis tego IP w bieżącej paczce
            latest_ts = latest_row["timestamp"].to_pydatetime()
            cross_low = earliest_ts - cross_host_delta  # Dolna granica okna 30 min
            cross_high = latest_ts + cross_host_delta  # Górna granica (gdy starsze logi z hosta A pobrano po nowszych z hosta B)
            seen_on_other_host = db.scalars(
                select(Alert.id)  # Pobieramy tylko id + limit(1), bo sprawdzamy sam fakt istnienia alertu na innym hoście
                .where(
                    Alert.source_ip == ip_str,
                    Alert.host_id != host_id,
                    Alert.timestamp >= cross_low,
                    Alert.timestamp <= cross_high,
                )
                .limit(1)
            ).first()

            if seen_on_other_host is not None:
                ip_rec.status = "BANNED"  # Automatyczna blokada wrogiego IP wykrytego na wielu maszynach
                ip_rec.last_seen = now_utc
                ip_status = "BANNED"  # Wszystkie zdarzenia tego IP w bieżącej paczce traktujemy od razu jako BANNED

            ip_counts = ip_rolling.loc[ip_str].to_numpy(dtype=int)  # Tablica 1D z liczbą prób w oknie 5 min dla każdego wiersza tego IP
            priv_counts = priv_rolling.loc[ip_str].to_numpy(dtype=int)  # Analogiczna tablica 1D dla prób na konta uprzywilejowane
            max_ip_count = int(ip_counts.max())
            max_priv_count = int(priv_counts.max())

            # 1. Reguła Brute-Force (>= 5 prób w oknie 5 min) -> zagregowany alert CRITICAL
            if max_ip_count >= BRUTE_FORCE_THRESHOLD:
                peak_row = group_df.iloc[int(ip_counts.argmax())]  # argmax() wskazuje pozycję wiersza z największą liczbą prób w oknie
                alerts.append(
                    LogAnalyzer._build_alert(
                        host_id=host_id,
                        timestamp=peak_row["timestamp"].to_pydatetime(),  # Konwersja pandas.Timestamp -> standardowy datetime Pythona dla SQLAlchemy
                        alert_type="BRUTE_FORCE",
                        source_ip=ip_str,
                        target_user=peak_row["target_user"],
                        severity="CRITICAL",
                        message=(
                            f"Wykryto atak Brute-Force: {max_ip_count} nieudanych prób logowania "
                            f"w oknie {BRUTE_FORCE_WINDOW_MINUTES} min z IP {ip_str}"
                        ),
                        raw_log=peak_row["raw_log"],
                    )
                )

            # 2. Reguła ochrony kont uprzywilejowanych (>= 3 prób w oknie 5 min) -> CRITICAL
            if max_priv_count >= PRIVILEGED_ATTEMPT_THRESHOLD:
                priv_peak_row = group_df.iloc[int(priv_counts.argmax())]  # Wiersz szczytowy ataku na konto z PRIVILEGED_USERS
                alerts.append(
                    LogAnalyzer._build_alert(
                        host_id=host_id,
                        timestamp=priv_peak_row["timestamp"].to_pydatetime(),
                        alert_type="PRIVILEGED_ACCOUNT_ATTACK",
                        source_ip=ip_str,
                        target_user=priv_peak_row["target_user"],
                        severity="CRITICAL",
                        message=(
                            f"Wykryto zmasowany atak na konto uprzywilejowane "
                            f"({priv_peak_row['target_user']}): {max_priv_count} prób "
                            f"w oknie {BRUTE_FORCE_WINDOW_MINUTES} min z IP {ip_str}"
                        ),
                        raw_log=priv_peak_row["raw_log"],
                    )
                )

            # 3. Pojedyncze zdarzenia poniżej progów (oraz SUDO_USAGE niezależnie od serii logowań)
            for _, row in group_df.iterrows():
                is_attempt = bool(row["_attempt"])
                is_priv = bool(row["_is_priv"])
                # Nieudane logowania powielone w zagregowanym alercie Brute-Force lub Privileged pomijamy
                if is_attempt and max_ip_count >= BRUTE_FORCE_THRESHOLD:
                    continue
                if is_priv and max_priv_count >= PRIVILEGED_ATTEMPT_THRESHOLD:
                    continue

                alert_type = (
                    "PRIVILEGED_ACCOUNT_ATTACK"
                    if is_priv
                    else (row["alert_type"] or "FAILED_LOGIN")
                )
                severity = "CRITICAL" if ip_status == "BANNED" else "WARNING"
                msg = (
                    row["message"]
                    or f"Zdarzenie bezpieczeństwa ({alert_type}) dla konta {row['target_user']} z IP {ip_str}"
                )
                alerts.append(
                    LogAnalyzer._build_alert(
                        host_id=host_id,
                        timestamp=row["timestamp"].to_pydatetime(),
                        alert_type=alert_type,
                        source_ip=ip_str,
                        target_user=row["target_user"],
                        severity=severity,
                        message=msg,
                        raw_log=row["raw_log"],
                    )
                )

            # 4. Wygenerowanie jawnego alertu korelacji międzyhostowej po wykryciu aktywności na innej maszynie
            if seen_on_other_host is not None:
                alerts.append(
                    LogAnalyzer._build_alert(
                        host_id=host_id,
                        timestamp=latest_ts,
                        alert_type="CROSS_HOST_ATTACK",
                        source_ip=ip_str,
                        target_user=latest_row["target_user"],
                        severity="CRITICAL",
                        message=(
                            f"Wykryto atak międzyhostowy (Cross-Host): IP {ip_str} atakowało "
                            f"inną maszynę w ostatnich {CROSS_HOST_WINDOW_MINUTES} min — adres zablokowany (BANNED)"
                        ),
                        raw_log=latest_row["raw_log"],
                    )
                )

        db.flush()  # Zapisuje też ewentualną automatyczną zmianę statusu na BANNED przed zwrotem listy alertów
        return alerts

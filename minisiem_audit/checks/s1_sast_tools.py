"""
Etap 1 (5 pkt): Analiza statyczna kodu Pythona gotowymi narzędziami SAST (Ruff + Bandit).

Uruchamiamy oba narzędzia na katalogu `backend/app/`, korzystając z bieżącego
środowiska Python (`sys.executable -m ...`), aby uniknąć problemów ze zmienną PATH.

Wybrane wykluczenia wynikają ze specyfiki projektu laboratoryjnego miniSIEM:
- B008: standardowy wzorzec FastAPI `Depends(...)` / `Query(...)` w wartościach domyślnych parametrów.
- S105/S106 wykluczone wyłącznie w plikach startowych (`config.py`, `auth.py`, `dependencies.py`),
  dzięki czemu zahardkodowane hasła SSH w kodzie studenta (`log_collector.py`, `routers/siem.py`)
  nadal zostaną wykryte przez Ruff!
- S507 (B507): `paramiko.AutoAddPolicy()` użyte celowo w środowisku laboratoryjnym (Vagrant/VM).
- S603/S607 (B404/B601/B603/B607): legalne użycie `subprocess.run(..., shell=False)` oraz
  `paramiko.exec_command()` w kolektorze telemetrii i logów. Uwaga: niebezpieczne `shell=True`
  (S602 / B602) pozostaje AKTYWNE i natychmiast zgłosi błąd!
- E501: długość linii nie blokuje zaliczenia.
"""
import json
import subprocess
import sys
from pathlib import Path

from checks import StageReport

# Reguły Ruff: błędy składni/stylu (E), błędy logiczne (F), dobre praktyki bugbear (B)
# oraz reguły bezpieczeństwa z zestawu flake8-bandit (S).
RUFF_IGNORE = "E501,B008,S101,S104,S507,S603,S607"

# Wykluczenia wyłącznie dla gotowych plików startera (ścieżki względne wobec backend/app/).
RUFF_PER_FILE_IGNORES = [
    "core/config.py:S105",
    "routers/auth.py:S105",
    "routers/auth.py:S106",
    "schemas/token.py:S105",
    "dependencies.py:S106",
    "dependencies.py:B904",
]

# Reguły Bandit pomijane wyłącznie ze względu na architekturę kolektora miniSIEM i środowisko VM.
BANDIT_SKIP = "B101,B104,B105,B106,B107,B404,B507,B601,B603,B607"


def _run_tool(
    args: list[str],
    cwd: Path | None = None,
) -> tuple[subprocess.CompletedProcess[str] | None, str | None]:
    """Bezpieczne uruchomienie narzędzia CLI jako podprocesu (shell=False)."""
    try:
        res = subprocess.run(
            args,
            cwd=cwd,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            shell=False,
        )
        return res, None
    except FileNotFoundError:
        return None, "Nie znaleziono narzędzia. Zainstaluj zależności z `minisiem_audit/requirements.txt`."
    except subprocess.TimeoutExpired:
        return None, "Przekroczono limit czasu wykonania narzędzia (60s)."


def _check_ruff(app_dir: Path, report: StageReport) -> None:
    cmd = [
        sys.executable,
        "-m",
        "ruff",
        "check",
        "--isolated",
        "--select",
        "E,F,B,S",
        "--ignore",
        RUFF_IGNORE,
        "--output-format",
        "concise",
    ]
    for rule in RUFF_PER_FILE_IGNORES:
        cmd.extend(["--per-file-ignores", rule])
    cmd.append(".")

    res, err = _run_tool(cmd, cwd=app_dir)
    if res is None:
        report.fail("Ruff (linter + dobre praktyki B + bezpieczeństwo S)", err or "Błąd uruchomienia `ruff`.")
        return

    if res.returncode == 0:
        report.ok("Ruff (reguły E, F, B oraz bezpieczeństwo S na backend/app/)")
        return

    lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
    if not lines and res.stderr.strip():
        lines = [res.stderr.strip()[:200]]
    preview = " | ".join(lines[:4])
    extra = f" (+{len(lines) - 4} więcej)" if len(lines) > 4 else ""
    report.fail(
        "Ruff (reguły E, F, B oraz bezpieczeństwo S na backend/app/)",
        f"Wykryto uwagi: {preview}{extra}",
    )


def _check_bandit(app_dir: Path, report: StageReport) -> None:
    cmd = [
        sys.executable,
        "-m",
        "bandit",
        "-r",
        str(app_dir),
        "-s",
        BANDIT_SKIP,
        "-f",
        "json",
        "-q",
    ]
    res, err = _run_tool(cmd)
    if res is None:
        report.fail("Bandit (skaner SAST dla Pythona)", err or "Błąd uruchomienia `bandit`.")
        return

    # Bandit zwraca kod 0 (brak problemów) lub 1 (znaleziono problemy); JSON trafia na stdout.
    try:
        data = json.loads(res.stdout or "{}")
        issues = data.get("results", [])
    except json.JSONDecodeError:
        report.fail(
            "Bandit (skaner SAST dla Pythona)",
            f"Nieoczekiwany błąd uruchomienia Bandit: {(res.stderr or res.stdout).strip()[:200]}",
        )
        return

    if not issues:
        report.ok("Bandit (skan bezpieczeństwa SAST na backend/app/)")
        return

    summary_items = [
        f"{Path(i['filename']).name}:{i['line_number']} [{i['test_id']}] {i['issue_text']}"
        for i in issues[:4]
    ]
    extra = f" (+{len(issues) - 4} więcej)" if len(issues) > 4 else ""
    report.fail(
        "Bandit (skan bezpieczeństwa SAST na backend/app/)",
        f"{'; '.join(summary_items)}{extra}",
    )


def run(project_root: Path) -> StageReport:
    """Uruchamia Etap 1: analizę statyczną Ruff + Bandit."""
    report = StageReport("ETAP 1: Analiza statyczna SAST (Ruff + Bandit)", max_points=5, expected_checks=2)
    report.print_header()

    app_dir = project_root / "backend" / "app"
    if not app_dir.is_dir():
        report.fail("Katalog backend/app/", f"Nie znaleziono katalogu: {app_dir}")
        return report

    _check_ruff(app_dir, report)
    _check_bandit(app_dir, report)
    return report

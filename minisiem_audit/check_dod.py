"""
Narzędzie audytowe projektu `miniSIEM` (Laboratorium 09 -> Obrona na Laboratorium 10).

Łączy 4 niezależne, proste moduły weryfikacji (maks. 25 pkt w arkuszu oceny):
  1. Etap 1 (5 pkt)  — Analiza statyczna SAST (Ruff + Bandit)
  2. Etap 2 (5 pkt)  — Zgodność struktury i kodu ze specyfikacją
  3. Etap 3 (5 pkt)  — Testy funkcjonalne uruchomionego API (DAST)
  4. Etap 4 (10 pkt) — Mini-pentest bezpieczeństwa OWASP (DAST)

Przykłady uruchomienia (z aktywnego `.venv` wewnątrz `minisiem_audit/`):
  python check_dod.py --root ../moj-minisiem
  python check_dod.py --root ../moj-minisiem --api-url http://192.168.56.10:8000
  python check_dod.py --root ../moj-minisiem --skip-dast
"""
import argparse
from datetime import datetime
import sys
from pathlib import Path
from urllib.parse import urlparse

from checks import StageReport, s1_sast_tools, s2_spec_check, s3_dast_api, s4_dast_owasp


def _normalize_url(url: str | None) -> str | None:
    if not url or url.strip().lower() in {"none", "off", "skip"}:
        return None
    return url.strip().rstrip("/")


def _is_local_url(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return host in {"127.0.0.1", "localhost", "::1"}


def _print_summary(reports: list[StageReport], run_timestamp: str, skip_dast: bool = False) -> int:
    print(f"\n{'#' * 72}")
    print(f" PODSUMOWANIE AUDYTU miniSIEM ({run_timestamp})")
    print(f"{'#' * 72}")
    total_failures = 0
    total_points = 0
    max_total_points = 0
    for rep in reports:
        total_failures += rep.failed
        total_points += rep.points
        max_total_points += rep.max_points
        pts_str = f"{rep.points:>2}/{rep.max_points:<2} pkt"
        print(f"  - {rep.title:<49} {pts_str}  [{rep.status_label}]")
    print("-" * 72)
    skip_note = " (pominięto DAST: --skip-dast)" if skip_dast else ""
    print(f" PUNKTY (ETAPY 1-4): {total_points} / {max_total_points} pkt{skip_note}")
    if total_failures == 0 and not skip_dast:
        print(" WYNIK: WSZYSTKIE KONTROLE ZALICZONE (0 błędów)")
    elif total_failures == 0:
        print(" WYNIK: URUCHOMIONE KONTROLE ZALICZONE (0 błędów)")
    else:
        print(f" WYNIK: WYKRYTO BRAKI DO POPRAWY (liczba błędów: {total_failures})")
    print(f"{'#' * 72}\n")
    return total_failures


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audyt projektu miniSIEM: SAST (Ruff/Bandit) + Specyfikacja + DAST (API/OWASP)."
    )
    parser.add_argument(
        "--root",
        default=".",
        help="Ścieżka do katalogu głównego projektu miniSIEM (domyślnie bieżący katalog).",
    )
    parser.add_argument(
        "--api-url",
        default="http://127.0.0.1:8000",
        help="Adres uruchomionego backendu FastAPI (domyślnie http://127.0.0.1:8000).",
    )
    parser.add_argument(
        "--frontend-url",
        default="http://127.0.0.1:5500",
        help="Adres uruchomionego frontendu (domyślnie http://127.0.0.1:5500; podaj 'none', aby pominąć).",
    )
    parser.add_argument(
        "--skip-dast",
        action="store_true",
        help="Uruchom wyłącznie analizę statyczną (Etapy 1 i 2), bez testów HTTP.",
    )
    args = parser.parse_args()

    project_root = Path(args.root).resolve()
    api_url = _normalize_url(args.api_url) or "http://127.0.0.1:8000"
    frontend_url = _normalize_url(args.frontend_url)
    run_timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print(f"Czas audytu      : {run_timestamp}")
    print(f"Katalog projektu : {project_root}")
    if not args.skip_dast:
        print(f"Cel DAST (API)   : {api_url}")
        if frontend_url:
            print(f"Cel DAST (UI)    : {frontend_url}")
        if not _is_local_url(api_url):
            print("[SCOPE] Wykryto adres zdalny — uruchamiaj testy DAST wyłącznie wobec własnej instancji projektu!")

    # Etapy 1 i 2: Analiza statyczna (SAST + zgodność ze specyfikacją)
    rep1 = s1_sast_tools.run(project_root)
    rep2 = s2_spec_check.run(project_root)
    reports = [rep1, rep2]

    # Etapy 3 i 4: Analiza dynamiczna (DAST API + mini-pentest OWASP)
    if args.skip_dast:
        rep3 = StageReport("ETAP 3: Testy działania API (DAST)", max_points=5)
        rep3.print_header()
        rep3.skip("Testy działania API", "pominięto przez flagę --skip-dast")

        rep4 = StageReport("ETAP 4: Mini-pentest bezpieczeństwa OWASP (DAST)", max_points=10)
        rep4.print_header()
        rep4.skip("Mini-pentest OWASP", "pominięto przez flagę --skip-dast")
        reports.extend([rep3, rep4])
    else:
        rep3, context = s3_dast_api.run(api_url, frontend_url=frontend_url)
        rep4 = s4_dast_owasp.run(api_url, context=context, frontend_url=frontend_url)
        reports.extend([rep3, rep4])

    total_failures = _print_summary(reports, run_timestamp, skip_dast=args.skip_dast)
    return 1 if total_failures > 0 else 0


if __name__ == "__main__":
    sys.exit(main())

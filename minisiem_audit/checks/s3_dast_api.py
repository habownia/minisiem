"""
Etap 3 (5 pkt): Testy funkcjonalne uruchomionego API (DAST — smoke test).

Łączymy się z działającym serwerem backendu (lokalnym lub zdalnym podanym w `--api-url`)
i sprawdzamy, czy kluczowe funkcje aplikacji działają poprawnie:
1. Dostępność backendu (oraz opcjonalnie frontendu z aktywnym CSP pod `--frontend-url`).
2. Logowanie na konta startowe `admin` oraz `analyst`.
3. Odczyt list `/api/hosts`, `/api/alerts` (wraz z filtrami) oraz obsługa `404` dla nieistniejących ID.
4. Pełny cykl CRUD na `/api/iocs` (utworzenie -> duplikat 400 -> odczyt -> edycja -> usunięcie),
   wykonywany na bezpiecznym, testowym adresie IP z puli dokumentacyjnej RFC 5737
   (`203.0.113.250`), tak aby po teście nie zostały w bazie żadne śmieci.
"""
import re

import requests

from checks import StageReport

TEST_IOC_IP = "203.0.113.250"  # Adres dokumentacyjny RFC 5737 — nie koliduje z realnymi hostami
HTTP_TIMEOUT = 10


def safe_request(method: str, url: str, **kwargs) -> tuple[requests.Response | None, str | None]:
    """Wykonuje żądanie HTTP z przechwyceniem błędów sieciowych i limitów czasu."""
    kwargs.setdefault("timeout", HTTP_TIMEOUT)
    try:
        return requests.request(method, url, **kwargs), None
    except requests.RequestException as exc:
        return None, exc.__class__.__name__


def safe_json(res: requests.Response | None):
    """Bezpiecznie parsuje odpowiedź JSON (zwraca None przy niepoprawnym JSON)."""
    if res is None:
        return None
    try:
        return res.json()
    except ValueError:
        return None


def login(api_url: str, username: str, password: str) -> tuple[str | None, requests.Response | None]:
    """Loguje użytkownika przez /api/auth/login i zwraca (access_token, response)."""
    res, _ = safe_request(
        "POST",
        f"{api_url}/api/auth/login",
        data={"username": username, "password": password},
    )
    if res is None or res.status_code != 200:
        return None, res

    data = safe_json(res)
    token = data.get("access_token") if isinstance(data, dict) else None
    return token, res


def _auth_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _cleanup_test_ioc(api_url: str, admin_token: str) -> None:
    """Usuwa testowy wpis IoC, jeśli został w bazie z poprzedniego uruchomienia."""
    res, _ = safe_request("GET", f"{api_url}/api/iocs", headers=_auth_headers(admin_token))
    items = safe_json(res) if res is not None and res.status_code == 200 else None
    if isinstance(items, list):
        for item in items:
            if isinstance(item, dict) and item.get("ip_address") == TEST_IOC_IP and "id" in item:
                safe_request(
                    "DELETE",
                    f"{api_url}/api/iocs/{item['id']}",
                    headers=_auth_headers(admin_token),
                )


def run(api_url: str, frontend_url: str | None = None) -> tuple[StageReport, dict]:
    """
    Uruchamia Etap 3 (testy działania API).
    Zwraca krotkę `(StageReport, context)` — w `context` przekazujemy tokeny JWT
    oraz odpowiedź logowania do wykorzystania w Etapie 4 (mini-pentest OWASP).
    """
    report = StageReport("ETAP 3: Testy działania API (DAST)", max_points=5, expected_checks=11)
    report.print_header()
    context: dict = {
        "reachable": False,
        "admin_token": None,
        "analyst_token": None,
        "login_resp": None,
        "frontend_reachable": False,
    }

    # 1. Dostępność backendu
    docs_res, docs_err = safe_request("GET", f"{api_url}/openapi.json")
    if docs_res is None:
        report.fail(
            f"Połączenie z backendem ({api_url})",
            f"Serwer nie odpowiada ({docs_err}). Uruchom `python run.py` lub sprawdź `--api-url`.",
        )
        return report, context

    if not report.check(
        docs_res.status_code == 200,
        f"Dostępność backendu FastAPI ({api_url})",
        f"Oczekiwano HTTP 200 na /openapi.json, otrzymano {docs_res.status_code}.",
    ):
        return report, context

    context["reachable"] = True

    # Opcjonalne sprawdzenie serwera frontendu (usuwa komentarze HTML przed sprawdzeniem CSP!)
    if frontend_url:
        fe_res, _ = safe_request("GET", frontend_url)
        if fe_res is not None:
            context["frontend_reachable"] = True
            html_no_comments = re.sub(r"<!--[\s\S]*?-->", "", fe_res.text)
            has_csp_meta = bool(
                re.search(r'<meta\b[^>]*Content-Security-Policy', html_no_comments, re.IGNORECASE)
            )
            has_csp_header = "content-security-policy" in {k.lower() for k in fe_res.headers}
            has_csp = has_csp_meta or has_csp_header
            report.check(
                fe_res.status_code == 200 and has_csp,
                f"Dostępność frontendu i aktywne CSP ({frontend_url})",
                f"Kod HTTP={fe_res.status_code}, aktywne CSP={has_csp}. Sprawdź uruchomienie serwera i meta-tag CSP.",
            )
        else:
            report.skip(
                f"Sprawdzenie serwera frontendu ({frontend_url})",
                "serwer frontendu nie odpowiada — upewnij się, że działa przed obroną",
            )

    # 2. Logowanie na konta startowe (admin + analyst)
    admin_token, admin_resp = login(api_url, "admin", "Admin123!")
    analyst_token, _ = login(api_url, "analyst", "Analyst123!")
    context["admin_token"] = admin_token
    context["analyst_token"] = analyst_token
    context["login_resp"] = admin_resp

    report.check(
        bool(admin_token),
        "Logowanie na konto administratora (admin / Admin123!)",
        "Sprawdź, czy wykonano `python seed.py` i czy działa POST /api/auth/login.",
    )
    report.check(
        bool(analyst_token),
        "Logowanie na konto analityka (analyst / Analyst123!)",
        "Sprawdź, czy konto `analyst` istnieje w bazie (`python seed.py`).",
    )
    if not admin_token or not analyst_token:
        return report, context

    # 3. Odczyt listy monitorowanych maszyn (/api/hosts) oraz alertów (/api/alerts + filtry)
    hosts_res, hosts_err = safe_request("GET", f"{api_url}/api/hosts", headers=_auth_headers(analyst_token))
    hosts_data = safe_json(hosts_res) if hosts_res and hosts_res.status_code == 200 else None
    hosts_ok = isinstance(hosts_data, list) and len(hosts_data) >= 1
    host_summary = ""
    if hosts_ok:
        modes = ", ".join(
            f"{h.get('os_type', '?')}/{h.get('connection_mode', '?')}"
            for h in hosts_data
            if isinstance(h, dict)
        )
        host_summary = f"znaleziono hostów: {len(hosts_data)} [{modes}]"
    report.check(
        hosts_ok,
        "Odczyt monitorowanych maszyn (GET /api/hosts)",
        f"Oczekiwano HTTP 200 z min. 1 hostem, otrzymano {hosts_res.status_code if hosts_res else hosts_err}.",
        detail=host_summary,
    )

    alerts_res, alerts_err = safe_request("GET", f"{api_url}/api/alerts", headers=_auth_headers(analyst_token))
    alerts_data = safe_json(alerts_res) if alerts_res and alerts_res.status_code == 200 else None
    filter_res, filter_err = safe_request(
        "GET",
        f"{api_url}/api/alerts",
        headers=_auth_headers(analyst_token),
        params={"severity": "CRITICAL", "host_id": 1},
    )
    filter_data = safe_json(filter_res) if filter_res and filter_res.status_code == 200 else None
    alerts_ok = isinstance(alerts_data, list) and isinstance(filter_data, list)
    report.check(
        alerts_ok,
        "Odczyt i filtrowanie alertów (GET /api/alerts?severity=...&host_id=...)",
        f"Oczekiwano HTTP 200 i listy JSON (bez filtrów={alerts_res.status_code if alerts_res else alerts_err}, z filtrami={filter_res.status_code if filter_res else filter_err}).",
    )

    # 4. Obsługa 404 dla nieistniejących zasobów (potwierdza brak zaślepek 501 na telemetry/logs/iocs)
    not_found_probes = [
        ("GET", "/api/hosts/99999/telemetry"),
        ("POST", "/api/hosts/99999/logs"),
        ("DELETE", "/api/iocs/99999"),
    ]
    bad_404 = []
    for method, path in not_found_probes:
        res, err = safe_request(method, f"{api_url}{path}", headers=_auth_headers(admin_token))
        code = res.status_code if res is not None else err
        if code != 404:
            bad_404.append(f"{method} {path} -> {code}")
    report.check(
        not bad_404,
        "Obsługa 404 Not Found na /telemetry, /logs i /iocs/{id} (brak zaślepek 501)",
        f"Oczekiwano HTTP 404 dla ID=99999, otrzymano: {', '.join(bad_404)}",
    )

    # 5. Pełny cykl CRUD na Rejestrze Reputacji IP (/api/iocs) z automatycznym sprzątaniem
    _cleanup_test_ioc(api_url, admin_token)

    create_res, create_err = safe_request(
        "POST",
        f"{api_url}/api/iocs",
        headers=_auth_headers(admin_token),
        json={"ip_address": TEST_IOC_IP, "status": "BANNED", "notes": "Test automatyczny DAST"},
    )
    create_data = safe_json(create_res)
    create_ok = (
        create_res is not None
        and create_res.status_code in (200, 201)
        and isinstance(create_data, dict)
        and {"id", "ip_address", "status", "last_seen"}.issubset(create_data)
    )
    if not report.check(
        create_ok,
        "CRUD /api/iocs — utworzenie wpisu i kontrakt IOCResponse (POST)",
        f"Oczekiwano HTTP 201 z polami id/ip_address/status/last_seen, otrzymano {create_res.status_code if create_res else create_err}.",
    ):
        return report, context

    ioc_id = create_data["id"]

    try:
        dup_res, dup_err = safe_request(
            "POST",
            f"{api_url}/api/iocs",
            headers=_auth_headers(admin_token),
            json={"ip_address": TEST_IOC_IP, "status": "UNKNOWN"},
        )
        report.check(
            dup_res is not None and dup_res.status_code == 400,
            "CRUD /api/iocs — odrzucenie duplikatu adresu IP (HTTP 400)",
            f"Oczekiwano HTTP 400 dla duplikatu IP, otrzymano {dup_res.status_code if dup_res else dup_err}.",
        )

        list_res, list_err = safe_request(
            "GET",
            f"{api_url}/api/iocs",
            headers=_auth_headers(admin_token),
        )
        list_data = safe_json(list_res) if list_res and list_res.status_code == 200 else None
        found = isinstance(list_data, list) and any(
            isinstance(item, dict) and item.get("ip_address") == TEST_IOC_IP for item in list_data
        )
        report.check(
            found,
            "CRUD /api/iocs — odczyt dodanego wpisu (GET)",
            f"Nowo dodany adres testowy nie pojawił się na liście GET /api/iocs (kod={list_res.status_code if list_res else list_err}).",
        )

        update_res, update_err = safe_request(
            "PUT",
            f"{api_url}/api/iocs/{ioc_id}",
            headers=_auth_headers(admin_token),
            json={"status": "TRUSTED", "notes": "Zaktualizowano przez DAST"},
        )
        update_data = safe_json(update_res)
        updated_ok = (
            update_res is not None
            and update_res.status_code == 200
            and isinstance(update_data, dict)
            and update_data.get("status") == "TRUSTED"
            and update_data.get("notes") == "Zaktualizowano przez DAST"
        )
        report.check(
            updated_ok,
            "CRUD /api/iocs — aktualizacja statusu i notatki (PUT)",
            f"Oczekiwano HTTP 200 i status='TRUSTED', otrzymano {update_res.status_code if update_res else update_err}.",
        )
    finally:
        # Zawsze sprzątamy po sobie, aby nie zostawiać testowych rekordów w bazie studenta.
        delete_res, delete_err = safe_request(
            "DELETE",
            f"{api_url}/api/iocs/{ioc_id}",
            headers=_auth_headers(admin_token),
        )
        report.check(
            delete_res is not None and delete_res.status_code in (200, 204),
            "CRUD /api/iocs — usunięcie testowego wpisu i posprzątanie bazy (DELETE)",
            f"Oczekiwano HTTP 204, otrzymano {delete_res.status_code if delete_res else delete_err}.",
        )

    return report, context

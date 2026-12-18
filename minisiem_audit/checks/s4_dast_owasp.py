"""
Etap 4 (10 pkt): Mini-pentest OWASP Top 10:2025 na uruchomionym API (DAST).

Symulujemy typowe, bezpieczne próby ataku z perspektywy zewnętrznego pentestera:
1. A01 (Brak autoryzacji): próba dostępu do chronionych endpointów bez tokena (401).
2. A01 (BFLA — eskalacja uprawnień): konto `analyst` próbuje wywołać akcje `ADMIN` (403).
3. A02/A07 (JWT Tampering i atak `alg: none`): próba sfałszowania tożsamości `admin` (401).
4. A01 (Mass Assignment): próba wstrzyknięcia `"role": "ADMIN"` podczas rejestracji konta.
5. A05 (Fuzzing wejścia / Command Injection): wstrzyknięcie znaków powłoki i błędnych danych (422).
6. A05 (SQL Injection): próba wstrzyknięcia SQL w parametrze filtru `/api/alerts`.
7. A02/A07 (Bezpieczeństwo sesji): weryfikacja flag ciasteczka `HttpOnly` i `SameSite=Lax`.
8. A01 (Path Traversal przez HTTP): próba pobrania `.env` / `siem.db` z API (i opcjonalnie frontendu).
"""
import base64
import json

import requests

from checks import StageReport
from checks.s3_dast_api import HTTP_TIMEOUT, login, safe_json, safe_request


def _b64url(data: dict) -> str:
    raw = json.dumps(data, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _send_raw_get(base_url: str, path: str) -> tuple[requests.Response | None, str | None]:
    """Wysyła GET bez normalizacji sekwencji `..` przez klienta HTTP."""
    try:
        req = requests.Request("GET", f"{base_url}{path}").prepare()
        req.url = f"{base_url}{path}"
        with requests.Session() as sess:
            return sess.send(req, timeout=HTTP_TIMEOUT), None
    except requests.RequestException as exc:
        return None, exc.__class__.__name__


def run(api_url: str, context: dict, frontend_url: str | None = None) -> StageReport:
    """Uruchamia Etap 4: automatyczny mini-pentest OWASP przeciwko działającemu API."""
    report = StageReport("ETAP 4: Mini-pentest bezpieczeństwa OWASP (DAST)", max_points=10, expected_checks=8)
    report.print_header()

    if not context.get("reachable"):
        report.skip("Mini-pentest OWASP", "backend nie był dostępny w Etapie 3")
        return report

    admin_token = context.get("admin_token")
    analyst_token = context.get("analyst_token")
    login_resp = context.get("login_resp")

    # 1. OWASP A01: Brak sesji -> każdy chroniony endpoint musi zwrócić 401 Unauthorized
    unauth_targets = [
        ("GET", "/api/hosts"),
        ("GET", "/api/iocs"),
        ("GET", "/api/alerts"),
        ("GET", "/api/hosts/1/telemetry"),
        ("POST", "/api/hosts/1/logs"),
    ]
    leaked_routes = []
    for method, path in unauth_targets:
        res, err = safe_request(method, f"{api_url}{path}")
        code = res.status_code if res is not None else err
        if code != 401:
            leaked_routes.append(f"{method} {path} -> {code}")
    report.check(
        not leaked_routes,
        "[A01] Fail-Closed: wszystkie chronione trasy wymagają sesji (HTTP 401)",
        f"Trasy dostępne bez zalogowania lub z błędnym kodem: {', '.join(leaked_routes)}",
    )

    if not admin_token or not analyst_token:
        report.skip("Pozostałe testy OWASP", "brak poprawnych tokenów admin/analyst z Etapu 3")
        return report

    # 2. OWASP A01 (BFLA): Próba eskalacji uprawnień przez konto ANALYST -> 403 Forbidden
    bfla_probes = [
        (
            "POST",
            "/api/hosts",
            {"hostname": "rogue-host", "ip_address": "203.0.113.200", "os_type": "LINUX", "connection_mode": "SSH"},
        ),
        ("PUT", "/api/hosts/99999", {"hostname": "hijacked-host"}),
        ("DELETE", "/api/hosts/99999", None),
        ("POST", "/api/iocs", {"ip_address": "203.0.113.201", "status": "BANNED", "notes": "BFLA probe"}),
        ("PUT", "/api/iocs/99999", {"status": "TRUSTED"}),
        ("DELETE", "/api/iocs/99999", None),
    ]
    bfla_failures = []
    for method, path, body in bfla_probes:
        res, err = safe_request(
            method,
            f"{api_url}{path}",
            headers=_auth(analyst_token),
            json=body,
        )
        code = res.status_code if res is not None else err
        if code != 403:
            bfla_failures.append(f"{method} {path} -> {code}")
    report.check(
        not bfla_failures,
        "[A01] Ochrona przed BFLA: konto `analyst` odrzucane na akcjach ADMIN (HTTP 403)",
        f"Oczekiwano HTTP 403 Forbidden (weryfikuj rolę ADMIN przed szukaniem rekordu w bazie!), otrzymano: {', '.join(bfla_failures)}",
    )

    # 3. OWASP A02/A07: Próba fałszowania tokena JWT (podmiana payloadu + atak alg=none)
    parts = analyst_token.split(".")
    tampered_token = f"{parts[0]}.{_b64url({'sub': 'admin'})}.{parts[2]}" if len(parts) == 3 else "invalid.jwt.sig"
    alg_none_token = f"{_b64url({'alg': 'none', 'typ': 'JWT'})}.{_b64url({'sub': 'admin'})}."

    r_tamper, err_t = safe_request("GET", f"{api_url}/api/auth/me", headers=_auth(tampered_token))
    r_none, err_n = safe_request("GET", f"{api_url}/api/auth/me", headers=_auth(alg_none_token))
    code_t = r_tamper.status_code if r_tamper is not None else err_t
    code_n = r_none.status_code if r_none is not None else err_n
    report.check(
        code_t == 401 and code_n == 401,
        "[A02/A07] Odrzucenie sfałszowanego tokena JWT (payload tampering oraz alg=none -> 401)",
        f"Otrzymano kody: tampering={code_t}, alg=none={code_n}.",
    )

    # 4. OWASP A01: Mass Assignment — wstrzyknięcie `"role": "ADMIN"` przy rejestracji
    ma_user, ma_pass = "_audit_mass_assign", "AuditTest123!"
    reg_res, _ = safe_request(
        "POST",
        f"{api_url}/api/auth/register",
        json={"username": ma_user, "password": ma_pass, "role": "ADMIN"},
    )
    if reg_res is not None and reg_res.status_code == 422:
        # Schemat z extra="forbid" jawnie odrzuca dodatkowe pole `role` — silna ochrona przed Mass Assignment.
        report.ok(
            "[A01] Ochrona przed Mass Assignment (rejestracja odrzuca nadmiarowe pole `role` kodem 422)"
        )
    else:
        ma_token, _ = login(api_url, ma_user, ma_pass)
        if ma_token:
            me_res, _ = safe_request("GET", f"{api_url}/api/auth/me", headers=_auth(ma_token))
            me_data = safe_json(me_res) if me_res is not None and me_res.status_code == 200 else None
            assigned_role = me_data.get("role") if isinstance(me_data, dict) else None
            report.check(
                assigned_role == "ANALYST",
                "[A01] Ochrona przed Mass Assignment (rejestracja nie pozwala nadać roli ADMIN)",
                f"Zarejestrowane konto otrzymało rolę `{assigned_role}` zamiast `ANALYST`!",
            )
        else:
            report.skip(
                "[A01] Ochrona przed Mass Assignment",
                "nie udało się zalogować na testowe konto rejestracji",
            )

    # 5. OWASP A05: Fuzzing wejścia / próba Command Injection w adresie IP i błędne pola -> 422
    fuzz_probes = [
        (
            "POST",
            "/api/hosts",
            {"hostname": "bad", "ip_address": "127.0.0.1; whoami", "os_type": "LINUX", "connection_mode": "SSH"},
        ),
        (
            "POST",
            "/api/hosts",
            {"hostname": "bad", "ip_address": "10.0.0.999", "os_type": "LINUX", "connection_mode": "SSH"},
        ),
        (
            "POST",
            "/api/iocs",
            {"ip_address": "127.0.0.1 & calc.exe", "status": "BANNED", "notes": "cmd injection"},
        ),
        (
            "POST",
            "/api/iocs",
            {"ip_address": "203.0.113.210", "status": "SUPER_HACKED", "notes": "invalid literal"},
        ),
        (
            "POST",
            "/api/iocs",
            {"ip_address": "203.0.113.211", "status": "BANNED", "notes": "A" * 300},
        ),
        (
            "PUT",
            "/api/iocs/99999",
            {"status": "SUPER_HACKED"},
        ),
    ]
    fuzz_failures = []
    for method, path, body in fuzz_probes:
        res, err = safe_request(method, f"{api_url}{path}", headers=_auth(admin_token), json=body)
        code = res.status_code if res is not None else err
        if code != 422:
            fuzz_failures.append(f"{method} {path} -> {code}")
    report.check(
        not fuzz_failures,
        "[A05] Walidacja wejścia: odrzucenie payloadów Command Injection i błędnych danych (HTTP 422)",
        f"Oczekiwano HTTP 422, otrzymano: {', '.join(fuzz_failures)}",
    )

    # 6. OWASP A05: Próba SQL Injection w parametrze zapytania /api/alerts
    sqli_failures = []
    for payload in ("' OR '1'='1", "'"):
        sqli_res, sqli_err = safe_request(
            "GET",
            f"{api_url}/api/alerts",
            headers=_auth(analyst_token),
            params={"severity": payload},
        )
        if sqli_res is None:
            sqli_failures.append(f"payload={payload!r} -> {sqli_err}")
            continue
        if sqli_res.status_code == 422:
            continue
        sqli_data = safe_json(sqli_res)
        # Bezpieczne zapytanie parametryzowane dla nieistniejącego poziomu severity musi zwrócić pustą listę []!
        if sqli_res.status_code != 200 or sqli_data != []:
            sqli_failures.append(
                f"payload={payload!r} -> HTTP {sqli_res.status_code} (rekordów: {len(sqli_data) if isinstance(sqli_data, list) else 'nie-lista'})"
            )
    report.check(
        not sqli_failures,
        "[A05] Odporność GET /api/alerts na SQL Injection w filtrze `severity` (422 lub pusta lista)",
        f"Wykryto potencjalny błąd SQL lub obejście filtru: {', '.join(sqli_failures)}",
    )

    # 7. OWASP A02/A07: Flagi ciasteczka sesyjnego (HttpOnly + SameSite=Lax)
    set_cookie = (login_resp.headers.get("set-cookie", "") if login_resp is not None else "").lower()
    report.check(
        "access_token=" in set_cookie and "httponly" in set_cookie and "samesite=lax" in set_cookie,
        "[A02/A07] Bezpieczne flagi ciasteczka sesyjnego (`HttpOnly` i `SameSite=Lax`)",
        f"Nagłówek Set-Cookie nie zawiera wymaganych flag: {set_cookie[:120]}",
    )

    # 8. OWASP A01: Próba Path Traversal po HTTP (API oraz opcjonalnie serwer frontendu)
    traversal_targets: list[tuple[str, str]] = [
        (api_url, "/.env"),
        (api_url, "/../.env"),
        (api_url, "/../backend/.env"),
        (api_url, "/api/../.env"),
        (api_url, "/siem.db"),
    ]
    if frontend_url and context.get("frontend_reachable"):
        traversal_targets.extend(
            [
                (frontend_url, "/.env"),
                (frontend_url, "/backend/.env"),
                (frontend_url, "/../backend/.env"),
                (frontend_url, "/backend/siem.db"),
            ]
        )

    leaks = []
    for base_url, path in traversal_targets:
        res, _ = _send_raw_get(base_url, path)
        if res is None:
            continue
        body_lower = res.text.lower()
        if res.status_code == 200 and ("secret_key" in body_lower or "sqlite format 3" in body_lower):
            leaks.append(f"{base_url}{path}")
        elif res.status_code == 200 and path.endswith((".env", ".db")):
            leaks.append(f"{base_url}{path} (HTTP 200)")
    report.check(
        not leaks,
        "[A01] Path Traversal (HTTP): serwery nie udostępniają plików `.env` ani `siem.db`",
        f"Wykryto potencjalny wyciek pod ścieżkami: {', '.join(leaks)}",
    )

    return report

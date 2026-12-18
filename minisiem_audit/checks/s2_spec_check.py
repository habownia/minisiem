"""
Etap 2 (5 pkt): Sprawdzenie zgodności kodu ze specyfikacją `miniSIEM_specyfikacja.md`.

Ten moduł weryfikuje wyłącznie wymagania specyficzne dla naszego projektu,
których nie znają ogólne narzędzia takie jak Ruff czy Bandit:
- obowiązkową strukturę plików, higienę `.gitignore`, `.env` (gdy obecny) i zamkniętą listę pakietów,
- zaktualizowaną dokumentację `README.md` (zastąpienie szablonu ze startera),
- komplet 5 modeli ORM (SQLAlchemy 2.0 + relacje kaskadowe) oraz 9 schematów Pydantic v2,
- brak pozostawionych zaślepek `501 Not Implemented` / `NotImplementedError`,
- bezpieczne `subprocess.run(..., timeout=..., shell=False)` w `log_collector.py`,
- ochronę przed Path Traversal (`resolve` + `is_relative_to`) i Parquet + `groupby`/`rolling` w `log_analyzer.py`,
- higienę frontendu (brak `innerHTML`/`outerHTML`/`eval`/`alert`/`confirm`, aktywne CSP bez `unsafe-inline`
  w `script-src`, brak inline `style="..."` i CDN, własne zmienne CSS w `style.css` oraz wdrożony `app.js`/`api.js`).
"""
import ast
import re
from pathlib import Path

from checks import StageReport

REQUIRED_FILES = [
    ".gitignore",
    "README.md",
    "backend/run.py",
    "backend/requirements.txt",
    "backend/.env.example",
    "backend/seed.py",
    "backend/app/database.py",
    "backend/app/dependencies.py",
    "backend/app/main.py",
    "backend/app/core/config.py",
    "backend/app/core/security.py",
    "backend/app/models/user.py",
    "backend/app/models/siem.py",
    "backend/app/schemas/token.py",
    "backend/app/schemas/user.py",
    "backend/app/schemas/siem.py",
    "backend/app/routers/auth.py",
    "backend/app/routers/siem.py",
    "backend/app/services/remote_client.py",
    "backend/app/services/log_collector.py",
    "backend/app/services/log_analyzer.py",
    "frontend/index.html",
    "frontend/auth.css",
    "frontend/siem.css",
    "frontend/style.css",
    "frontend/js/main.js",
    "frontend/js/auth.js",
    "frontend/js/dom.js",
    "frontend/js/api.js",
    "frontend/js/app.js",
]

ALLOWED_PKGS = {
    "fastapi",
    "uvicorn",
    "sqlalchemy",
    "pydantic",
    "bcrypt",
    "pyjwt",
    "python-multipart",
    "python-dotenv",
    "psutil",
    "paramiko",
    "pandas",
    "pyarrow",
}

REQUIRED_MODELS = {"Host", "LogSource", "LogArchive", "IPRegistry", "Alert"}
REQUIRED_SCHEMAS = {
    "HostCreate",
    "HostUpdate",
    "HostResponse",
    "IOCCreate",
    "IOCUpdate",
    "IOCResponse",
    "TelemetryResponse",
    "LogFetchResponse",
    "AlertResponse",
}

DEFAULT_SECRET_PLACEHOLDERS = {
    "zmien-ten-klucz-w-lokalnym-pliku-env-minimum-32-znaki-2026",
    "dev-only-minisiem-jwt-key-change-in-dotenv-min-32-bytes",
}

_JS_TOKEN_RE = re.compile(
    r"""
    "(?:\\.|[^"\\])*"      | # string podwójny
    '(?:\\.|[^'\\])*'      | # string pojedynczy
    `(?:\\.|[^`\\])*`      | # template literal
    /\*[\s\S]*?\*/         | # komentarz blokowy
    //[^\n]*                 # komentarz liniowy
    """,
    re.VERBOSE,
)


def _read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def _parse_ast(path: Path) -> tuple[ast.AST | None, str | None]:
    """Parsuje plik Pythona do AST, przechwytując błędy składni bez przerywania audytu."""
    try:
        return ast.parse(_read_text(path), filename=str(path)), None
    except SyntaxError as exc:
        return None, f"Błąd składni w {path.name}:{exc.lineno}: {exc.msg}"


def _strip_js_comments(code: str) -> str:
    """Usuwa komentarze JS (// oraz /* */), nie uszkadzając URL-i wewnątrz napisów."""
    def _replace(match: re.Match[str]) -> str:
        tok = match.group(0)
        if tok.startswith("//") or tok.startswith("/*"):
            return ""
        return tok

    return _JS_TOKEN_RE.sub(_replace, code)


def _strip_css_comments(code: str) -> str:
    return re.sub(r"/\*[\s\S]*?\*/", "", code)


def _ast_classes(tree: ast.AST) -> dict[str, ast.ClassDef]:
    return {node.name: node for node in ast.walk(tree) if isinstance(node, ast.ClassDef)}


def _ast_called_names(tree: ast.AST) -> set[str]:
    calls: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute):
                calls.add(node.func.attr)
            elif isinstance(node.func, ast.Name):
                calls.add(node.func.id)
    return calls


def _raises_not_implemented(tree: ast.AST) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Raise) and node.exc is not None:
            exc_text = ast.unparse(node.exc)
            if "NotImplementedError" in exc_text:
                return True
    return False


def _has_501_stub(tree: ast.AST) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr == "HTTP_501_NOT_IMPLEMENTED":
            return True
        if (
            isinstance(node, ast.keyword)
            and node.arg == "status_code"
            and isinstance(node.value, ast.Constant)
            and node.value.value == 501
        ):
            return True
    return False


def _route_has_auth_dependency(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Sprawdza autoryzację trasy FastAPI w argumentach funkcji lub w `dependencies=[...]` dekoratora."""
    auth_markers = ("get_current_user", "require_admin", "get_admin", "current_user", "current_admin")
    args_text = ast.unparse(func_node.args).lower()
    if "depends(" in args_text and any(m in args_text for m in auth_markers):
        return True
    for dec in func_node.decorator_list:
        dec_text = ast.unparse(dec).lower()
        if "dependencies=" in dec_text and "depends(" in dec_text and any(m in dec_text for m in auth_markers):
            return True
    return False


def _check_csp_meta(html_clean: str) -> tuple[bool, str]:
    """Weryfikuje aktywny meta-tag CSP z `script-src 'self'` bez `unsafe-inline`/`unsafe-eval`/`*`."""
    meta_match = None
    for tag in re.findall(r"<meta\b[^>]*>", html_clean, re.IGNORECASE):
        if re.search(r'http-equiv\s*=\s*(?:"Content-Security-Policy"|\'Content-Security-Policy\')', tag, re.IGNORECASE):
            content_m = re.search(r'content\s*=\s*(?:"([^"]+)"|\'([^\']+)\')', tag, re.IGNORECASE)
            if content_m:
                meta_match = (content_m.group(1) or content_m.group(2) or "").strip()
                break
    if not meta_match:
        return False, "Brak aktywnego meta-tagu Content-Security-Policy (poza komentarzem)."

    policy = meta_match
    directives = {}
    for part in policy.split(";"):
        tokens = part.strip().split()
        if tokens:
            directives[tokens[0].lower()] = [t.lower() for t in tokens[1:]]

    script_src = directives.get("script-src", [])
    if "'self'" not in script_src:
        return False, "Polityka CSP musi zawierać dyrektywę `script-src 'self'`."
    bad_tokens = [t for t in script_src if t in {"'unsafe-inline'", "'unsafe-eval'", "*"}]
    if bad_tokens:
        return False, f"Niebezpieczne wartości w dyrektywie script-src: {', '.join(bad_tokens)}."
    return True, ""


def run(project_root: Path) -> StageReport:
    """Uruchamia Etap 2: weryfikację zgodności struktury i kontraktu ze specyfikacją."""
    report = StageReport("ETAP 2: Zgodność ze specyfikacją projektu", max_points=5, expected_checks=14)
    report.print_header()

    # 1. Obowiązkowe pliki projektu
    missing = [p for p in REQUIRED_FILES if not (project_root / p).is_file()]
    if not report.check(
        not missing,
        "Obowiązkowa struktura plików projektu",
        f"Brakujące pliki: {', '.join(missing[:5])}",
    ):
        return report

    # 2. Higiena .gitignore, README.md i zamknięta lista pakietów
    gitignore_lines = [
        ln.strip()
        for ln in _read_text(project_root / ".gitignore").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    gitignore_active = "\n".join(gitignore_lines)
    missing_ignores = [tok for tok in (".env", ".db", ".parquet", ".venv") if tok not in gitignore_active]
    report.check(
        not missing_ignores,
        "Wykluczenie .env, *.db, *.parquet i .venv w pliku .gitignore",
        f"Brak aktywnych (niezakomentowanych) wpisów w .gitignore dla: {', '.join(missing_ignores)}",
    )

    env_path = project_root / "backend/.env"
    if env_path.is_file():
        env_map = {}
        for ln in _read_text(env_path).splitlines():
            clean_ln = ln.strip()
            if clean_ln and not clean_ln.startswith("#") and "=" in clean_ln:
                k, v = clean_ln.split("=", 1)
                env_map[k.strip()] = v.strip().strip("\"'")
        sk = env_map.get("SECRET_KEY", "")
        sk_ok = len(sk) >= 32 and sk not in DEFAULT_SECRET_PLACEHOLDERS
        report.check(
            sk_ok,
            "Własny klucz SECRET_KEY (min. 32 znaki) w lokalnym pliku backend/.env",
            "Zmień domyślny SECRET_KEY z `.env.example` na własny losowy klucz (min. 32 znaki).",
        )

    readme_text = _read_text(project_root / "README.md")
    readme_nonempty = [ln for ln in readme_text.splitlines() if ln.strip()]
    is_starter_readme = (
        "Pakiet Startowy Projektu" in readme_text
        or "Moduły przeznaczone do rozbudowy" in readme_text
    )
    report.check(
        not is_starter_readme and len(readme_nonempty) >= 15,
        "Zaktualizowana dokumentacja projektu w README.md (zastąpienie szablonu startera)",
        "Zastąp startową treść pliku README.md własną dokumentacją systemu miniSIEM (Sekcja 5.2 specyfikacji).",
    )

    req_lines = _read_text(project_root / "backend/requirements.txt").splitlines()
    pkgs = {
        re.split(r"[<>=!\[\s]", ln.strip())[0].lower()
        for ln in req_lines
        if ln.strip() and not ln.startswith("#")
    }
    extra_pkgs = sorted(pkgs - ALLOWED_PKGS)
    report.check(
        not extra_pkgs,
        "Zamknięta lista 12 pakietów w backend/requirements.txt",
        f"Niedozwolone pakiety spoza specyfikacji: {', '.join(extra_pkgs)}",
    )

    # 3. Składnia SQLAlchemy 2.0 (brak przestarzałego .query())
    legacy_files = []
    for py_file in (project_root / "backend/app").rglob("*.py"):
        if re.search(r"\b(?:db|session)\.query\s*\(", _read_text(py_file)):
            legacy_files.append(py_file.name)
    report.check(
        not legacy_files,
        "Składnia SQLAlchemy 2.0 (brak przestarzałego .query())",
        f"Znaleziono .query() w: {', '.join(legacy_files)}",
    )

    # 4. Modele ORM i schematy Pydantic v2
    models_tree, models_err = _parse_ast(project_root / "backend/app/models/siem.py")
    if models_tree is None:
        report.fail("Komplet 5 modeli ORM w backend/app/models/siem.py", models_err or "Błąd parsowania.")
    else:
        model_classes = _ast_classes(models_tree)
        missing_models = sorted(REQUIRED_MODELS - set(model_classes))
        models_calls = _ast_called_names(models_tree)
        host_src = ast.unparse(model_classes["Host"]) if "Host" in model_classes else ""
        has_relations = (
            "ForeignKey" in models_calls
            and "mapped_column" in models_calls
            and "relationship(" in host_src
            and "cascade=" in host_src
        )
        report.check(
            not missing_models and has_relations,
            "Komplet 5 modeli ORM (SQLAlchemy 2.0 + relacje kaskadowe) w models/siem.py",
            f"Brak klas: {', '.join(missing_models)}"
            if missing_models
            else "Uzupełnij ForeignKey oraz relacje kaskadowe (`relationship(..., cascade=...)`) w modelu Host.",
        )

    schemas_tree, schemas_err = _parse_ast(project_root / "backend/app/schemas/siem.py")
    if schemas_tree is None:
        report.fail("Komplet 9 schematów Pydantic v2 w schemas/siem.py", schemas_err or "Błąd parsowania.")
    else:
        schema_classes = _ast_classes(schemas_tree)
        missing_schemas = sorted(REQUIRED_SCHEMAS - set(schema_classes))
        non_basemodel = [
            name
            for name in sorted(REQUIRED_SCHEMAS & set(schema_classes))
            if not any("BaseModel" in ast.unparse(b) for b in schema_classes[name].bases)
        ]
        ioc_create_src = ast.unparse(schema_classes["IOCCreate"]) if "IOCCreate" in schema_classes else ""
        ioc_validated = (
            ("ipaddress" in ioc_create_src or "IPvAnyAddress" in ioc_create_src)
            and "Literal" in ioc_create_src
        )
        report.check(
            not missing_schemas and not non_basemodel and ioc_validated,
            "Komplet 9 schematów i walidacja (ipaddress, Literal, Field) w schemas/siem.py",
            f"Brak schematów: {', '.join(missing_schemas)}"
            if missing_schemas
            else (
                f"Klasy nie dziedziczą po BaseModel: {', '.join(non_basemodel)}"
                if non_basemodel
                else "Dodaj walidację `ipaddress` i `Literal` w schemacie `IOCCreate`."
            ),
        )

    # 5. Router SIEM — brak zaślepek 501 i autoryzacja na wszystkich trasach
    router_tree, router_err = _parse_ast(project_root / "backend/app/routers/siem.py")
    if router_tree is None:
        report.fail("Zaimplementowane i zabezpieczone trasy w routers/siem.py", router_err or "Błąd parsowania.")
    else:
        unprotected_routes = []
        route_count = 0
        for node in router_tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                is_route = any(
                    isinstance(d, ast.Call) and "router." in ast.unparse(d.func)
                    for d in node.decorator_list
                )
                if is_route:
                    route_count += 1
                    if not _route_has_auth_dependency(node):
                        unprotected_routes.append(node.name)

        has_501 = _has_501_stub(router_tree)
        report.check(
            route_count >= 11 and not unprotected_routes and not has_501,
            "Zaimplementowane i zabezpieczone trasy w backend/app/routers/siem.py",
            f"Brak autoryzacji na trasach: {', '.join(unprotected_routes)}"
            if unprotected_routes
            else "Zastąp wszystkie zaślepki 501 Not Implemented pełną logiką.",
        )

    # 6. Kolektor logów i analizator Parquet/pandas (ochrona Path Traversal wewnątrz serwisu)
    collector_tree, collector_err = _parse_ast(project_root / "backend/app/services/log_collector.py")
    if collector_tree is None:
        report.fail("Bezpieczne subprocess.run i implementacja w log_collector.py", collector_err or "Błąd parsowania.")
    else:
        has_shell_true = any(
            isinstance(n, ast.keyword)
            and n.arg == "shell"
            and isinstance(n.value, ast.Constant)
            and n.value.value is True
            for n in ast.walk(collector_tree)
        )
        has_safe_subprocess_run = False
        for node in ast.walk(collector_tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "run":
                if isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess":
                    kw_names = {kw.arg for kw in node.keywords}
                    if "timeout" in kw_names:
                        has_safe_subprocess_run = True

        has_todo_str = any(
            isinstance(n, ast.Constant) and isinstance(n.value, str) and "TODO (Etap" in n.value
            for n in ast.walk(collector_tree)
        )
        report.check(
            has_safe_subprocess_run
            and not has_shell_true
            and not _raises_not_implemented(collector_tree)
            and not has_todo_str,
            "Bezpieczne subprocess.run (shell=False, timeout) i implementacja w log_collector.py",
            "Zaimplementuj wszystkie metody w log_collector.py (usuń NotImplementedError/TODO) i używaj subprocess.run(..., shell=False, timeout=...).",
        )

    analyzer_tree, analyzer_err = _parse_ast(project_root / "backend/app/services/log_analyzer.py")
    if analyzer_tree is None:
        report.fail("Ochrona Path Traversal, Parquet i pandas w log_analyzer.py", analyzer_err or "Błąd parsowania.")
    else:
        analyzer_calls = _ast_called_names(analyzer_tree)
        has_path_guard = "resolve" in analyzer_calls and bool(
            {"is_relative_to", "relative_to", "commonpath"} & analyzer_calls
        )
        has_parquet = {"to_parquet", "read_parquet"}.issubset(analyzer_calls)
        has_pandas = {"groupby", "rolling"}.issubset(analyzer_calls)
        report.check(
            has_path_guard and has_parquet and has_pandas and not _raises_not_implemented(analyzer_tree),
            "Ochrona Path Traversal (STORAGE_DIR), Parquet i korelacja pandas (groupby+rolling) w log_analyzer.py",
            "Upewnij się, że log_analyzer.py używa resolve()+is_relative_to(), to_parquet/read_parquet oraz groupby()+rolling() (okno 5 min).",
        )

    # 7. Bezpieczeństwo i kompletność frontendu (JS, CSS, HTML + CSP)
    forbidden_js = []
    js_dir = project_root / "frontend/js"
    for js_file in sorted(js_dir.glob("*.js")):
        clean_js = _strip_js_comments(_read_text(js_file))
        bad_patterns = ["innerHTML", "outerHTML", "document.write(", "eval(", "new Function(", "alert(", "confirm("]
        if js_file.name != "auth.js":
            bad_patterns.append("insertAdjacentHTML")
        for bad in bad_patterns:
            if bad in clean_js:
                forbidden_js.append(f"{js_file.name}: {bad}")
    report.check(
        not forbidden_js,
        "Brak niebezpiecznych sinków DOM/JS (innerHTML, eval, alert, confirm) w frontend/js/*.js",
        f"Usuń niebezpieczne wywołania: {', '.join(forbidden_js)}",
    )

    api_js = _strip_js_comments(_read_text(project_root / "frontend/js/api.js"))
    app_js = _strip_js_comments(_read_text(project_root / "frontend/js/app.js"))
    api_complete = (
        "TODO (" not in api_js
        and all(ep in api_js for ep in ("/iocs", "/telemetry", "/logs", "/alerts"))
    )
    app_complete = all(
        tok in app_js
        for tok in (
            "localStorage",
            "navConfig",
            "rawLogContent",
            "kpiAlertsTotal",
            "kpiCriticalCount",
            "alertsBody",
            "iocListAdmin",
        )
    ) and (".role" in app_js or '["role"]' in app_js)
    report.check(
        api_complete and app_complete,
        "Uzupełniony klient HTTP (api.js) oraz logika UI, RBAC, KPI, raw_log i motyw (app.js)",
        "Uzupełnij wszystkie metody iocsApi/logsApi w api.js oraz logikę RBAC (#navConfig), KPI, raw_log, czyszczenia DOM i motywu w app.js.",
    )

    css_clean = _strip_css_comments(_read_text(project_root / "frontend/style.css"))
    has_css_vars = all(var in css_clean for var in ("--bg", "--card-bg", "--text", "--primary"))
    report.check(
        ":root" in css_clean and "body.dark" in css_clean and has_css_vars,
        "Autorska warstwa wizualna (:root, body.dark i zmienne CSS) w frontend/style.css",
        "Zastąp surowy szkielet w style.css własnymi zmiennymi (:root, body.dark: --bg, --card-bg, --text, --primary).",
    )

    html_clean = re.sub(r"<!--[\s\S]*?-->", "", _read_text(project_root / "frontend/index.html"))
    csp_ok, csp_hint = _check_csp_meta(html_clean)
    no_cdn = not re.search(
        r'<(?:script|link)\b[^>]*(?:src|href)=["\']https?://', html_clean, re.IGNORECASE
    )
    no_inline_style = not re.search(r'\sstyle\s*=\s*["\']', html_clean, re.IGNORECASE)
    has_views = all(vid in html_clean for vid in ("viewDashboard", "viewConfig", "rawLogDialog"))
    html_hint = csp_hint or (
        "Usuń zewnętrzne zasoby CDN z index.html."
        if not no_cdn
        else ("Usuń style liniowe `style=\"...\"` z index.html." if not no_inline_style else "Brak wymaganych widoków DOM w index.html.")
    )
    report.check(
        csp_ok and no_cdn and no_inline_style and has_views,
        "Aktywne CSP (script-src 'self'), widoki DOM, brak CDN i stylów inline w index.html",
        html_hint,
    )

    return report

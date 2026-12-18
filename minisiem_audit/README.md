# Pakiet audytowy `minisiem_audit` (Lab 09)

Narzędzie do samodzielnej weryfikacji projektu `miniSIEM` w trakcie pracy oraz przed obroną na Laboratorium 10.
Działa w **oddzielnym środowisku wirtualnym (`.venv`)**, dzięki czemu nie zmienia zamkniętej listy 12 pakietów w `backend/requirements.txt` projektu.

## 1. Struktura pakietu

```text
minisiem_audit/
├── README.md                 # Dokumentacja, instalacja i opis narzędzi
├── requirements.txt          # Zależności oddzielnego .venv (ruff, bandit, requests)
├── check_dod.py              # Główny skrypt CLI: parsuje argumenty, uruchamia 4 etapy i drukuje wynik
└── checks/
    ├── __init__.py           # Wspólna klasa StageReport do raportowania [PASS] / [FAIL] / [SKIP]
    ├── s1_sast_tools.py      # Etap 1 (5 pkt):  analiza statyczna SAST (Ruff + Bandit)
    ├── s2_spec_check.py      # Etap 2 (5 pkt):  zgodność struktury i kodu ze specyfikacją
    ├── s3_dast_api.py        # Etap 3 (5 pkt):  testy działania uruchomionego API (DAST)
    └── s4_dast_owasp.py      # Etap 4 (10 pkt): mini-pentest bezpieczeństwa OWASP (DAST)
```

## 2. Instalacja i szybkie uruchomienie

### Jednorazowa konfiguracja środowiska (`.venv`)

W terminalu wewnątrz katalogu `minisiem_audit/`:

```powershell
# Windows (PowerShell)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

```bash
# Linux / macOS
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Uruchomienie audytu

Przed pełnym sprawdzeniem uruchom backend (`python run.py`) i frontend projektu (np. `http://127.0.0.1:5500`):

```bash
# 1. Standardowe uruchomienie lokalne
python check_dod.py --root ../moj-minisiem

# 2. Backend lub frontend działający na innym serwerze / porcie
python check_dod.py --root ../moj-minisiem --api-url http://192.168.56.10:8000 --frontend-url http://192.168.56.10:5500

# 3. Wyłącznie analiza statyczna (Etapy 1–2, bez uruchomionego serwera)
python check_dod.py --root ../moj-minisiem --skip-dast
```

| Flaga | Domyślna wartość | Znaczenie |
| :--- | :--- | :--- |
| `--root` | `.` | Ścieżka do katalogu głównego projektu `miniSIEM` |
| `--api-url` | `http://127.0.0.1:8000` | Adres uruchomionego backendu FastAPI |
| `--frontend-url` | `http://127.0.0.1:5500` | Adres uruchomionego frontendu (`none`, aby pominąć) |
| `--skip-dast` | *(wyłączone)* | Pomija testy HTTP (uruchamia tylko Etapy 1 i 2) |

## 3. Zakres 4 etapów weryfikacji (25 pkt w arkuszu oceny)

1. **Etap 1 — Analiza statyczna SAST (5 pkt):** skan katalogu `backend/app/` narzędziami `Ruff` (`E, F, B, S`, tryb `--isolated`) oraz `Bandit`.
2. **Etap 2 — Zgodność ze specyfikacją (5 pkt):** wymagane pliki, aktywne wpisy `.gitignore` (`.env`, `.db`, `.parquet`, `.venv`), własny `SECRET_KEY` (gdy `.env` jest obecny), zaktualizowane `README.md`, zamknięte `requirements.txt`, składnia SQLAlchemy 2.0, 5 modeli ORM z relacjami kaskadowymi, 9 schematów Pydantic z walidacją `IOCCreate`, brak zaślepek `501`/`NotImplementedError`, `subprocess.run(..., shell=False, timeout=...)`, ochrona `STORAGE_DIR` i Parquet/`groupby`+`rolling`, brak niebezpiecznych sinków DOM/JS (`innerHTML`, `outerHTML`, `eval`, `alert`, `confirm`), aktywne CSP (`script-src 'self'` bez `unsafe-inline`/`unsafe-eval`), brak CDN i stylów inline oraz własny `style.css` (`:root`, `body.dark`, zmienne CSS).
3. **Etap 3 — Testy działania API (5 pkt):** dostępność serwera i aktywnego CSP na frontendzie, logowanie `admin`/`analyst`, odczyt `/api/hosts`, `/api/alerts` (w tym z filtrami), obsługa `404` na `/telemetry`, `/logs` i `/iocs/{id}`, pełny cykl CRUD `/api/iocs` (wraz z duplikatem `400`) na testowym IP z automatycznym sprzątaniem po sobie.
4. **Etap 4 — Mini-pentest OWASP (10 pkt):** blokady `401` bez sesji, blokady `403` dla roli `analyst` (BFLA na `/hosts` i `/iocs`), odrzucanie fałszywych JWT (tampering + `alg=none`), ochrona przed Mass Assignment roli `ADMIN` *(tworzy testowe konto `_audit_mass_assign` lub akceptuje `422`)*, fuzzing walidacji `422`, odporność na SQLi w `/api/alerts`, flagi ciasteczka `HttpOnly`+`SameSite=Lax` oraz Path Traversal po HTTP (API i frontend).

## 4. Narzędzia SAST (`Ruff` i `Bandit`) — dokumentacja i wykluczenia

Jeśli Etap 1 zgłosi uwagę z kodem reguły (np. `F401`, `B006`, `S105`, `S602`, `B608`), szczegóły i sposób naprawy znajdziesz w oficjalnej dokumentacji:

- **Ruff** ([katalog reguł Ruff](https://docs.astral.sh/ruff/rules/)) — linter sprawdzający błędy składni i logiki (`E`, `F`), dobre praktyki (`B` — `flake8-bugbear`) oraz reguły bezpieczeństwa (`S`, odpowiednik `flake8-bandit`).
- **Bandit** ([lista testów Bandit](https://bandit.readthedocs.io/en/latest/plugins/index.html)) — skaner bezpieczeństwa SAST wykrywający w kodzie Pythona podatności, m.in. `subprocess(..., shell=True)`, `eval()`/`exec()`, sklejanie zapytań SQL czy wyłączoną weryfikację certyfikatów TLS.
- **Wykluczenia laboratoryjne (*False Positives*):** w `checks/s1_sast_tools.py` pominięto wybrane reguły dające fałszywe alarmy w środowisku laboratoryjnym (m.in. `B008` dla `Depends(...)` w FastAPI, `AutoAddPolicy` dla lokalnych VM oraz bezpieczne `subprocess.run(..., shell=False)`). Wykluczenie `S105`/`S106` dotyczy wyłącznie plików startowych (`config.py`, `auth.py`, `token.py`, `dependencies.py`) — zahardkodowane hasła SSH w kodzie zespołu oraz `shell=True` pozostają aktywne i blokują zaliczenie Etapu 1.

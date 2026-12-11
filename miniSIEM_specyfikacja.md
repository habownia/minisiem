# Specyfikacja Techniczna Projektu Końcowego: `miniSIEM` (Laboratoria 08–09)

**Przedmiot:** Programowanie Skryptowe (Studia I stopnia, Semestr III, Kierunek: Cyberbezpieczeństwo)  
**Czas realizacji:** Laboratorium 08 + Laboratorium 09 + praca własna • **Zaliczenie:** Laboratorium 10  
**Forma pracy:** Zespołowa w parach (2 osoby — wspólne repozytorium Git, obowiązek znajomości 100% kodu przez obie osoby)  
**Zakres zadania:** Rozbudowa samowystarczalnego pakietu startowego (`starter/`) do pełnego systemu monitorowania zasobów maszyn, przyrostowego zbierania i archiwizacji dzienników zdarzeń w formacie `Apache Parquet`, korelacji incydentów w `pandas` oraz bezpiecznej prezentacji danych zgodnie z wymaganiami OWASP Top 10:2025.

> **Wskazówka na start:** Zanim zagłębisz się w szczegółowe kontrakty i wymagania, warto najpierw wykonać **Etap 0** z Sekcji 4 (*Zero-Edit Boot*). Uruchomienie gotowego szkieletu, obejrzenie widoków interfejsu użytkownika oraz przetestowanie podstawowego działania aplikacji i interaktywnej dokumentacji API Swagger UI (`http://127.0.0.1:8000/docs`) znacznie ułatwi zrozumienie pozostałych części niniejszej specyfikacji.

---

## 1. Koncepcja Funkcjonalna Systemu `miniSIEM`

### 1.1. Przeznaczenie i główne obszary działania
Systemy klasy **SIEM** (*Security Information and Event Management*) stanowią podstawowe narzędzie pracy zespołów bezpieczeństwa (**SOC** — *Security Operations Center*). W rozproszonej infrastrukturze administratorzy i analitycy nie przeglądają ręcznie dzienników zdarzeń osobno na każdym serwerze — zamiast tego centralny system zbiera dane z wielu różnych systemów operacyjnych, sprowadza je do wspólnego formatu i automatycznie wychwytuje wzorce świadczące o próbie włamania.

Budowana aplikacja webowa **`miniSIEM`** realizuje cztery zadania operacyjne:
1. **Monitorowanie kondycji maszyn (Telemetria):** odczyt na żądanie bieżącego obciążenia procesora, pamięci RAM, przestrzeni dyskowej oraz czasu pracy (*uptime*) monitorowanych stacji i serwerów — zarówno maszyny lokalnej, jak i maszyn zdalnych dostępnych przez sieć — wraz z oceną stanu zasobów względem progów ostrzegawczych (`OK` / `WARNING` / `OFFLINE`).
2. **Przyrostowe gromadzenie i dowodowa archiwizacja logów:** pobieranie z dzienników systemowych (Windows, Linux, macOS) wyłącznie nowych zdarzeń uwierzytelniania (od zapamiętanego znacznika ostatniego odczytu), ich normalizacja do ujednoliconego rekordu oraz **trwały zapis każdej pobranej paczki w skompresowanym archiwum plikowym przed analizą**, z zachowaniem pełnego oryginalnego wpisu (`raw_log`) jako niemodyfikowalnego materiału dowodowego.
3. **Wielowarstwowa detekcja incydentów i Rejestr Reputacji IP (*Threat Intelligence / IoC*):** automatyczna korelacja zebranych zdarzeń połączona z bazą reputacji sieciowych adresów źródłowych, w której każdy adres IP posiada jeden z trzech statusów:
   * **`UNKNOWN`** *(nieznany)* — status nadawany **automatycznie** każdemu nowemu adresowi IP napotkanemu po raz pierwszy w logach; aktywność z takiego adresu podlega standardowej obserwacji,
   * **`BANNED`** *(zablokowany / wrogi)* — status nadawany **ręcznie przez Administratora** (np. znanym skanerom i hostom atakującym) albo **automatycznie przez silnik korelacji** w momencie wykrycia ataku tego samego IP na więcej niż jedną monitorowaną maszynę; każde zdarzenie z adresu `BANNED` wywołuje alarm najwyższego stopnia (`CRITICAL`),
   * **`TRUSTED`** *(zaufany / biała lista)* — status nadawany **ręcznie przez Administratora** zweryfikowanym maszynom własnym (np. stacji administratora lub autoryzowanemu skanerowi podatności) w celu wyciszenia fałszywych alarmów (*False Positives*).
4. **Podział ról operatorów w panelu webowym (RBAC):**
   * **Analityk SOC (`ANALYST`)** korzysta wyłącznie z widoku *Monitoring* — kontroluje kondycję maszyn, wyzwala pobór i analizę logów, filtruje tabelę alertów oraz bada oryginalne wpisy źródłowe, bez możliwości modyfikowania konfiguracji systemu,
   * **Administrator (`ADMIN`)** posiada pełne uprawnienia Analityka, a dodatkowo w widoku *Konfiguracja* zarządza listą monitorowanych maszyn oraz ręcznie klasyfikuje adresy w Rejestrze Reputacji IP (`TRUSTED` / `BANNED` / `UNKNOWN`).

![Architektura funkcjonalna systemu miniSIEM](diagrams/minisiem_architektura_funkcjonalna.svg)

### 1.2. Widok *Panel monitoringu*, wskaźniki KPI oraz inspekcja wpisu źródłowego (`raw_log`)
Główny ekran operacyjny aplikacji (*Panel monitoringu*) składa się z trzech współpracujących ze sobą stref:
* **Pasek wskaźników podsumowujących (KPI):** trzy kafelki liczbowe na górze ekranu prezentujące bieżący obraz sytuacji: liczbę skonfigurowanych maszyn (*Monitorowane maszyny*), łączną liczbę aktualnie wyświetlanych alertów (*Wszystkie alerty*) oraz liczbę incydentów najwyższego ryzyka wśród nich (*Alerty krytyczne `CRITICAL`*). Liczniki alertów reagują dynamicznie na wybrane przez operatora filtry.
* **Siatka kart monitorowanych maszyn:** osobna karta dla każdego hosta prezentująca jego nazwę, adres IP, system operacyjny, tryb połączenia (`LOCAL` / `SSH`), ostatnio odczytane parametry zasobów (CPU, RAM, dysk, czas pracy i odznakę statusu) oraz dwa przyciski operacyjne: *Odśwież metryki* i *Pobierz i analizuj logi*.
* **Tabela wykrytych alertów i okno modalne inspekcji wpisu źródłowego (`raw_log`):** tabela prezentuje incydenty od najnowszych z możliwością filtrowania po poziomie ważności (`CRITICAL`, `WARNING`, `INFO`) oraz po konkretnej maszynie. W każdym wierszu znajdują się znormalizowane kolumny ułatwiające szybką ocenę (*triaż*), a w ostatniej kolumnie (*Szczegóły*) przycisk otwierający **natywne okno modalne ze szczegółami zdarzenia**. Okno to wyświetla nagłówek z metadanymi wybranego alertu (czas UTC, typ i poziom ważności, źródłowe IP, atakowany użytkownik) oraz pełny, niezmodyfikowany wpis źródłowy z dziennika systemu operacyjnego (`raw_log` — np. oryginalną linię demona `sshd` z Linuksa albo pełny zserializowany obiekt zdarzenia `4625` z Windows). Treść w oknie modalnym jest renderowana wyłącznie jako czysty tekst, dzięki czemu złośliwe znaczniki HTML/JS wstrzyknięte przez intruza w polu loginu nie mogą wykonać się w przeglądarce analityka.

### 1.3. Klasyfikacja zdarzeń, typy alertów i warunki ich powstawania
W systemie `miniSIEM` rozróżniamy **surowe zdarzenia z kolektora** (zapisywane bez zmian w archiwum Parquet) oraz **alerty bezpieczeństwa** zapisywane w bazie operacyjnej po przejściu przez silnik korelacji. To, czy zdarzenie stanie się alertem i jaki otrzyma poziom ważności (`severity`: `INFO`, `WARNING`, `CRITICAL`), zależy od **reputacji źródłowego adresu IP**, **liczby prób w oknie czasowym**, **rodzaju atakowanego konta** oraz **historii aktywności tego IP na innych maszynach**:

| Typ alertu (`alert_type`) | Pochodzenie | Kiedy powstaje i od czego zależy poziom ważności (`severity`) |
| :--- | :--- | :--- |
| **`FAILED_LOGIN`**<br>**`INVALID_USER`**<br>**`WIN_FAILED_LOGIN`**<br>**`SUDO_USAGE`** | Pojedyncze zdarzenie z kolektora (poniżej progów korelacji) | Pojedyncza nieudana próba uwierzytelnienia SSH (błędne hasło lub nieistniejące konto), odrzucone logowanie Windows (`Event ID 4625`) lub zdarzenie `sudo` posiadające sieciowy adres źródłowy. Poziom zależy od statusu IP w Rejestrze Reputacji: dla **`TRUSTED`** alert jest pomijany (lub ma poziom `INFO`), dla **`UNKNOWN`** powstaje alert **`WARNING`**, a dla **`BANNED`** od razu **`CRITICAL`**. |
| **`BRUTE_FORCE`** | Reguła korelacji czasowej (`LogAnalyzer`) | Wykrycie serii siłowego odgadywania hasła: co najmniej **5 nieudanych prób logowania** z tego samego niezaufanego adresu IP w **ruchomym oknie 5 minut** ➔ poziom **`CRITICAL`**. |
| **`PRIVILEGED_ACCOUNT_ATTACK`** | Reguła ochrony kont administracyjnych (`LogAnalyzer`) | Nieudane próby logowania wymierzone w konta uprzywilejowane (`root`, `admin`, `administrator` — niezależnie od wielkości liter). Pojedyncza próba z adresu `UNKNOWN` ma poziom `WARNING`, natomiast już od **3 prób w oknie 5 minut** (lub natychmiast z adresu `BANNED`) incydent eskaluje do **`CRITICAL`**. |
| **`CROSS_HOST_ATTACK`** | Reguła korelacji międzyhostowej (`LogAnalyzer`) | Ten sam niezaufany adres IP wygenerował w ciągu ostatnich **30 minut** alert również na **innej monitorowanej maszynie** (oznaka skanowania sieci lub ruchu bocznego *Lateral Movement*) ➔ poziom **`CRITICAL`** oraz **automatyczna zmiana statusu IP w rejestrze na `BANNED`**. |

**Przykład kompletnego rekordu alertu skorelowanego prezentowanego w systemie:**
* **Czas (UTC):** `2026-12-10T16:42:18Z` • **Maszyna:** `ubuntu-vm-01` (`host_id = 2`)
* **Poziom (`severity`):** `CRITICAL` • **Typ (`alert_type`):** `BRUTE_FORCE`
* **Źródłowe IP (`source_ip`):** `192.168.56.1` • **Użytkownik (`target_user`):** `siem_test_user`
* **Opis (`message`):** `"Wykryto atak Brute-Force: 6 nieudanych prób logowania SSH w oknie 5 min z IP 192.168.56.1"`
* **Wpis źródłowy w oknie modalnym (`raw_log`):** `"Dec 10 16:42:18 ubuntu-vm-01 sshd[4182]: Failed password for invalid user siem_test_user from 192.168.56.1 port 54328 ssh2"`

---

## 2. Architektura Techniczna i Wymagania Środowiskowe

### 2.1. Stos technologiczny i ograniczenia zależności
System działa w architekturze klient–serwer (REST API + SPA):
* **Backend (Python 3.10+):** FastAPI, Uvicorn, SQLAlchemy 2.0 (zapytania `select()`, lokalna baza SQLite `siem.db`), Pydantic v2, `bcrypt`, `PyJWT` (token w pamięci operacyjnej klienta + ciasteczko `HttpOnly`), `python-dotenv`.
* **Komunikacja z systemami operacyjnymi:** `psutil` (telemetria lokalna), `subprocess.run` z `shell=False` (odczyt lokalnych dzienników zdarzeń), `paramiko` (zdalny odczyt telemetrii i dzienników po protokole SSH).
* **Archiwizacja i korelacja danych:** `pyarrow` (zapis i odczyt kolumnowych plików Apache Parquet z kompresją `snappy`) oraz `pandas` (analiza i grupowanie zdarzeń).
* **Frontend:** Czysty HTML5 (w tym natywne okna `<dialog>`), autorski arkusz `style.css` połączony zmiennymi CSS z siatką układu `siem.css`, moduły JavaScript ES6 oraz `Fetch API`.
* **Zamknięta lista bibliotek:** Obowiązuje bezwzględny zakaz instalowania pakietów Pythona spoza pliku `backend/requirements.txt` oraz zakaz dołączania zewnętrznych bibliotek i frameworków JS/CSS (np. Bootstrap, Tailwind, jQuery, React, Chart.js).

### 2.2. Wymagane środowisko testowe (2 systemy operacyjne i 2 kanały)
Projekt musi aktywnie monitorować **minimum 2 maszyny o różnych systemach operacyjnych**:
1. **1× Windows** (komputer fizyczny lub maszyna wirtualna),
2. **1× Linux lub macOS** (maszyna wirtualna np. Ubuntu/Debian w VirtualBox/Vagrant/VMware lub komputer fizyczny).

Konfiguracja musi wykorzystywać oba tryby komunikacji:
* **`LOCAL`** (maszyna, na której działa serwer FastAPI): telemetria przez `psutil`, dzienniki zdarzeń przez `subprocess.run(..., shell=False)`.
* **`SSH`** (druga maszyna dostępna przez sieć lokalną lub przekierowanie portów VM): telemetria oraz dzienniki zdarzeń przez `RemoteClient` (`paramiko`).
* **Wymagane uprawnienia odczytu logów:** na hoście **Windows** odczyt dziennika `Security` (`Event ID 4625`) wymaga uruchomienia terminala z serwerem backendu z uprawnieniami **Administratora** (lub konta w grupie *Czytelnicy dziennika zdarzeń*); na hoście **Linux** odczyt `journalctl` dla usług SSH wymaga przynależności użytkownika do grupy `adm` lub `systemd-journal` (ewentualnie nieinteraktywnego `sudo -n`).

### 2.3. Mapa plików pakietu startowego (`starter/`)
Pakiet `starter/` stanowi kompletne repozytorium projektu uruchamiające się bez błędów od razu po instalacji pakietów (*Zero-Edit Boot*). Podział aplikacji na poniższe moduły jest obowiązkowy.

Legenda: `✅` — moduł gotowy (bez zmian) • `🛠️` — moduł szkieletowy do rozbudowy / aktualizacji przez zespół

```text
minisiem-project/
├── .gitignore                         # ✅ Wykluczenie .venv/, .env, *.db, backend/storage/*.parquet, __pycache__/
├── README.md                          # 🛠️ Instrukcja startera -> zastąpienie dokumentacją zrealizowanego projektu (Sekcja 5.2)
├── backend/
│   ├── run.py                         # ✅ Skrypt uruchomieniowy Uvicorn (z Lab 03)
│   ├── seed.py                        # ✅ Inicjalizacja kont 'admin' (ADMIN), 'analyst' (ANALYST) i lokalnego wpisu Host
│   ├── requirements.txt               # ✅ Zamknięta lista 12 zależności Pythona
│   ├── .env.example                   # ✅ Szablon zmiennych środowiskowych (.env)
│   ├── storage/                       # ✅ Katalog archiwów .parquet (tworzony automatycznie przez config.py)
│   └── app/
│       ├── __init__.py
│       ├── database.py                # ✅ Silnik SQLite, SessionLocal, Base (z Lab 03)
│       ├── dependencies.py            # ✅ Gotowe get_db i get_current_user (z Lab 03)
│       ├── main.py                    # ✅ Instancja FastAPI, CORS i rejestracja auth_router + siem_router
│       ├── core/
│       │   ├── __init__.py
│       │   ├── config.py              # ✅ Odczyt .env: JWT, SQLite, SSH_*, TELEMETRY_WARN_*, STORAGE_DIR
│       │   └── security.py            # ✅ Funkcje bcrypt oraz JWT (z Lab 03)
│       ├── models/
│       │   ├── __init__.py            # ✅ Rejestracja modeli ORM w Base.metadata
│       │   ├── user.py                # ✅ Model User z polem role ('ADMIN' | 'ANALYST', domyślnie 'ANALYST')
│       │   └── siem.py                # 🛠️ Gotowy wzorzec Host + implementacja 4 modeli: LogSource, LogArchive, IPRegistry, Alert
│       ├── schemas/
│       │   ├── __init__.py
│       │   ├── token.py, user.py      # ✅ Schematy Auth z rolą w UserResponse (brak roli w UserCreate — ochrona Mass Assignment)
│       │   └── siem.py                # 🛠️ Gotowy wzorzec Host* (ipaddress, Literal, Field) + implementacja IOC*, Telemetry*, LogFetch*, Alert*
│       ├── routers/
│       │   ├── __init__.py
│       │   ├── auth.py                # ✅ Endpointy /api/auth/* (z Lab 03)
│       │   └── siem.py                # 🛠️ Główny router domenowy: gotowy wzorzec /hosts (z RBAC) + implementacja i zabezpieczenie /iocs, /telemetry, /logs, /alerts
│       └── services/
│           ├── __init__.py
│           ├── remote_client.py       # ✅ Klient SSH paramiko (menedżer kontekstu `with RemoteClient(...)`)
│           ├── log_collector.py       # 🛠️ Wywołania subprocess(shell=False), zapytania do dzienników OS, telemetria i parsery
│           └── log_analyzer.py        # 🛠️ Ochrona Path Traversal STORAGE_DIR, zapis/odczyt Parquet oraz wielowarstwowa korelacja SOC w pandas
│
├── frontend/
│   ├── index.html                     # 🛠️ Kompletny szablon widoków i okien <dialog> + dodanie meta-tagu Content-Security-Policy
│   ├── style.css                      # 🛠️ Surowy wireframe startowy -> wdrożenie autorskiej warstwy wizualnej (:root i body.dark)
│   ├── auth.css                       # ✅ Style okna logowania i paska sesji (z Lab 03)
│   ├── siem.css                       # ✅ Siatka układu kart, formularzy i tabel oparta na zmiennych CSS ze style.css
│   └── js/
│       ├── main.js                    # ✅ Punkt wejścia ES6 (bootstrap uruchamiający initApp i initAuth — z Lab 03)
│       ├── auth.js                    # ✅ Obsługa logowania <dialog> i sesji HttpOnly (z Lab 03)
│       ├── dom.js                     # ✅ Bezpieczne funkcje createEl (textContent) i clearContainer
│       ├── api.js                     # 🛠️ Gotowe request(), authApi i hostsApi; implementacja iocsApi oraz logsApi
│       └── app.js                     # 🛠️ Główny moduł UI: gotowy wzorzec Host + implementacja Dark Mode, IoC, telemetrii, tabeli alertów i modala raw_log
│
└── tools/
    ├── trigger_ssh_events.py          # ✅ Generator testowych nieudanych logowań SSH (w tym --test-html-login)
    └── trigger_win_events.ps1         # ✅ Generator testowych zdarzeń Windows Event ID 4625 (w tym -TestHtmlLogin)
```

---

## 3. Kontrakty Modelu Danych, Schematów i Interfejsów

### 3.1. Kontrakt modeli ORM SQLAlchemy 2.0 (`backend/app/models/siem.py`)
W pliku `models/siem.py` dostarczony jest gotowy model `Host`. Zespół samodzielnie implementuje pozostałe **4 modele** zgodnie z poniższą specyfikacją kolumn (typowanie `Mapped[...]` i `mapped_column(...)` z SQLAlchemy 2.0):

| Klasa ORM (`__tablename__`) | Rola w systemie | Wymagane kolumny i ograniczenia |
| :--- | :--- | :--- |
| **`Host`** (`"hosts"`) *(gotowy wzorzec)* | Rejestr monitorowanych maszyn (zarządzany w UI; **bez haseł/kluczy SSH**) | `id`: `int` (PK, index), `hostname`: `String(100)`, `ip_address`: `String(45)` (index), `os_type`: `String(20)` (`"WINDOWS"` \| `"LINUX"` \| `"MACOS"`), `connection_mode`: `String(20)` (`"LOCAL"` \| `"SSH"`, default `"LOCAL"`), `ssh_user`: `String(64) \| None`, `ssh_port`: `Integer` (default `22`), `is_active`: `Boolean` (default `True`), `created_at`: `DateTime(timezone=True)` (default `utc_now`). Wymagane relacje `relationship(..., cascade="all, delete-orphan")` do `LogSource`, `LogArchive`, `Alert`. |
| **`LogSource`** (`"log_sources"`) *(do implementacji)* | Stan przyrostowego pobierania logów (automatyczny zapis w backendzie) | `id`: `int` (PK, index), `host_id`: `int` (`ForeignKey("hosts.id", ondelete="CASCADE")`, `unique=True`, `nullable=False`), `log_type`: `String(30)` (default `"security"`), `last_fetch`: `DateTime(timezone=True) \| None` (`nullable=True`). |
| **`LogArchive`** (`"log_archives"`) *(do implementacji)* | Rejestr plików `.parquet` zapisanych w `backend/storage/` | `id`: `int` (PK, index), `host_id`: `int` (`ForeignKey("hosts.id", ondelete="CASCADE")`, `index=True`, `nullable=False`), `created_at`: `DateTime(timezone=True)` (default `utc_now`), `filename`: `String(255)` (`nullable=False`), `record_count`: `Integer` (default `0`, `nullable=False`). |
| **`IPRegistry`** (`"ip_registry"`) *(do implementacji)* | Rejestr reputacji adresów IP (zarządzany w UI oraz aktualizowany przez `LogAnalyzer`) | `id`: `int` (PK, index), `ip_address`: `String(45)` (`unique=True`, `index=True`, `nullable=False`), `status`: `String(20)` (default `"UNKNOWN"` — wartości `"TRUSTED"` \| `"BANNED"` \| `"UNKNOWN"`), `notes`: `String(255) \| None` (`nullable=True`), `last_seen`: `DateTime(timezone=True)` (default `utc_now`, `nullable=False`). |
| **`Alert`** (`"alerts"`) *(do implementacji)* | Wykryte incydenty bezpieczeństwa (prezentacja i filtrowanie w UI) | `id`: `int` (PK, index), `host_id`: `int` (`ForeignKey("hosts.id", ondelete="CASCADE")`, `index=True`, `nullable=False`), `timestamp`: `DateTime(timezone=True)` (`index=True`, `nullable=False`), `alert_type`: `String(50)` (`nullable=False`), `source_ip`: `String(45)` (`index=True`, `nullable=False`), `target_user`: `String(100)` (`nullable=False`), `severity`: `String(20)` (`index=True`, `nullable=False` — `"INFO"` \| `"WARNING"` \| `"CRITICAL"`), `message`: `String(500)` (`nullable=False`), `raw_log`: `Text` (`nullable=False`). |

### 3.2. Kontrakt schematów Pydantic v2 (`backend/app/schemas/siem.py`)
W pliku `schemas/siem.py` dostarczone są kompletne schematy wzorcowe dla modelu `Host` (`HostCreate`, `HostUpdate`, `HostResponse`), ilustrujące ograniczanie długości i zakresów (`Field`), zawężanie dozwolonych wartości słownikowych (`Literal[...]`), walidację adresu IPv4/IPv6 dekoratorem `@field_validator` z modułem standardowym `ipaddress` oraz serializację obiektów ORM (`ConfigDict(from_attributes=True)`). Wzorując się na nich oraz na modelach z Sekcji 3.1 i oczekiwaniach warstwy UI (`frontend/js/app.js`), zespół implementuje pozostałe schematy:

| Grupa schematów | Przeznaczenie i ogólne wytyczne kontraktowe |
| :--- | :--- |
| **`HostCreate`, `HostUpdate`, `HostResponse`** *(gotowy wzorzec w starterze)* | Wzorzec referencyjny walidacji wejścia (`Field`, `Literal`, `@field_validator` z `ipaddress`), częściowej aktualizacji (`... \| None = None`) oraz odpowiedzi z ORM. |
| **`IOCCreate`, `IOCUpdate`, `IOCResponse`** | Schematy wejścia i wyjścia dla modelu `IPRegistry` (Sekcja 3.1). Wymagana walidacja poprawności formatu `ip_address` (na etapie tworzenia), ograniczenie `status` do trzech dozwolonych stanów reputacji oraz limit długości `notes` zgodny z kolumną bazy. W `IOCUpdate` pola modyfikowalne są opcjonalne. |
| **`TelemetryResponse`** | Bieżące metryki kondycji maszyny zwracane do karty hosta w UI (schemat niepowiązany z tabelą ORM). Wymagane pola JSON: `host_id`, `hostname`, `os_type`, `connection_mode`, wartości procentowe `cpu_percent`, `ram_percent`, `disk_percent` (`float`), czytelny czas pracy `uptime` (`str`), `status` (`"OK"` \| `"WARNING"` \| `"OFFLINE"`) oraz znacznik pomiaru `checked_at` (`datetime`). |
| **`LogFetchResponse`** | Podsumowanie pojedynczego uruchomienia potoku pobrania i analizy logów zwracane do UI: `host_id`, liczba pobranych zdarzeń `fetched_records`, nazwa zapisanego pliku `archive_file` (`str \| None`) oraz liczba wygenerowanych alertów `alerts_created`. |
| **`AlertResponse`** | Schemat wyjściowy pojedynczego incydentu serializujący pola modelu `Alert` (Sekcja 3.1) na potrzeby tabeli alertów oraz okna podglądu `raw_log` w UI. |

### 3.3. Wewnętrzny kontrakt kolektora logów i rekordu Parquet (`LogCollector` ➔ `LogAnalyzer`)

Kolektor pobiera z monitorowanych systemów **wyłącznie wybrane zdarzenia bezpieczeństwa** (wszelkie wpisy informacyjne, takie jak udane logowania `Accepted password` czy otwarcie/zamknięcie sesji, są pomijane):
* **System Windows:** nieudane próby uwierzytelnienia z dziennika `Security` o identyfikatorze **`Event ID 4625`** ➔ kod `"WIN_FAILED_LOGIN"`.
* **System Linux (oraz macOS):** wpisy demona **OpenSSH (`ssh` / `sshd`)** oraz narzędzia **`sudo`** odpowiadające trzem kategoriom incydentów:
  * **`"FAILED_LOGIN"`** — odrzucenie hasła podczas logowania SSH (komunikaty `Failed password for ... from <IP>`),
  * **`"INVALID_USER"`** — próba logowania SSH na nieistniejące konto użytkownika (komunikaty `Invalid user <USER> from <IP>`),
  * **`"SUDO_USAGE"`** — wywołanie lub odrzucenie autoryzacji polecenia `sudo` (wpisy `sudo` zawierające m.in. użytkownika i `COMMAND=...` lub błąd uwierzytelniania; w braku adresu sieciowego `source_ip` przyjmuje `"LOCAL"` / `"LOCAL_CONSOLE"`).

Szkielet klasy `LogCollector` (`services/log_collector.py`) definiuje sygnatury metod odczytu i parsowania dzienników systemowych, które zespół wypełnia dla wykorzystywanych w projekcie systemów operacyjnych:

| Metoda w `LogCollector` | Rola i wymagania brzegowe |
| :--- | :--- |
| `run_local_powershell(ps_script, timeout=15)` | Uruchamia przekazany skrypt PowerShell za pośrednictwem `run_local_command` bezpośrednio przez proces `powershell` (bez pośrednictwa `cmd.exe`, w trybie nieinteraktywnym i z kodowaniem wyjścia `UTF-8`). |
| `build_windows_4625_ps_query(last_fetch=None, max_initial=30)` | Buduje zapytanie PowerShell pobierające zdarzenia nieudanego logowania (`Event ID 4625`) z dziennika `Security` i zwracające wynik w formacie JSON. Zapytanie musi działać przyrostowo od czasu `last_fetch` (lub pobierać maks. `max_initial` najnowszych zdarzeń przy pierwszym uruchomieniu) oraz wyodrębniać dane uwierzytelniania niezależnie od wersji językowej systemu Windows. |
| `build_linux_journalctl_args(last_fetch=None, use_sudo=False)` | Buduje listę argumentów wywołania `journalctl` (opcjonalnie z nieinteraktywnym `sudo -n`) dla usług SSH (`ssh` / `sshd`) oraz `sudo`, bez pagera, filtrując wpisy przyrostowo od czasu `last_fetch` (lub z ostatnich 24 godzin przy pierwszym uruchomieniu) w formacie umożliwiającym odczyt pełnej treści komunikatu oraz dokładnego czasu zdarzenia. |
| `build_macos_log_args(last_fetch=None)` | *(Wymagane, gdy drugą maszyną w zespole jest `MACOS`)* Buduje listę argumentów odczytu dziennika systemowego macOS dla zdarzeń uwierzytelniania (`sshd` / `sudo`) z przyrostowym filtrem czasu od `last_fetch`. |
| `parse_ssh_message(message, timestamp, raw_entry=None)` | Dopasowuje pojedynczy komunikat z Linuksa/macOS do skompilowanych wyrażeń regularnych w `LINUX_PATTERNS` dla trzech opisanych wyżej zdarzeń (`"FAILED_LOGIN"`, `"INVALID_USER"`, `"SUDO_USAGE"`) i zwraca znormalizowany słownik 6 pól albo `None` dla pozostałych wpisów dziennika. |
| `parse_windows_json_output(stdout)` | Przetwarza wyjście JSON zwrócone przez `build_windows_4625_ps_query` na listę znormalizowanych słowników 6 pól z kodem `"WIN_FAILED_LOGIN"`. |

Niezależnie od systemu źródłowego (`WINDOWS`, `LINUX`, `MACOS`) oraz trybu połączenia (`LOCAL`, `SSH`), główna metoda `LogCollector.collect_host_logs(...)` musi zwrócić listę znormalizowanych słowników (`list[dict]`), z których każdy posiada **dokładnie 6 kluczy** odpowiadających kolumnom pliku Parquet (`EXPECTED_COLUMNS` w `log_analyzer.py`):

| Klucz słownika / kolumna Parquet | Typ w Pythonie | Znaczenie i wymagana normalizacja |
| :--- | :--- | :--- |
| `timestamp` | `datetime` (UTC) | Czas wystąpienia zdarzenia odczytany z dziennika systemowego i sprowadzony do strefy UTC. |
| `source_ip` | `str` | Źródłowy adres IP; dla zdarzeń lokalnych bez adresu sieciowego (np. `"-"` w Windows lub lokalne `sudo`) wartość `"LOCAL_CONSOLE"` lub `"LOCAL"`. |
| `alert_type` | `str` | Pierwotny kod zdarzenia rozpoznany przez kolektor: `"FAILED_LOGIN"`, `"INVALID_USER"`, `"SUDO_USAGE"` lub `"WIN_FAILED_LOGIN"`. Wartość ta trafia bez zmian do archiwum `.parquet`; dopiero `LogAnalyzer` podczas zapisu incydentów do tabeli SQLite `alerts` zachowuje ten kod dla pojedynczych zdarzeń albo tworzy/eskaluje obiekty `Alert` z kodem reguły korelacji (`"BRUTE_FORCE"`, `"PRIVILEGED_ACCOUNT_ATTACK"`, `"CROSS_HOST_ATTACK"` — por. Sekcja 1.3). |
| `target_user` | `str` | Nazwa konta, którego dotyczyła próba uwierzytelnienia (dane niezaufane — kontrolowane przez stronę atakującą). |
| `message` | `str` | Czytelne dla operatora, jednozdaniowe podsumowanie zdarzenia (do 500 znaków) wyświetlane w kolumnie *Opis* tabeli alertów — zawierające kontekst próby (np. `"Nieudane logowanie SSH na konto root z adresu 192.168.56.1"`), w odróżnieniu od surowego pola `raw_log`. |
| `raw_log` | `str` | Pełny, oryginalny tekst wiersza logu lub zserializowany JSON zdarzenia (niemodyfikowany materiał źródłowy otwierany w oknie modalnym `<dialog>`). |

### 3.4. Kontrakt endpointów REST API

| Moduł | Metoda i ścieżka | Wejście / parametry | Odpowiedź sukcesu (`200` / `201` / `204`) | Obsługiwane wyjątki biznesowe i komunikacyjne* | Dostęp (RBAC) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `routers/auth.py` *(gotowy)* | `POST /api/auth/register`<br>`POST /api/auth/login`<br>`POST /api/auth/logout`<br>`GET /api/auth/me` | `UserCreate` / `OAuth2PasswordRequestForm` | `UserResponse` (`id`, `username`, `role`) / `Token` (+ cookie `HttpOnly`) | `400` (zajęty login), `401` (błędne dane logowania) | `login`, `register`: Publiczny *(rejestracja nadaje zawsze rolę `ANALYST`)*<br>`me`, `logout`: Zalogowany (`ADMIN`, `ANALYST`) |
| `routers/siem.py` *(sekcja Hosts)* | `GET /api/hosts`<br>`POST /api/hosts`<br>`PUT /api/hosts/{host_id}`<br>`DELETE /api/hosts/{host_id}` | `HostCreate` (`POST`),<br>`HostUpdate` (`PUT`) | `list[HostResponse]`,<br>`HostResponse`,<br>`204 No Content` (`DELETE`) | `400` (duplikat maszyny), `404` (brak `host_id`) | `GET`: Zalogowany (`ADMIN`, `ANALYST`)<br>`POST` / `PUT` / `DELETE`: **Tylko `ADMIN`** |
| `routers/siem.py` *(sekcja IoC)* | `GET /api/iocs`<br>`POST /api/iocs`<br>`PUT /api/iocs/{ioc_id}`<br>`DELETE /api/iocs/{ioc_id}` | `IOCCreate` (`POST`),<br>`IOCUpdate` (`PUT`) | `list[IOCResponse]`,<br>`IOCResponse`,<br>`204 No Content` (`DELETE`) | `400` (duplikat adresu IP), `404` (brak `ioc_id`) | `GET`: Zalogowany (`ADMIN`, `ANALYST`)<br>`POST` / `PUT` / `DELETE`: **Tylko `ADMIN`** |
| `routers/siem.py` *(sekcja Telemetry)* | `GET /api/hosts/{host_id}/telemetry` | `host_id` (path) | `TelemetryResponse` | `404` (brak `host_id`), `502` lub `503` (błąd połączenia SSH) | Zalogowany (`ADMIN`, `ANALYST`) |
| `routers/siem.py` *(sekcja Logs)* | `POST /api/hosts/{host_id}/logs` | `host_id` (path) | `LogFetchResponse` (`host_id`, `fetched_records`, `archive_file`, `alerts_created` — por. Sekcja 3.2) | `404` (brak `host_id`), `502` lub `503` (błąd połączenia SSH) | Zalogowany (`ADMIN`, `ANALYST`) |
| `routers/siem.py` *(sekcja Alerts)* | `GET /api/alerts` | Query: `severity` (opcj.), `host_id` (opcj.) | `list[AlertResponse]` | — | Zalogowany (`ADMIN`, `ANALYST`) |

*\*Uwaga do obsługi wyjątków HTTP (`try ... except` ➔ `HTTPException`):* Mechanizmy przekrojowe FastAPI automatycznie odrzucają błędne zapytania kodami **`401 Unauthorized`** (brak/wygaśnięcie sesji przez `Depends(get_current_user)`) oraz **`422 Unprocessable Entity`** (błąd walidacji schematu Pydantic). Natomiast weryfikację roli **`403 Forbidden`** (`if current_user.role != "ADMIN": raise HTTPException(...)`), istnienie i unikalność rekordów (`404`, `400`) oraz błędy komunikacji zdalnej SSH (blok **`try ... except`** przechwytujący `ConnectionError`, `TimeoutError`, `RuntimeError` i wyjątki `paramiko` ➔ `HTTPException(status_code=502/503, detail=...)`) zespół obsługuje jawnie w kodzie endpointów.

---

## 4. Etapy Implementacji (Zadania Wykonawcze)

### Etap 0: Uruchomienie pakietu startowego (*Zero-Edit Boot*)
1. Zainicjuj wspólne repozytorium Git zespołu (np. na GitHubie) zawartością katalogu `starter/`.
2. W katalogu `backend/` utwórz środowisko wirtualne `.venv`, zainstaluj pakiety (`pip install -r requirements.txt`) i skopiuj plik `.env.example` do `.env` (ustawiając własny `SECRET_KEY` o długości min. 32 znaków oraz poświadczenia SSH dla drugiej maszyny).
3. Wykonaj inicjalizację bazy startowej `python seed.py` oraz uruchom serwer `python run.py` (na systemie Windows uruchom terminal jako **Administrator**, aby w Etapie 3 możliwy był odczyt dziennika `Security`).
4. Uruchom warstwę `frontend/` przez lokalny serwer HTTP pod adresem **`http://127.0.0.1:5500`** (np. rozszerzenie Live Server na `frontend/index.html` lub `python -m http.server 5500 --bind 127.0.0.1` — użycie spójnego hosta `127.0.0.1` zapewnia poprawne przesyłanie ciasteczka `HttpOnly` `SameSite=Lax` po odświeżeniu `F5`).
* **Weryfikacja Etapu 0:** Logowanie na konta startowe `admin` / `Admin123!` (rola `ADMIN`) oraz `analyst` / `Analyst123!` (rola `ANALYST`), przełączanie zakładek *Monitoring* i *Konfiguracja* oraz dodawanie i edycja hostów działa od razu bez błędów w terminalu i w konsoli DevTools.

---

### Etap 1: Warstwa danych, kontrola dostępu RBAC (`ADMIN` / `ANALYST`) oraz Rejestr Reputacji IP
* **Pliki:** `backend/app/models/siem.py`, `backend/app/schemas/siem.py`, `backend/app/routers/siem.py`, `frontend/index.html`, `frontend/js/api.js`, `frontend/js/app.js`.
* **Wymagania implementacyjne:**
  1. **Modele i schematy (`backend/app/models/siem.py`, `backend/app/schemas/siem.py`):** Uzupełnij brakujące modele ORM w `models/siem.py` wraz z relacjami kaskadowymi w `Host` (Sekcja 3.1) oraz brakujące schematy walidacji i odpowiedzi w `schemas/siem.py` na wzór gotowych schematów `Host*` (Sekcja 3.2). Zrestartuj serwer (lub uruchom `python seed.py`), aby utworzyć nowe tabele w `siem.db`.
  2. **Egzekwowanie uprawnień RBAC w API — OWASP A01:2025 (*Broken Access Control*) (`backend/app/routers/siem.py`):**
     * zapoznaj się z gotowym wzorcem kontroli dostępu w sekcji `/api/hosts` w `routers/siem.py`: każda trasa wymaga aktywnej sesji przez `Depends(get_current_user)` (`401 Unauthorized`), a operacje modyfikujące konfigurację dodatkowo sprawdzają `if current_user.role != "ADMIN": raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, ...)` (analogicznie do ochrony przed BOLA z Wykładu 03),
     * na wzór sekcji `/api/hosts` zabezpiecz wszystkie pozostałe endpointy w `routers/siem.py` zgodnie z Tabelą 3.4: dodaj `Depends(get_current_user)` na wszystkich trasach (`/api/iocs*`, `/api/hosts/{host_id}/telemetry`, `/api/hosts/{host_id}/logs`, `/api/alerts`) oraz weryfikację `current_user.role != "ADMIN"` (`403 Forbidden`) w operacjach modyfikujących Rejestr IP (`POST`, `PUT`, `DELETE` na `/api/iocs*`).
  3. **Endpointy Rejestru Reputacji IP `/api/iocs*` (`backend/app/routers/siem.py`):** Zastąp zaślepki w `routers/siem.py` pełną obsługą CRUD na modelu `IPRegistry` (zapytania SQLAlchemy 2.0 `select(...)`, weryfikacja unikalności adresu IP oraz aktualizacja znacznika `last_seen` na bieżący czas UTC przy modyfikacji wpisu).
  4. **Polityka CSP oraz obsługa RBAC i Rejestru IP w warstwie klienta (`frontend/index.html`, `frontend/js/api.js`, `frontend/js/app.js`):**
     * w `frontend/index.html` w sekcji `<head>` aktywuj politykę `Content-Security-Policy` blokującą zewnętrzne i wstrzyknięte skrypty (OWASP A02/A05:2025):
       ```html
       <meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' http://127.0.0.1:8000 http://localhost:8000;">
       ```
     * uzupełnij metody klienta `iocsApi` w `frontend/js/api.js`, a w `frontend/js/app.js` ukryj zakładkę `#navConfig` klasą `.hidden` dla użytkowników o roli innej niż `"ADMIN"` (w callbacku `onLoginSuccess`) oraz zaimplementuj renderowanie i akcje tabeli `renderIocsAdminTable(iocs)` z wykorzystaniem `createEl` i okna potwierdzenia `<dialog id="confirmDeleteDialog">`.
* **Weryfikacja Etapu 1:** Niezalogowane żądanie `GET /api/iocs` lub `GET /api/alerts` zwraca `401`; po zalogowaniu na `analyst` (`Analyst123!`) zakładka *Konfiguracja* jest ukryta, a bezpośrednie wywołanie `POST /api/iocs` lub `DELETE /api/iocs/1` z tokenem analityka zwraca **`403 Forbidden`**; wysłanie `"ip_address": "127.0.0.1 & whoami"` przez `admin` zwraca `422`; CRUD Rejestru Reputacji IP działa na koncie `admin`.

---

### Etap 2: Bezpieczne wywołania systemowe i telemetria maszyn (`LOCAL` oraz `SSH`)
* **Pliki:** `backend/app/services/log_collector.py`, `backend/app/routers/siem.py`, `frontend/js/api.js`, `frontend/js/app.js`.
* **Wymagania implementacyjne:**
  1. **Bezpieczne uruchamianie procesów lokalnych — OWASP A05:2025 (`backend/app/services/log_collector.py`):** W `LogCollector` zaimplementuj `run_local_command` oraz `run_local_powershell` (Sekcja 3.3). Każde wywołanie lokalnego procesu musi odbywać się bez udziału powłoki systemowej (`shell=False`), z jawnym limitem czasu `timeout`, kodowaniem `UTF-8` (`errors="replace"`) oraz kontrolowaną obsługą wyjątków uruchomienia i przekroczenia czasu.
  2. **Odczyt telemetrii lokalnej i zdalnej (`backend/app/services/log_collector.py`, `backend/app/routers/siem.py`):** Zaimplementuj `LogCollector.collect_host_telemetry(host)` oraz endpoint `GET /api/hosts/{host_id}/telemetry` zgodnie z kontraktem z Sekcji 3.2 i 3.4:
     * dobierz mechanizm odczytu parametrów zasobów (obciążenie CPU, zajętość RAM, zajętość dysku systemowego oraz czas pracy *uptime*) odpowiednio do trybu połączenia maszyny (`LOCAL` vs zdalna sesja `RemoteClient` z poświadczeniami i limitem czasu z `app.core.config`) oraz jej systemu operacyjnego (`os_type`), wykorzystując narzędzia poznane na wcześniejszych wykładach i laboratoriach,
     * wyznacz status kondycji maszyny względem progów ostrzegawczych `TELEMETRY_WARN_*` z `config.py` (`"WARNING"` po przekroczeniu któregokolwiek progu, `"OK"` w normie, `"OFFLINE"` dla maszyny oznaczonej jako nieaktywna), a błędy komunikacji SSH przechwytuj w `try ... except` i zwracaj jako błąd HTTP `502` lub `503`.
  3. **Prezentacja w UI (`frontend/js/api.js`, `frontend/js/app.js`):** Uzupełnij wywołanie API w `logsApi.getTelemetry(hostId)` (`api.js`) oraz aktualizację metryk (`cpu_percent`, `ram_percent`, `disk_percent`, `uptime`) i odznaki statusu na karcie maszyny w `handleFetchTelemetry` (`app.js`).
* **Weryfikacja Etapu 2:** Przycisk *Odśwież metryki* prezentuje rzeczywiste parametry dla obu skonfigurowanych maszyn (`LOCAL` oraz `SSH`), a przy niedostępnej maszynie zdalnej wyświetla czytelny komunikat błędu w `#dashboardStatus` bez awarii serwera.

---

### Przepływ przetwarzania dla Etapów 3 i 4 (Potok ETL i Korelacja SOC)

Poniższy schemat przedstawia pełny cykl działania aplikacji od kliknięcia przycisku *„Pobierz i analizuj logi”* na karcie maszyny aż po wygenerowanie alertów bezpieczeństwa i aktualizację Rejestru Reputacji IP:

![Potok pobierania, archiwizacji Parquet i korelacji SOC](diagrams/minisiem_potok_etl_korelacja.svg)

> **Gdzie spina się cały potok (Kroki 1–6)?** Całą poniższą sekwencję orkiestruje endpoint `POST /api/hosts/{host_id}/logs` (funkcja `collect_and_analyze_logs` w `backend/app/routers/siem.py`), wywołując kolejno metody z `LogCollector` (`services/log_collector.py`) oraz `LogAnalyzer` (`services/log_analyzer.py`) i zwracając podsumowanie `LogFetchResponse` do `frontend/js/app.js`.

---

### Etap 3: Przyrostowe pobieranie logów i archiwizacja dowodowa `Apache Parquet`
* **Pliki:** `backend/app/services/log_collector.py`, `backend/app/services/log_analyzer.py`, `backend/app/routers/siem.py`.
* **Wymagania implementacyjne:**
  1. **Kolektor i normalizacja dzienników — `LogCollector` (`backend/app/services/log_collector.py`):** Zaimplementuj budowanie zapytań systemowych, wyrażenia regularne `LINUX_PATTERNS`, parsery (`parse_ssh_message`, `parse_windows_json_output`) oraz metodę `collect_host_logs(host, last_fetch, ssh_client)` zgodnie z kontraktem w Sekcji 3.3:
     * parsery muszą być odporne na nietypowe znaki w nazwie konta `target_user` (w tym znaczniki HTML generowane przełącznikiem `--test-html-login` / `-TestHtmlLogin`) oraz na różnice w serializacji pojedynczego rekordu vs listy rekordów JSON z PowerShella,
     * przy zdalnym wykonywaniu poleceń przez `RemoteClient` na systemach Linux/macOS bezpiecznie łącz listę argumentów za pomocą `shlex.join(args)`, aby zachować spójność parametrów zawierających spacje (np. znaczników czasu).
  2. **Bezpieczne składowanie dowodowe Parquet — `LogAnalyzer` (`backend/app/services/log_analyzer.py`):**
     * `resolve_safe_storage_path(filename)`: kanonizacja ścieżki (`Path.resolve()`) i weryfikacja (`is_relative_to(STORAGE_DIR)`), czy plik docelowy znajduje się ściśle wewnątrz katalogu `STORAGE_DIR` (ochrona przed *Path Traversal* — OWASP A01:2025; w razie naruszenia lub pustej nazwy zgłoś `ValueError`),
     * `save_logs_to_parquet(records, host_id)` oraz `load_logs_from_parquet(filename)`: zapis niepustej paczki o schemacie `EXPECTED_COLUMNS` do pliku `logs_host{host_id}_{UTC_timestamp}.parquet` (`pyarrow`, kompresja `snappy`, bez indeksu) oraz jej bezpieczny odczyt do ramki `pd.DataFrame`.
  3. **Kroki 1–3 potoku w `POST /api/hosts/{host_id}/logs` (`backend/app/routers/siem.py`):** Odczytaj (lub utwórz) rekord `LogSource` ze znacznikiem ostatniego odczytu (`last_fetch`) dla maszyny, pobierz zdarzenia od czasu `last_fetch` (obsługując błędy połączenia SSH blokiem `try ... except` ➔ `502`/`503`), a gdy pobrano co najmniej 1 rekord — **najpierw** zapisz plik `.parquet` na dysku, zarejestruj go w tabeli `LogArchive` i zaktualizuj `LogSource.last_fetch` na bieżący czas UTC (przed uruchomieniem analizy z Etapu 4).
* **Weryfikacja Etapu 3:** Po wygenerowaniu zdarzeń skryptem z katalogu `tools/` wywołanie `POST /api/hosts/{host_id}/logs` tworzy plik `.parquet` w `backend/storage/` oraz wpis w `log_archives`, a natychmiastowe ponowne wywołanie bez nowych zdarzeń zwraca `fetched_records = 0`.

---

### Etap 4: Wielowarstwowa korelacja incydentów SOC w `pandas` i filtrowanie alertów
* **Pliki:** `backend/app/services/log_analyzer.py`, `backend/app/routers/siem.py`.
* **Wymagania implementacyjne:**
  1. **Silnik korelacji `LogAnalyzer.analyze_parquet(db, host_id, filename)` (`backend/app/services/log_analyzer.py`):**
     * **Przygotowanie danych i odfiltrowanie zdarzeń nienależących do ruchu sieciowego (`IGNORED_LOCAL_SOURCES`):** Wczytaj ramkę danych przez `load_logs_from_parquet(filename)`, skonwertuj `timestamp` do strefy UTC i posortuj wiersze chronologicznie. Przed korelacją adresów IP odrzuć wiersze, w których `source_ip` należy do stałej `IGNORED_LOCAL_SOURCES` (`{"", "-", "LOCAL", "LOCAL_CONSOLE"}` zdefiniowanej w `log_analyzer.py`). Są to wpisy pochodzące z lokalnej konsoli fizycznej lub poleceń nieposiadających kontekstu sieciowego — nie reprezentują one zdalnego adresu IP, dlatego nie mogą być rejestrowane w tabeli `ip_registry` ani grupowane jako sieciowy atak z jednego źródła (w zbiorze analizowanym pozostają natomiast adres pętli zwrotnej `127.0.0.1` oraz adresy sieci lokalnej/NAT używane w testach).
     * **Korelacja z Rejestrem Reputacji IP (`IPRegistry` — por. Sekcje 1.1 i 1.3):** Dla każdego analizowanego adresu `source_ip` sprawdź jego wpis w tabeli `ip_registry`:
       - brak adresu w bazie ➔ automatycznie utwórz rekord `IPRegistry` ze statusem `"UNKNOWN"` (dla adresu już obecnego zaktualizuj `last_seen` na bieżący czas UTC),
       - status `"TRUSTED"` ➔ pomiń generowanie alertów dla tego adresu (lub oznacz je poziomem `"INFO"`),
       - status `"UNKNOWN"` ➔ nadaj zdarzeniom domyślny poziom `"WARNING"` *(pojedyncze nieudane próby poniżej progu Brute-Force również muszą utworzyć alert `"WARNING"` z zachowanym `target_user` oraz `raw_log`, tak aby pojedynczy incydent testowy z `--test-html-login` był od razu widoczny dla analityka)*,
       - status `"BANNED"` ➔ natychmiast eskaluj poziom zdarzeń z tego adresu do `"CRITICAL"`.
     * **Detekcja *Brute-Force* w ruchomym oknie czasowym (`BRUTE_FORCE_THRESHOLD = 5`, `BRUTE_FORCE_WINDOW_MINUTES = 5`):** Wyznacz w `pandas` liczbę nieudanych prób logowania przypadających na ruchome okno **5 minut** dla każdego `source_ip` (np. metodą `.groupby("source_ip").rolling("5min", on="timestamp")` na pomocniczej kolumnie liczbowej, zamiast prostego zliczania wierszy z całego pliku bez analizy czasu). Po osiągnięciu co najmniej **5 prób w oknie 5 minut** wygeneruj zagregowany alert (lub eskaluj incydent) do poziomu `"CRITICAL"` z typem `"BRUTE_FORCE"`.
     * **Ochrona kont uprzywilejowanych (`PRIVILEGED_USERS = {"root", "admin", "administrator"}`, `PRIVILEGED_ATTEMPT_THRESHOLD = 3`):** Próby wymierzone w konta z tego zbioru (bez rozróżniania wielkości liter) oznaczaj typem `"PRIVILEGED_ACCOUNT_ATTACK"` i eskaluj do poziomu `"CRITICAL"` już od **3 prób w oknie 5 minut** (lub natychmiast, gdy adres ma status `"BANNED"`).
     * **Korelacja międzyhostowa (*Cross-Host Correlation*, `CROSS_HOST_WINDOW_MINUTES = 30`):** Sprawdź w tabeli `alerts`, czy ten sam niezaufany `source_ip` wygenerował w ciągu ostatnich **30 minut** alert na **innej monitorowanej maszynie (`Alert.host_id != host_id`)**. Jeżeli tak: automatycznie zmień status adresu w `IPRegistry` na `"BANNED"` oraz wygeneruj (lub eskaluj) alert `"CRITICAL"` o typie `"CROSS_HOST_ATTACK"`.
  2. **Kroki 4–6 potoku oraz lista alertów (`backend/app/routers/siem.py`):** Wywołaj `LogAnalyzer.analyze_parquet(...)` na końcu `POST /api/hosts/{host_id}/logs`, zapisz utworzone obiekty `Alert` w bazie SQLite i zwróć podsumowanie `LogFetchResponse`. Zaimplementuj `GET /api/alerts` zwracający alerty posortowane malejąco według czasu wystąpienia, z obsługą opcjonalnych filtrów `severity` oraz `host_id`.
* **Weryfikacja Etapu 4:** Seria 6 nieudanych prób logowania tworzy wpis w `ip_registry` oraz alert `CRITICAL` (`BRUTE_FORCE`); 3 próby na konto `root` lub `Administrator` generują alert `CRITICAL` (`PRIVILEGED_ACCOUNT_ATTACK`); zaatakowanie obu maszyn (`Windows` oraz `Linux`) z tego samego adresu IP wyzwala alert `CRITICAL` (`CROSS_HOST_ATTACK`) i automatycznie zmienia status IP na `BANNED`.

---

### Etap 5: Tabela alertów, wskaźniki KPI, modal `raw_log`, motyw Dark/Light i warstwa wizualna
* **Pliki:** `frontend/js/api.js`, `frontend/js/app.js`, `frontend/style.css`.
* **Wymagania implementacyjne:**
  1. **Klient API (`frontend/js/api.js`):** Uzupełnij metody `logsApi.fetchHostLogs(hostId)` oraz `logsApi.getAlerts(filters)` (przekazującą niepuste parametry `{ severity, host_id }` w query stringu).
  2. **Obsługa interfejsu, liczników KPI i okna modalnego `raw_log` (`frontend/js/app.js`):**
     * **Przełącznik motywu (`initThemeToggle`):** obsłuż przycisk `#themeToggle` (`document.body.classList.toggle("dark")`) z trwałym zapisem i odczytem wybranego motywu w `localStorage`,
     * **Wyzwolenie potoku (`handleCollectLogs`):** po kliknięciu *Pobierz i analizuj logi* na karcie maszyny wywołaj `logsApi.fetchHostLogs(host.id)`, wyświetl podsumowanie w `#dashboardStatus`, a następnie odśwież tabelę alertów oraz widok Rejestru IP,
     * **Aktualizacja liczników KPI oraz tabela alertów (`renderAlertsTable`):** kafelki HTML wskaźników KPI istnieją już w `frontend/index.html` (`#kpiHostsCount` jest już aktualizowany wzorcowo w `renderHostsCards`). Na początku `renderAlertsTable(alerts)` wylicz i wpisz przez `textContent` łączną liczbę aktualnie przekazanych alertów do `#kpiAlertsTotal` oraz liczbę alertów o poziomie `"CRITICAL"` do `#kpiCriticalCount` (również wtedy, gdy lista po przefiltrowaniu jest pusta, aby liczniki wyzerowały się do `0`). Następnie dla każdego alertu zbuduj wiersz `<tr>` za pomocą `createEl` z `dom.js` (wyłącznie `textContent`, bezwzględny zakaz `innerHTML` — OWASP A05:2025) z przyciskiem akcji w kolumnie *Szczegóły*,
     * **Okno modalne inspekcji wpisu źródłowego (`openRawLogModal`):** kliknięcie przycisku w kolumnie *Szczegóły* danego wiersza tabeli wypełnia w gotowym oknie `<dialog id="rawLogDialog">` element `#rawLogMeta` (podstawowe metadane incydentu: czas UTC, maszyna/IP, typ i poziom ważności, atakowany użytkownik) oraz element `<pre id="rawLogContent">` (pełny tekst pola `alertItem.raw_log`) wyłącznie przez `textContent`, a następnie otwiera okno metodą `dialog.showModal()`,
     * **Higiena sesji po wylogowaniu (`clearSensitiveDOM`):** w callbacku `onLogoutSuccess` wyczyść zawartość kontenerów `#hostsContainer`, `#alertsBody`, `#hostsListAdmin`, `#iocListAdmin` oraz wyzeruj wszystkie trzy liczniki KPI.
  3. **Autorska warstwa wizualna (`frontend/style.css`):** Zastąp surowy czarno-biały szkielet startowy (*wireframe*) autorską stylizacją zespołu (można zaadaptować własny arkusz `style.css` z Lab 01–02): zdefiniuj paletę zmiennych CSS w `:root` oraz pełny motyw ciemny w `body.dark` (`--bg`, `--card-bg`, `--text`, `--muted`, `--primary`, `--border`, `--radius`) spięty ze zmiennymi w `siem.css` i `auth.css`, dopracuj typografię, karty, formularze (`:focus-visible`) oraz nawigację i stopkę (zakaz stylów liniowych `style="..."`).
* **Weryfikacja Etapu 5:** Przełącznik motywu zmienia kolorystykę całego interfejsu i pamięta wybór po odświeżeniu `F5`. Po uruchomieniu `trigger_ssh_events.py --test-html-login` lub `trigger_win_events.ps1 -TestHtmlLogin` login `<img_src=x_onerror=alert(1)>` wyświetla się w tabeli oraz po kliknięciu *Szczegóły* w oknie `<dialog id="rawLogDialog">` jako zwykły tekst, bez wykonania kodu JS i bez błędów CSP w konsoli.

---

## 5. Organizacja Pracy Zespołowej, Dokumentacja i Warunki Odbioru

### 5.1. Współpraca w parze i praca z systemem kontroli wersji Git
Projekt realizowany jest w dwuosobowych zespołach we **wspólnym repozytorium Git** (zalecane założenie prywatnego repozytorium na platformie **GitHub** lub **GitLab** na bazie pakietu `starter/`):
* **Higiena repozytorium:** korzystajcie z dołączonego pliku `.gitignore` — w repozytorium nie mogą znaleźć się katalogi `.venv/`, pliki sekretów `.env`, baza danych `siem.db` ani wygenerowane archiwa `*.parquet`.
* **Samodzielny podział zadań bez konfliktów scalania:** zespół samodzielnie dzieli między siebie zakres prac. Dobrą praktyką jest organizowanie pracy tak, aby w danym momencie jedna osoba modyfikowała konkretny plik lub spójną grupę powiązanych ze sobą modułów (np. wydzielone warstwy lub domeny funkcjonalne), zatwierdzała zmiany w małych, czytelnych commitach (lub na osobnych gałęziach funkcjonalnych *feature branches*) i wykonywała wzajemny przegląd kodu (*Code Review / Pull Request*) przed scaleniem.
* **Solidarna odpowiedzialność za kod:** podczas obrony na Laboratorium 10 prowadzący zadaje pytania techniczne indywidualnie obu osobom z dowolnego modułu aplikacji — każdy członek pary musi znać i rozumieć 100% kodu projektu.

### 5.2. Dokumentacja końcowa projektu (`README.md`)
Przed oddaniem projektu zespół zastępuje startową treść pliku `README.md` (opisującą pakiet `starter/`) **własną, zwięzłą dokumentacją gotowego systemu `miniSIEM`**, zawierającą minimum następujące sekcje:
1. **Nazwa projektu, opis i stos technologiczny:** zwięzła charakterystyka aplikacji, lista głównych funkcjonalności (3–5 punktów) oraz zastosowane technologie.
2. **Wymagania i środowisko:** wymagana wersja Pythona, zestawienie monitorowanych maszyn (systemy operacyjne, tryby `LOCAL` oraz `SSH`) i wymagane uprawnienia systemowe do odczytu dzienników na obu hostach.
3. **Instalacja, konfiguracja i uruchomienie (*Quick Start*):** kroki przygotowania `.venv` i instalacji zależności, opis wymaganych zmiennych w `.env` (bez ujawniania prawdziwych haseł/kluczy!), inicjalizacja bazy (`seed.py`), uruchomienie backendu i frontendu oraz domyślne konta startowe.
4. **Przegląd REST API:** zwięzła tabela dostępnych endpointów (metoda HTTP, ścieżka, wymagane uprawnienia, krótki opis) oraz odniesienie do dokumentacji Swagger UI (`/docs`).
5. **Reguły detekcji SOC i bezpieczeństwo:** krótkie podsumowanie działających reguł korelacji (`BRUTE_FORCE`, `PRIVILEGED_ACCOUNT_ATTACK`, `CROSS_HOST_ATTACK`), logiki Rejestru Reputacji IP oraz wdrożonych zabezpieczeń (OWASP Top 10:2025).
6. **Weryfikacja i testy:** przykładowe polecenia wygenerowania zdarzeń testowych na obu systemach za pomocą narzędzi z katalogu `tools/` oraz oczekiwany rezultat w panelu.
7. **Autorzy:** imiona i nazwiska autorów projektu.

### 5.3. Lista kontrolna odbioru projektu (Definition of Done)
Projekt zostaje dopuszczony do zaliczenia, gdy spełnia łącznie poniższe warunki:
- [ ] **Środowisko 2 maszyn:** Działający odczyt i prezentacja na kartach maszyn telemetrii (CPU, RAM, dysk, `uptime`, status) oraz logów z minimum 2 maszyn (`1× WINDOWS` + `1× LINUX/MACOS`) w dwóch trybach połączenia (`1× LOCAL` + `1× SSH`).
- [ ] **Struktura, modele i stos technologiczny:** Zachowano obowiązkową strukturę plików ze startera, zaimplementowano wszystkie 5 modeli SQLAlchemy 2.0 (`Host`, `LogSource`, `LogArchive`, `IPRegistry`, `Alert` ze składnią `select()`), nie dodano żadnych pakietów spoza `requirements.txt` ani zewnętrznych zasobów CDN.
- [ ] **Autorska warstwa wizualna i Dark Mode:** Zastąpiono surowy szkielet `frontend/style.css` własną stylizacją z kompletnymi zmiennymi `:root` oraz `body.dark`, działającym przełącznikiem motywu (`localStorage`) i natywnymi oknami `<dialog>`.
- [ ] **Integralność potoku ETL i korelacji SOC:** Pobieranie logów uwzględnia `LogSource.last_fetch`, każda niepusta paczka jest zapisywana do pliku `.parquet` (`pyarrow`, `snappy`) i rejestrowana w `log_archives` **przed** analizą, a `LogAnalyzer` koreluje IP z `ip_registry`, wykrywa `BRUTE_FORCE` w 5-minutowym oknie czasowym `pandas`, chroni konta uprzywilejowane (`PRIVILEGED_ACCOUNT_ATTACK`) oraz wykonuje korelację międzyhostową (`CROSS_HOST_ATTACK` z auto-banem IP).
- [ ] **Wymagania bezpieczeństwa (OWASP Top 10:2025):**
  - egzekwowanie autoryzacji na wszystkich endpointach w `routers/siem.py` (`401` bez sesji przez `Depends(get_current_user)` oraz **`403 Forbidden`** dla roli `ANALYST` na operacjach `POST`/`PUT`/`DELETE` konfiguracji przez weryfikację `current_user.role != "ADMIN"`) + ukrycie `#navConfig` dla analityka i fizyczne czyszczenie danych z DOM po wylogowaniu,
  - komplet schematów i walidacja `ipaddress`, `Literal` oraz `Field` w `schemas/siem.py`,
  - `subprocess.run(..., shell=False, timeout=...)` w `LogCollector` oraz weryfikacja ścieżki `STORAGE_DIR` w `LogAnalyzer`,
  - brak `innerHTML`, `eval()`, `alert()` i `confirm()` w modułach JS + aktywny meta-tag `Content-Security-Policy` (`script-src 'self'`) w `frontend/index.html`,
  - poświadczenia SSH i `SECRET_KEY` wyłącznie w pliku `.env` wykluczonym w `.gitignore`.
- [ ] **Dokumentacja, stabilność i znajomość kodu:** Zaktualizowany plik `README.md` opisujący zrealizowany projekt (zgodnie z Sekcją 5.2), brak nieobsłużonych wyjątków w terminalu i konsoli DevTools oraz pełne zrozumienie 100% kodu projektu przez obie osoby z pary.

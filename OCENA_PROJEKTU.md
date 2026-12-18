# Zasady Oceny i Przebieg Obrony Projektu `miniSIEM` (Lab 10)

**Przedmiot:** Programowanie Skryptowe (Cyberbezpieczeństwo, Semestr III)  
**Materiały na Lab 09:** ten dokument oraz paczka sprawdzająca `minisiem_audit/`  
**Podstawa wymagań:** `miniSIEM_specyfikacja.md` (udostępniona na Lab 08)

---

## 1. Praca ze skryptem sprawdzającym `minisiem_audit/`

Paczka `minisiem_audit/` jest częścią środowiska pracy nad projektem. Uruchamiajcie ją na bieżąco w trakcie realizacji kolejnych etapów, a zwłaszcza na gotowym projekcie przed obroną — pozwala od razu wychwycić błędy w kodzie, braki względem specyfikacji i podstawowe luki bezpieczeństwa.

Paczka działa we **własnym środowisku wirtualnym (`.venv`)** — nie dopisujcie jej pakietów (`ruff`, `bandit`, `requests`) do `backend/requirements.txt` projektu.

```powershell
# 1. Jednorazowo w katalogu minisiem_audit/
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 2. Uruchomienie na gotowym projekcie (przy włączonym backendzie i frontendzie)
python check_dod.py --root ..\sciezka-do-projektu
```

Gdy backend lub frontend działają na innej maszynie albo porcie, podaj ich adresy:
```powershell
python check_dod.py --root ..\sciezka-do-projektu --api-url http://192.168.56.10:8000 --frontend-url http://192.168.56.10:5500
```
*(Sama analiza plików bez uruchomionego serwera: dodaj flagę `--skip-dast`.)*

---

## 2. Przebieg pokazu na żywo (ok. 7–8 minut na parę)

Obrona pary trwa **ok. 7–8 minut**: **~4–5 minut** na pokaz aplikacji oraz **~3 minuty** na indywidualne omówienie kodu.

**Przed podejściem miejcie już gotowe:**
- uruchomiony backend (`python run.py`), obie monitorowane maszyny (`1× WINDOWS` + `1× LINUX`/`MACOS`, tryby `LOCAL` i `SSH`) oraz przeglądarkę **zalogowaną na konto `admin`**,
- **świeży wynik `python check_dod.py`** w terminalu (odpalony tuż przed podejściem),
- **wygenerowane tuż przed podejściem zdarzenia testowe**, aby podczas pokazu od razu kliknąć *Pobierz i analizuj logi*. Skrypty z `tools/` (w tym `--test-html-login` / `-TestHtmlLogin`) stanowią **minimum** — domyślnie generują nieudane logowania na zwykłe konto (`BRUTE_FORCE`), dlatego warto dodatkowo sprokurować inne próby (np. na konto `root`/`Administrator`, użycie `sudo` na Linuksie albo próby z tego samego IP na obie maszyny), żeby `miniSIEM` wykrył też pozostałe typy alertów.

**Plan pokazu aplikacji (~4–5 minut — plan minimum):**
*(Jeśli zmieścicie się w czasie, możecie dodatkowo pokazać inne ciekawe scenariusze ataku lub własne ulepszenia.)*
1. **Wynik `check_dod.py`** — krótki rzut oka na wynik w terminalu (Etapy 1–4).
2. **Interfejs i konfiguracja maszyn (`admin`)** — przełączenie motywu jasny/ciemny, odświeżenie `F5` (utrzymanie sesji i motywu) oraz podgląd 2 skonfigurowanych maszyn w zakładce *Konfiguracja*.
3. **Telemetria na żywo** — kliknięcie *Odśwież metryki* dla obu maszyn (`LOCAL` i `SSH`).
4. **Logi, Parquet, korelacja i brak XSS** — kliknięcie *Pobierz i analizuj logi* dla obu maszyn, pokazanie plików `.parquet` w `backend/storage/`, wygenerowanych alertów (w tym `CRITICAL`), bezpiecznego okna `raw_log` (HTML jako zwykły tekst) oraz drugiego pobrania zwracającego `0` nowych zdarzeń.
5. **Rejestr adresów IP (IoC)** — pokazanie w zakładce *Konfiguracja*, że adresy z pobranych logów pojawiły się w rejestrze automatycznie (`UNKNOWN` lub `BANNED` przy ataku na obie maszyny) oraz szybka zmiana statusu wybranego IP (`TRUSTED` / `BANNED`).
6. **Wylogowanie** — kliknięcie *Wyloguj* i potwierdzenie wyczyszczenia danych ze strony.

---

## 3. Omówienie kodu projektu (ok. 3 minuty — po ~1,5 minuty na osobę)

Podczas obrony prowadzący **losowo wskazuje każdej osobie z pary inny obszar z poniższej listy** (z kodu napisanego przez zespół, nie ze startera). Student w ok. **1 minutę** omawia działanie wskazanego fragmentu, a następnie odpowiada na **1 krótkie pytanie doprecyzowujące**.

Obszary, z których mogą paść pytania:
- **Modele ORM i walidacja (`models/siem.py`, `schemas/siem.py`):** relacje tabel, kaskadowe usuwanie (`cascade`) i walidacja danych wejściowych (`ipaddress`, `Literal`, `Field`).
- **Endpointy i kontrola dostępu (`routers/siem.py`):** różnica między `401` a `403`, obsługa CRUD `/api/iocs` oraz błędów SSH (`502`/`503`).
- **Bezpieczne procesy i telemetria (`services/log_collector.py`):** bezpieczne `subprocess.run(..., shell=False, timeout=...)`, odczyt metryk `LOCAL`/`SSH` oraz progi ostrzegawcze.
- **Przyrostowe pobieranie i parsowanie logów (`services/log_collector.py`):** zapytania do dzienników (`Event ID 4625`, `journalctl`), wyrażenia regularne i znacznik `last_fetch`.
- **Archiwum Parquet i korelacja (`services/log_analyzer.py`):** ochrona ścieżek (`STORAGE_DIR`), zapis `.parquet` przed analizą oraz reguły w `pandas` (okno 5 min, konta uprzywilejowane, atak międzyhostowy + auto-ban).
- **Frontend i ochrona przed XSS (`frontend/js/app.js`, `api.js`, `index.html`, `style.css`):** renderowanie przez `textContent`, okno `<dialog>`, ukrycie `#navConfig`, przełącznik motywu (`localStorage`) i rola polityki `Content-Security-Policy`.

---

## 4. Punktacja projektu (100 punktów)

| # | Kategoria oceny | Jak sprawdzamy | Punkty |
| :-: | :--- | :--- | :---: |
| **1** | **Analiza statyczna kodu (`Ruff` + `Bandit`)** — brak błędów składni i niebezpiecznych konstrukcji w `backend/app/` | Automatycznie: Etap 1 skryptu | **5 pkt** |
| **2** | **Zgodność ze specyfikacją** — struktura plików, `.gitignore`, lista pakietów, 5 modeli, 9 schematów, brak `innerHTML`/CDN, aktywne CSP, własny `style.css` | Automatycznie: Etap 2 skryptu | **5 pkt** |
| **3** | **Działanie API (DAST)** — dostępność serwera, logowanie `admin`/`analyst`, odczyt hostów i alertów, pełny CRUD `/api/iocs` | Automatycznie: Etap 3 skryptu | **5 pkt** |
| **4** | **Bezpieczeństwo API — mini-pentest OWASP (DAST)** — blokady `401` i `403`, odrzucanie fałszywych JWT, ochrona przed Mass Assignment, walidacja `422`, odporność na SQLi, flagi `HttpOnly` i brak wycieku `.env` | Automatycznie: Etap 4 skryptu | **10 pkt** |
| **5** | **Działanie systemu `miniSIEM` na żywo** — telemetria 2 systemów (`LOCAL` + `SSH`), przyrostowe pobieranie logów (`last_fetch`), zapis `.parquet` przed analizą, reguły korelacji w `pandas` (`BRUTE_FORCE`, konta uprzywilejowane, atak na wiele maszyn + auto-ban), bezpieczny podgląd `raw_log` (brak XSS) | Pokaz na żywo (Lab 10) | **40 pkt** |
| **6** | **Wygląd, wygoda obsługi (UX) i dokumentacja** — autorski motyw jasny/ciemny pamiętany po `F5`, okna `<dialog>`, stabilna praca bez błędów, aktualny plik `README.md` | Pokaz na żywo (Lab 10) | **15 pkt** |
| **7** | **Omówienie kodu projektu (oceniane indywidualnie)** — omówienie wskazanego przez prowadzącego obszaru z listy (Sekcja 3) i odpowiedź na krótkie pytanie | Indywidualnie dla każdej osoby (~1,5 min/os.) | **20 pkt** |
| | **RAZEM** | | **100 pkt** |

**Zasady liczenia punktów:**
- W kategoriach **1–4** skrypt `check_dod.py` sam wylicza punkty proporcjonalnie do liczby zaliczonych kontroli w każdym etapie (pełne punkty przy `0` błędów) i wyświetla wynik końcowy `X / 25 pkt` w podsumowaniu.
- Kategorie **1–6 (80 pkt)** są wspólne dla pary, a kategoria **7 (20 pkt)** jest oceniana indywidualnie — warunkiem zaliczenia projektu przez daną osobę jest uzyskanie minimum **10 / 20 pkt** z omówienia kodu.

# AegisForge v1.1+ — plan ulepszeń / improvement roadmap

Ten dokument opisuje trzy filary skalowalnej architektury: manifest v2,
trzy poziomy parserów i workflow ze stanem. Każdy punkt ma konkretne
miejsce w kodzie i kryterium akceptacji, żeby plan dało się zweryfikować,
a nie tylko przeczytać.

This document covers the three pillars of the scalable architecture:
manifest v2, the three parser tiers and the stateful workflow engine.
Every item names the code that implements it and an acceptance criterion,
so the plan can be checked instead of merely read.

| # | PL | EN | Kod / Code |
| --- | --- | --- | --- |
| 3.1 | Manifest v2 z typowanymi parametrami i JSON Schema | Manifest v2 with typed parameters and JSON Schema | `crates/aegis-core/src/registry.rs`, `crates/aegis-core/src/params.rs` |
| 3.2 | Trzy poziomy parserów: A, B, C | Three parser tiers: A, B, C | `crates/aegis-parsers/src/declarative.rs`, `external.rs` |
| 3.3 | Workflow DAG ze stanem w bazie | Stateful DAG workflow engine | `crates/aegis-core/src/workflow.rs`, `crates/aegis-db/src/store.rs` |

## 2. Scope Guard 2.0 — utwardzanie / hardening

Filarem 2 nie jest nowy moduł, tylko domknięcie tego, co już stoi: każda
gwarancja ma jedno miejsce w kodzie i jeden test, który ją pinuje. Pełna
tabela dowodów jest w [ACCEPTANCE.md](ACCEPTANCE.md#scope-guard-20-evidence);
poniżej plan i decyzje.

### 2.1 Jedna resolucja, przypięty adres / Resolve once, pin the IP

`ScopeGuard::authorize` jest jedynym konstruktorem `AuthorizedTarget`, a pola
typu są prywatne — nie da się ominąć kontroli i podać runnerowi
niesprawdzonego celu. Nazwa jest rozwiązywana **raz**; każda odpowiedź A/AAAA
musi być dozwolona i żadna nie może trafić w regułę deny (deny bije allow).
Do argumentów trafia adres, nie nazwa, więc narzędzie nie odpytuje DNS drugi
raz. Odmiany wiązania: `pinned` (adres), `resolve` (nazwa + flaga
`--resolve`), `name` (tylko narzędzia pasywne, których zapytaniem *jest* nazwa).
Strona celów (`targets.txt`) jest budowana tym samym `tool_target`, więc partia
również dostaje przypięte adresy zamiast nazw.

### 2.2 Kontrole dodatkowe / Additional controls

| Kontrola / Control | Kod / Code | Uwaga / Note |
| --- | --- | --- |
| Typowane placeholdery | `registry.rs`, `registry::PlaceholderKind` | `ip`, `cidr`, `domain`, `url`, `path`, `int`, `wordlist`, `input_pcap`; niezgodność odrzucana przed spawnem |
| Przekierowania / redirects | `registry::is_redirect_flag`, `no_redirect_args` | domyślnie wyłączone; `nuclei` dostaje `-dr`, bo sam podąża za przekierowaniem |
| Filtrowanie tego, co zgłasza narzędzie | `scope::ScopeGuard::review`, `keep_reported_in_scope` | assety i usługi poza zakresem nie trafiają do bazy; zdarzenie `ingest.out_of_scope` w audycie |
| Bramki ryzyka / risk gates | `commands.rs` (`--confirm`, `--lab-safe`) | medium/high wymagają potwierdzenia; `--lab-safe` blokuje high |
| Limity / rate limits | `limits.rs`, `rate_limit` w manifeście | globalna współbieżność i start/s, nadpisywalne per narzędzie i per profil |
| Dziennik audytu / audit log | `audit.rs`, `aegis audit verify` | łańcuch SHA-256; każdy allow/deny i `ingest.out_of_scope` |
| Uprawnienia / privileges | `privilege.rs`, `aegis doctor` | manifest deklaruje `net_raw`/`net_admin`/`root`, doctor sprawdza (best-effort) |
| Izolacja / sandboxing | `runner::Sandbox` | opcjonalny `bubblewrap` na Linuksie; brak `bwrap` przerywa run zamiast biec bez piaskownicy |
| Zarządzanie procesami | `runner.rs`, `interrupt.rs` | własna grupa procesów, SIGTERM → SIGKILL, `taskkill /T` na Windows |
| Sekrety i redakcja | `redact.rs`, `Redactor::from_env` | wartości env o kształcie sekretu, nagłówki `Authorization`/`Cookie`, tokeny i userinfo w URL |

### Czego świadomie nie ma / Deliberately not added

- **Keyring.** Sekrety przychodzą ze zmiennych środowiskowych, a manifest nie
  może ich zawierać (`literal_credentials_are_rejected_before_a_run`). Keyring
  dodałby zależność platformową bez zmiany tej gwarancji.
- **cgroups/limity pamięci.** `bubblewrap` daje przestrzenie nazw i read-only
  root; limity CPU/RAM zostają po stronie hosta, bo przenośny CLI nie może
  założyć, że cgroups v2 są dostępne.
- **Potwierdzenie w TUI.** Dashboard jest read-only i nie uruchamia narzędzi,
  więc bramka ryzyka żyje wyłącznie w `--confirm`/`--lab-safe`.

## 3.1 Manifest v2 / Manifest schema v2

### Co dodajemy / What is added

- `schema_version: 2` — jawna wersja kształtu manifestu. Manifesty bez
  tego pola są wersją 1 i nadal się ładują; `fixtures`, `params` i
  deklaratywny `parser` wymagają wersji 2.
- `params` — typowany interfejs wejściowy: `type`, `source`, `scope`,
  `required`. `source` opisuje, skąd workflow bierze wartość
  (`services[where=http|https]`, `assets[kind=url]`,
  `findings[severity>=high]`, `hosts`, `target`).
- Poziom profilu: `risk_level`, `requires_scope`, `timeout_s`,
  `rate_limit: {rps, concurrency}`, `privileges`, `parser`.
  Wartości profilu nadpisują wartości narzędzia; `aegis` używa
  `risk_for`, `requires_scope_for`, `privileges_for` i `rate_limit_for`.
- `parser` — deklaratywne mapowanie wyjścia (poziom A) albo proces
  zewnętrzny (poziom C). Poziom B to dotychczasowe `output.format`
  obsługiwane przez dedykowany kod Rusta.
- `fixtures` — pliki wejściowe wymagane przez test katalogu; ścieżki są
  względne wobec katalogu manifestu, więc katalog da się przenosić.

### JSON Schema

`schemars` generuje schemat z typów Rusta (`ToolManifest::json_schema`),
a `aegis tools schema` wypisuje go na stdout albo do pliku. Edytor i
asystent dostają dzięki temu autouzupełnianie pól YAML bez drugiego,
ręcznie utrzymywanego opisu.

```bash
aegis tools schema --out docs/manifest.schema.json
```

### Kryteria akceptacji / Acceptance

- Każdy manifest w `manifests/tools` ładuje się i przechodzi
  `aegis tools validate` (test `every_tool_manifest_is_valid`).
- Manifest v2 z `params`, `parser` i `fixtures` przechodzi walidację, a
  fixture istnieje na dysku (test `every_declared_fixture_exists`).
- Wygenerowany schemat zawiera `schema_version`, `params`, `profiles` i
  `parser` (test `json_schema_names_the_v2_fields`).
- Manifest v2 z nieznanym polem `params` albo złym `source` jest
  odrzucany z nazwą pola.

## 3.2 Trzy poziomy parserów / Three parser tiers

| Poziom / Tier | Co / What | Kto / Who | Zakres / Share |
| --- | --- | --- | --- |
| A — generyczny / generic | Deklaratywne mapowanie w YAML: `jsonl`, `json`, `csv`, `regex_lines`, `xml_xpath`. Zero kodu Rusta. | httpx, subfinder, dnsx, naabu, ffuf, gobuster, whatweb | ~70–80% |
| B — dedykowany / dedicated | Parser w Ruście dla formatów złożonych, z testami golden-file. | nmap XML, nuclei, tshark, zeek, trivy, testssl | ~15–20% |
| C — zewnętrzny / external | Osobny proces: JSON na stdin → znormalizowany JSON na stdout. Parsery społeczności w dowolnym języku, bez rekompilacji. | eksperymentalne / experimental | ~5% |

### Poziom A / Tier A

```yaml
parser:
  kind: jsonl
  emits: service_http
  map:
    url: "$.url"
    host: "$.host"
    port: "$.port"
    status: "$.status_code"
    title: "$.title"
```

- `jsonl` — jedna linia, jeden rekord; `json` — tablica albo obiekt.
- `csv` — pierwsza linia to nagłówek, mapowanie używa nazw kolumn.
- `regex_lines` — klucz `pattern` to wyrażenie z nazwanymi grupami,
  pozostałe klucze to nazwy grup.
- `xml_xpath` — klucz `record` wskazuje element rekordu, wartości to
  ścieżki względne z `@atrybutem` i `text()`.
- `emits` decyduje, co powstaje: `service_http`, `service`, `asset`,
  `host`, `finding`. Dozwolone pola każdego rodzaju są zdefiniowane raz,
  w `EmitKind::fields()`, i sprawdzane przy walidacji manifestu.

### Poziom C / Tier C

Kontrakt: proces dostaje na stdin jeden dokument JSON

```json
{"tool":"httpx","target":"https://example.com","format":"jsonl","content":"…"}
```

i wypisuje na stdout

```json
{"assets":[{"kind":"url","value":"https://example.com"}],
 "services":[{"asset":"example.com","port":443,"protocol":"tcp","name":"https"}],
 "findings":[{"title":"…","severity":"info","description":"…","evidence":"…"}]}
```

Proces jest uruchamiany tym samym runnerem co narzędzia: bez powłoki,
z limitem czasu, walidacją argv i ubojem całego drzewa procesów. Zły lub
pusty JSON to błąd parsowania, nie cichy sukces.

### Kryteria akceptacji / Acceptance

- Parser A normalizuje fixture httpx bez zmian w Ruście i produkuje
  asset URL, usługę HTTP i finding.
- Parser A odrzuca mapę z polem spoza `EmitKind::fields()`.
- Parser C normalizuje poprawny dokument i odrzuca niepoprawny z
  numerem linii.
- Poziom B pozostaje bez zmian: istniejące testy nmap/nuclei/tshark
  przechodzą.

## 3.3 Workflow ze stanem / Stateful workflow engine

- Workflow to DAG kroków. Krok deklaruje `consumes` (co czyta z bazy,
  np. `services[where=http|https]`) i `produces` (co zapisuje, np.
  `service_http`).
- `consumes` wyznacza cele kroku: uruchamia się on raz na każdy pasujący
  rekord w scope (`services` jako `http(s)://host:port`, `assets[kind=…]`
  i `hosts` jako zapisana wartość), a gdy profil czyta stronę celów z pliku
  (`targets_file`) i narzędzie deklaruje listowy param — raz na całą stronę.
  Cele są rozwiązywane na początku fali,
  więc krok widzi dane zapisane przez wcześniejsze kroki tego samego biegu,
  a rekord spoza scope jest odrzucany i audytowany.
- Stan każdego kroku (`pending`, `running`, `succeeded`, `failed`,
  `skipped`, `blocked`, `interrupted`) jest zapisywany w bazie po każdej
  zmianie, razem z liczbą prób i identyfikatorami uruchomień.
- `aegis workflow run` tworzy rekord biegu, `aegis workflow resume
  <run_id>` wznawia dokładnie ten bieg, `aegis workflow retry <run_id>`
  resetuje kroki, które się nie udały, a `aegis workflow status` pokazuje
  postęp. `--dry-run` zapisuje plan bez uruchamiania procesów.
- Rekord biegu trafia do tabel `workflow_runs` i `step_runs`; plik
  `workflow.json` pozostaje w katalogu dowodów jako czytelny zapis obok
  bazy.

### Kryteria akceptacji / Acceptance

- Po przerwanym biegu `resume <run_id>` pomija kroki `succeeded` i
  ponawia pozostałe.
- `retry --step <id>` resetuje wyłącznie wskazany krok.
- Każda zmiana stanu jest widoczna w `aegis workflow status` bez
  czytania plików JSON.
- `--dry-run` kończy się kodem 0 i nie tworzy procesu potomnego.
- Krok z `consumes` nie wymaga `--target` i nie czyta rekordów spoza scope.

## 4. Model danych v2 / Data model v2

- Schemat v4 z krokami migracji i `meta.user_version`; nowsza baza jest
  odrzucana (`SchemaTooNew`), a starsza dostaje backfill kolumn i indeksów.
- `workflow_runs` niesie `engagement_id`, `workflow_id`, `status` i `params`;
  `step_runs` — `execution_run_id`; `artifacts` — `execution_run_id`, `mime`
  i `redacted`.
- Deduplikacja: `findings.fingerprint` + `last_seen`, unikalność usług po
  `asset:port:protocol`, hostów po `engagement:ip`; import przechwycenia
  zapisuje przepływy jedną transakcją.
- Eksport `aegis report --format json|csv|sarif` z redakcją dowodów i SARIF
  2.1.0 dla findings.

Pełny opis i mapowanie pojęć SQLite na `redb`:
[DATA-MODEL.md](DATA-MODEL.md).

## 5. Jakość, testy i łańcuch dostaw / Quality, testing & supply chain

- **Testy własności** (`proptest`, `tests/scope_properties.rs`): losowe
  CIDR/IPv6, IPv4-mapped IPv6 i zapisy dziesiętne/heksadecymalne/ósemkowe;
  deny zawsze wygrywa, nic poza allow nie przechodzi.
- **Migawki** (`insta`, `tests/golden.rs`): znormalizowany wynik każdego
  fixture'a jako commitowany `.snap`.
- **Fuzzing** (`fuzz/`, cargo-fuzz): parsery XML/JSONL i czytnik PCAP nie
  panikują na dowolnych bajtach; crate poza workspace.
- **Szybsze testy** (`cargo-nextest`) i **pokrycie** (`cargo-llvm-cov` +
  `scripts/coverage_gate.py`: 90% dla `scope.rs`/`runner.rs`, 80% dla
  parserów).
- **Zależności** (`deny.toml`, `cargo-audit`): licencje, duplikaty, źródła,
  CVE.
- **Wydajność** (`criterion`, `benches/capture.rs`): deterministyczne
  przechwycenie 100 000 pakietów.
- **Wydania**: `cross` dla x86_64/aarch64, sumy SHA-256, SBOM CycloneDX,
  podpis cosign (keyless) i wymuszony podpisany tag; MSRV sprawdzany w CI.

Komendy, progi i podział lokalnie/CI: [QUALITY.md](QUALITY.md).

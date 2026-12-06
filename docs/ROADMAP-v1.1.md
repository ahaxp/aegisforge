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

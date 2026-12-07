# Model danych v2 / Data model v2

Ten dokument opisuje model danych v2 i sposób, w jaki silnik AegisForge
realizuje go na wbudowanym, transakcyjnym magazynie `redb`. Nie ma tu
drugiego backendu: `crates/aegis-db` jest jedynym miejscem, które zna
kształt rekordów, a reszta workspace'u czyta je przez API `Store`.

This document describes data model v2 and how AegisForge implements it on the
embedded, transactional `redb` store. There is no second backend:
`crates/aegis-db` is the only place that knows the record shape, and the rest
of the workspace reads it through the `Store` API.

## Wersjonowanie schematu / Schema versioning

| PL | EN | Realizacja / Implementation |
| --- | --- | --- |
| `PRAGMA user_version` | `PRAGMA user_version` | `meta.schema_version` i `meta.user_version`; `Store::schema_version()` zwraca wersję otwartej bazy. |
| Migracje krokowe | Stepwise migrations | `MIGRATIONS` w `crates/aegis-db/src/store.rs`; każdy krok uruchamia się raz, a `meta.migration:<n>` zapisuje historię. |
| Odmowa na nowszej bazie | Refuse a newer store | `Store::open` zwraca `DbError::SchemaTooNew` zamiast zgadywać kształt rekordu. |

Wersja 4 jest modelem danych v2. Migracja v4 uzupełnia starsze dokumenty:
`findings.last_seen` i `findings.fingerprint`, `artifacts.execution_run_id`,
`artifacts.mime`, `artifacts.redacted` oraz `workflow_runs.workflow_id` i
`params`. Ten sam krok buduje indeksy unikalności, więc baza zapisana przez
wersję 1.0 od razu deduplikuje kolejne skany.

Version 4 is data model v2. The v4 migration backfills older documents:
`findings.last_seen` and `findings.fingerprint`,
`artifacts.execution_run_id`, `artifacts.mime`, `artifacts.redacted`, and
`workflow_runs.workflow_id` and `params`. The same step builds the uniqueness
indexes, so a store written by 1.0 deduplicates the next scans immediately.

## Tabele / Tables

| Tabela / Table | Pola / Fields | Rola / Role |
| --- | --- | --- |
| `workflow_runs` | `id`, `engagement_id`, `workflow_id`, `name`, `status`, `started_at`, `finished_at`, `params` (`params_json`), `target`, `from_store`, `dry_run`, `directory` | Nagłówek biegu DAG; `status()` zwraca najgorszy wynik kroku. |
| `step_runs` | `id` (`run/step`), `workflow_run_id`, `step_id`, `status`, `attempts`, `execution_run_id`, `error`, `started_at`, `finished_at`, `run_ids` | Podstawa wznowienia; każda zmiana stanu jest zapisywana przed następnym krokiem. |
| `artifacts` | `id`, `execution_run_id`, `path`, `sha256`, `bytes`, `mime`, `redacted`, `kind`, `tool_id` | Integralność surowych wyników; `redacted` mówi, czy redaktor zmienił plik przed hashowaniem. |
| `execution_runs` (`runs`) | `id`, `tool_id`, `command`, `target`, `status`, `exit_code`, `started_at`, `finished_at`, `output_path`, `error` | Audyt każdej komendy; `step_runs.execution_run_id` wskazuje na ten wiersz. |
| `findings` | `id`, `fingerprint`, `severity`, `title`, `tool_id`, `target`, `evidence`, `created_at`, `last_seen` | Obserwacje; unikalność po `fingerprint`. |
| `finding_index` | `fingerprint -> finding id` | Odpowiednik `UNIQUE(fingerprint)`; ponowny skan trafia w istniejący wiersz. |
| `service_index` | `asset:port:protocol -> service id` | Odpowiednik `UNIQUE(host_id, port, protocol)`; jeden wiersz na otwarty port. |
| `hosts` | `engagement_id`, `ip_address`, ... | Klucz `engagement:address`, więc host nie dubluje się między skanami. |
| `assets` | `kind:value`, ... | Klucz `kind:value`; httpx, nuclei i Nmap opisują ten sam zasób jednym wierszem. |
| `audit_log` | `seq`, `at`, `action`, `detail` (target), `outcome` (decision), `prev`, `hash` | Łańcuch skrótów w `data/audit.jsonl`; `aegis audit verify` liczy go od nowa. |

`audit_log` pozostaje plikiem JSONL, a nie tabelą `redb`, ponieważ jest
dowodem niezależnym od bazy: da się go odczytać bez narzędzia i porównać z
kopią poza hostem. Kolumny modelu mapują się jeden do jednego (`detail` to
`target`, `outcome` to `decision`, `prev` to `prev_hash`).

`audit_log` remains a JSONL file rather than a `redb` table because it is
evidence independent of the database: readable without the tool and
comparable with an off-host copy. The model columns map one to one (`detail`
is `target`, `outcome` is `decision`, `prev` is `prev_hash`).

## Deduplikacja / Deduplication

- **Findings.** `fingerprint = SHA-256(tool, target, title, pierwsza linia
  dowodu)`; pole jest liczone ponownie przy zapisie, więc edycja opisu nie
  tworzy drugiego wiersza. Ponowny skan aktualizuje `last_seen`, zachowując
  `id` i `created_at`.
- **Services.** Klucz `asset:port:protocol` (protokół i asset bez wielkości
  liter); ponowny skan odświeża `name`, `product` i `version`, zachowując
  `id`, do którego odwołuje się workflow.
- **Hosts.** Klucz `engagement_id:ip_address`.
- **Assets.** Klucz `kind:value` z wartością w lower-case.
- **Flows.** Deterministyczny identyfikator `engagement:pcap:src>dst:port/proto`,
  więc ponowny import tego samego przechwycenia nadpisuje wiersze.

- **Findings.** `fingerprint = SHA-256(tool, target, title, first evidence
  line)`; recomputed at save time, so editing a description does not create a
  second row. A rescan updates `last_seen` and keeps `id` and `created_at`.
- **Services.** Key `asset:port:protocol` (asset and protocol lowercased); a
  rescan refreshes `name`, `product` and `version` while keeping the `id` a
  workflow already references.
- **Hosts.** Key `engagement_id:ip_address`.
- **Assets.** Key `kind:value`, value lowercased.
- **Flows.** Deterministic id `engagement:pcap:src>dst:port/proto`, so
  re-importing a capture rewrites its rows.

## Ustawienia magazynu / Store settings

Model SQLite wymienia `journal_mode=WAL`, `foreign_keys=ON`, `busy_timeout` i
zapisy partiami. `redb` ma inne nazwy, ale te same gwarancje:

| Wymaganie / Requirement | Realizacja / Implementation |
| --- | --- |
| `journal_mode=WAL` | Transakcje MVCC `redb`: czytelnicy nie blokują pisarza, a commit jest trwały. Jeden proces pisze naraz, tak jak w modelu. |
| `foreign_keys=ON` | Dokumenty są samowystarczalne, więc nie ma kluczy obcych do wymuszenia; powiązania (`step_runs.execution_run_id`, `artifacts.execution_run_id`) są zapisywane razem z rekordem w tej samej transakcji. |
| `busy_timeout` | `redb` blokuje plik na czas zapisu; `Store::open` zwraca błąd zamiast czekać w nieskończoność. Jedna komenda na workspace to udokumentowane założenie. |
| Zapisy partiami | `Store::save_flows(&[PacketFlow])` zapisuje całe przechwycenie w jednej transakcji; `save_workflow_run` zapisuje nagłówek i kroki w jednym otwarciu. |

| Requirement | Implementation |
| --- | --- |
| `journal_mode=WAL` | `redb` MVCC transactions: readers do not block the writer, and a commit is durable. One process writes at a time, as in the model. |
| `foreign_keys=ON` | Documents are self-contained, so there are no foreign keys to enforce; links (`step_runs.execution_run_id`, `artifacts.execution_run_id`) are written with the record in the same transaction. |
| `busy_timeout` | `redb` locks the file for a write; `Store::open` returns an error instead of waiting forever. One command per workspace is a documented assumption. |
| Batched writes | `Store::save_flows(&[PacketFlow])` writes a whole capture in one transaction; `save_workflow_run` writes the header and its steps in one open. |

## Eksport / Export

```bash
aegis report --format json  --out reports/findings.json
aegis report --format csv   --out reports/findings.csv
aegis report --format sarif --out reports/findings.sarif
```

JSON to jeden dokument `findings/v2` z metadanymi i listą znalezisk. CSV ma
nagłówek i poprawne cytowanie pól ze przecinkiem, cudzysłowem lub nową linią.
SARIF 2.1.0 ma jedną regułę na `fingerprint` i jeden wynik na znalezisko;
`high`/`critical` to `error`, `medium` to `warning`, reszta to `note`. Wszystkie
trzy eksporty przechodzą przez `Redactor`, tak samo jak raporty Markdown/HTML.

JSON is one `findings/v2` document with metadata and the finding list. CSV has
a header row and correct quoting for fields with a comma, quote or newline.
SARIF 2.1.0 has one rule per `fingerprint` and one result per finding;
`high`/`critical` are `error`, `medium` is `warning`, the rest are `note`. All
three exports pass through `Redactor`, exactly like the Markdown/HTML reports.

## Dowody / Evidence

| Gwarancja / Guarantee | Test |
| --- | --- |
| Nowsza baza jest odrzucana / A newer store is refused | `aegis-db` `a_store_written_by_a_newer_build_is_refused` |
| Stara baza dostaje nowe kolumny i indeksy / An old store is backfilled | `opening_an_old_store_backfills_the_v2_columns_and_indexes` |
| Ponowny skan nie dubluje znaleziska / A rescan does not duplicate | `a_rescan_updates_last_seen_instead_of_duplicating` |
| Usługa ma jeden wiersz na port / One service row per port | `services_deduplicate_on_asset_port_and_protocol` |
| Przechwycenie zapisuje się partią / A capture is written in one batch | `flows_are_written_in_one_batch` |
| Eksport JSON/CSV/SARIF i redakcja / JSON/CSV/SARIF export and redaction | `aegis-report` `findings_export_as_json_csv_and_sarif`, `exports_redact_credentials_in_evidence` |

# Audyt podręcznika v1.0 — odpowiedź / v1.0 handbook audit — response

Tabela A1–A13 z rozdziału „Audyt podręcznika v1.0” wskazuje luki w
podręczniku i proponuje poprawki. Ten dokument sprawdza każdą pozycję
względem kodu v1.1: co jest już zamknięte, co rozwiązano innym projektem
i co zostaje świadomą decyzją. Tabela kończy się na A13 — dalszych pozycji
nie było w przekazanym dokumencie.

The A1–A13 table in the “v1.0 handbook audit” chapter names handbook gaps
and proposes fixes. This page checks each item against the v1.1 code: what is
closed, what was solved by a different design, and what stays a deliberate
choice. The table ends at A13; no further items were provided.

| ID | Lvl | Znalezisko / Finding | Status | Odpowiedź / Answer |
| --- | --- | --- | --- | --- |
| A1 | M | Drzewo projektu urywa się na `aegis-parsers/` / project tree cut off | zamknięte / closed | Drzewo w `README.md` i `README.pl.md` wymienia wszystkie craty (`aegis-pcap`, `aegis-report`), `manifests/tools`, `manifests/workflows`, `labs/` i `docs/`. Katalogu `testdata/` nie ma, bo fixtury leżą w `labs/sample_outputs/` i `labs/sample_pcaps/`. |
| A2 | H | Dwa źródła prawdy dla zakresu: `scope.yaml` i `scope_rules` / two scope sources | inaczej / different | `scope.json` jest jedynym edytowalnym źródłem. `sync_scope` przepisuje `engagements` i `scope_rules` przed użyciem, więc baza jest tylko mirrorem pliku (`store::tests::scope_file_is_mirrored_into_engagement_and_rules`). Nie dodano `scope import/export`, bo byłby to drugi pisarz. |
| A3 | H | TOCTOU: guard rozwiązuje DNS, narzędzie drugi raz / TOCTOU | zamknięte / closed | `ScopeGuard::authorize` rozwiązuje nazwę raz, sprawdza każdą odpowiedź i przypina adres; `{target}` i strona celów dostają adresy (`scope::tests::authorize_resolves_a_name_exactly_once_and_pins_every_answer`, `commands::tests::a_page_is_written_with_the_addresses_the_guard_pinned`). `nuclei` nie podąża za przekierowaniem (`-dr`). |
| A4 | H | Cel zaczynający się od `-` czytany jako flaga / argument injection | zamknięte / closed | Placeholdery są typowane (`ip`, `cidr`, `domain`, `url`, `path`, `int`, `wordlist`, `input_pcap`), a wartość zaczynającą się od `-` odrzuca `registry::tests::target_values_cannot_look_like_flags`; niezgodny typ zatrzymuje `typed_placeholders_reject_a_mismatched_value`. Runner nie używa shella. |
| A5 | M | `{{output_file}}` / `{{input_pcap}}`: path traversal i symlinki | zamknięte / closed | Ścieżkę wyniku buduje silnik (`run_dir.join(output_filename(manifest))`), a `apply_overrides` nie pozwala nadpisać `output` ani `target` przez `--param` (`commands::tests::a_param_override_cannot_move_evidence_or_reassign_the_target`). `--pcap` musi wskazywać istniejący plik; katalog przebiegu powstaje pod unikalnym `run.id`. |
| A6 | H | `parser: nmap_xml` miałby oznaczać parser w Rust dla każdego narzędzia / a Rust parser per tool | zamknięte / closed | Trzy poziomy: deklaratywne mapowanie w procesie (A), dedykowane formaty (B), normalizator jako proces (C) — `aegis-parsers/src/declarative.rs`, `external.rs`, `parse_profile_output_with`; plan w `docs/ROADMAP-v1.1.md` 3.2. |
| A7 | H | TC-05 wymaga stanu, którego model danych nie ma / resume needs missing state | zamknięte / closed | Schema v3 ma tabele `workflow_runs` i `step_runs`; `aegis workflow status\|resume\|retry` czyta je z katalogu przebiegu (`handbook_commands::workflow_resume_reuses_the_run_and_skips_finished_steps`). |
| A8 | M | Uwaga o limitach nie ma odzwierciedlenia w architekturze / rate-limit warning unmatched | zamknięte / closed | `rate_limit` (żądania/s i współbieżność) per narzędzie i profil, globalny limiter w `limits.rs`; dowody `limits::tests::concurrent_callers_respect_the_limit`, `a_start_rate_spaces_processes`. |
| A9 | H | Workflow używa `sudo tcpdump` / runner nie może wołać `sudo` | zamknięte / closed | Runner nie podnosi uprawnień: `manifests::tests::the_catalog_never_invokes_sudo` odrzuca `sudo`, `doas` i `su` w argumencie, binarze i kroku workflow. Przechwycenie pcap jest ręcznym krokiem poza silnikiem (`labs/README.md`, poziom 3), a potrzebne uprawnienia deklaruje manifest i sprawdza `aegis doctor`. |
| A10 | M | Liczby bez pomiarów („95%”, „setki MB/s”, „<2 s dla 100 MB”) / unmeasured claims | inaczej / different | W dokumentacji v1.1 nie ma tych twierdzeń. Liczby w `docs/ACCEPTANCE.md` są zmierzone (104,8 MB w 1,27–1,43 s, trzy przebiegi); „hundreds of tools” w kodzie opisuje rozmiar katalogu, nie wydajność. Benchmarków `criterion` nie dodano — to nowa zależność, a pomiar jest zapisany ręcznie. |
| A11 | L | Compose: `:latest`, nieutrzymywany DVWA, przestarzały `version:` | zamknięte / closed | Obrazy są przypięte tagiem i digestem, `version:` usunięte, DVWA pochodzi z `digininja/dvwa`; pilnuje tego `lab_compose::the_lab_images_are_the_reviewed_targets`. |
| A12 | H | Rozdz. 7 kopiuje `aegisforge`, a crate buduje `aegis-cli` | zamknięte / closed | `crates/aegis-cli/Cargo.toml` ma `[[bin]] name = "aegis"`, więc `target/release/aegis` i wszystkie polecenia w dokumentacji są zgodne. |
| A13 | H | Brak strategii dla kluczy API i redakcji danych wrażliwych | zamknięte bez keyringa / closed without a keyring | Klucze żyją w środowisku narzędzia, nigdy w manifeście (`registry::tests::literal_credentials_are_rejected_before_a_run`); `Redactor` usuwa wartości zmiennych o kształcie sekretu, nagłówki `Authorization`/`Cookie`, tokeny i userinfo w URL przed zapisem artefaktów, findingów i raportów (`SECURITY.md`, `redact.rs`). Keyring jest świadomie pominięty — patrz niżej. |

## Świadome różnice / Deliberate differences

**A2 — plik zamiast bazy / file instead of the database.** Poprawka
proponowała, żeby bazą rządziła baza danych, a YAML służył do importu i
eksportu. Projekt idzie odwrotnie: `scope.json` jest tym, co czyta i egzekwuje
guard, a `scope_rules` to pochodny mirror odświeżany przy każdym użyciu.
Dzięki temu nie ma drugiego edytowalnego źródła, które mogłoby się rozjechać
z plikiem; import/export nie jest potrzebny, bo plik już jest wejściem.

**A2 — file instead of the database.** The proposed fix made the database
authoritative with YAML import/export. The project does the opposite:
`scope.json` is what the guard reads and enforces, and `scope_rules` is a
derived mirror refreshed on each run. That leaves one editable source that
cannot drift from the file; import/export is unnecessary because the file is
already the input.

**A10 — cel zamiast twierdzenia / a target instead of a claim.** Zdania o
„95%” i „setkach MB/s” nie zostały przeniesione do dokumentacji v1.1. Jedyne
liczby wydajnościowe w `ACCEPTANCE.md` pochodzą z opisanych pomiarów, a nie
z założeń; kryterium „100 MB < 2 s” jest spełnione z zapasem. Benchmarki w CI
zostają poza zakresem, dopóki nie ma na nie miejsca w bramce `make check`.

**A10 — a target instead of a claim.** The “95%” and “hundreds of MB/s”
statements were not carried into the v1.1 documentation. The only performance
numbers in `ACCEPTANCE.md` come from the measurements described there, and the
“100 MB < 2 s” criterion holds with margin. CI benchmarks stay out of scope
until they fit the `make check` gate.

**A13 — brak keyringa / no keyring.** `aegis` nie przechowuje sekretów:
przekazuje środowisko do procesu potomnego i nie zapisuje go. Keyring dodałby
zależność platformową, nie zmieniając gwarancji, że manifest nie może zawierać
poświadczeń; to samo ograniczenie jest zapisane jako świadomy brak w
`docs/ROADMAP-v1.1.md`. Redakcja obejmuje to, co silnik widzi — plik
konfiguracyjny narzędzia (np. `~/.shodan/api_key`) jest poza jej zasięgiem
i `SECURITY.md` mówi to wprost.

**A13 — no keyring.** `aegis` stores no secrets: it passes its environment to
the child and records neither the environment nor its values. A keyring would
add a platform dependency without changing the guarantee that a manifest
cannot hold credentials; the same limitation is recorded as a deliberate gap
in `docs/ROADMAP-v1.1.md`. Redaction covers what the engine sees — a tool's own
config file (for example `~/.shodan/api_key`) is out of reach, and
`SECURITY.md` says so.

## Bramka / Gate

Każda pozycja jest sprawdzalna bez sieci i bez Dockera:

```
cargo test --workspace
cargo clippy --workspace --all-targets
aegis tools validate
```

Every item is checkable without network or Docker: the workspace tests, the
lint gate and the manifest catalog.

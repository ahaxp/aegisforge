# Jakość, testy i łańcuch dostaw / Quality, testing & supply chain

Ten dokument opisuje, jak AegisForge dowodzi swoich gwarancji: testy
własności, migawki parserów, fuzzing, pomiar wydajności, bramki pokrycia,
kontrolę zależności i proces wydania. Każde narzędzie ma miejsce w CI albo
komendę w `Makefile`, a nie tylko wzmiankę w planie.

This document describes how AegisForge proves its guarantees: property tests,
parser snapshots, fuzzing, performance measurement, coverage gates, dependency
control and the release process. Every tool has a CI job or a `Makefile`
target, not just a mention in a plan.

| Obszar / Area | Narzędzie / Tool | Co daje / What it gives |
| --- | --- | --- |
| Testy własności / Property tests | `proptest` | Niezmienniki Scope Guard: nic poza allow nie przechodzi, deny zawsze wygrywa, losowe CIDR/IPv6, IPv4-mapped IPv6 i zapisy dziesiętne/heksadecymalne/ósemkowe. |
| Fuzzing parserów / Parser fuzzing | `cargo-fuzz` | Parsery XML/JSON/PCAP i czytnik przechwyceń nie panikują na uszkodzonych danych. |
| Migawki / Golden files | `insta` | Znormalizowany wynik każdego fixture'a; zmiana parsera to widoczny diff. |
| Szybsze testy / Faster tests | `cargo-nextest` | Równoległe uruchomienie całego zestawu, w tym katalogu manifestów. |
| Zależności / Dependencies | `cargo-deny`, `cargo-audit` | Licencje, znane CVE, zduplikowane i nieznane źródła crate'ów. |
| Pokrycie / Coverage | `cargo-llvm-cov` | Bramka: ≥90% linii dla `scope.rs` i `runner.rs`, ≥80% dla `aegis-parsers/src`. |
| Wydajność / Performance | `criterion` | Powtarzalny pomiar czytnika PCAP na wygenerowanym przechwyceniu. |
| Wydania / Releases | GitHub Actions + `cross` | Binarki Linux x86_64/aarch64, sumy SHA-256, SBOM CycloneDX, podpisane sumy (cosign keyless) i wymuszony podpisany tag. |

## Testy własności / Property tests

`crates/aegis-core/tests/scope_properties.rs` generuje adresy i sieci zamiast
wypisywać przypadki. Pięć niezmienników:

1. **Nic poza allow nie przechodzi.** Dla losowych sieci allow i deny wynik
   jest dozwolony tylko wtedy, gdy adres należy do reguły allow i do żadnej
   reguły deny.
2. **Deny zawsze wygrywa.** Adres wygenerowany *wewnątrz* reguły allow, objęty
   deny (pojedynczym IP albo siecią), jest odrzucany z `DeniedByRule`.
3. **IPv4-mapped IPv6 to IPv4.** `::ffff:a.b.c.d` ma ten sam wynik co
   `a.b.c.d`, także wtedy, gdy deny obejmuje adres IPv4.
4. **Nietypowe zapisy IPv4 nie omijają allow.** Dziesiętny, heksadecymalny i
   ósemkowy zapis adresu objętego `0.0.0.0/0` jest odrzucany, zamiast zostać
   zinterpretowanym przez narzędzie potomne.
5. **Każda odpowiedź DNS musi być w zakresie.** Nazwa jest dozwolona tylko
   wtedy, gdy *wszystkie* odpowiedzi resolvera mieszczą się w sieciach allow.

```bash
cargo test -p aegis-core --test scope_properties
```

## Migawki parserów / Golden files

`crates/aegis-parsers/tests/golden.rs` uruchamia prawdziwy parser na każdym
committed fixture i renderuje wynik do stabilnej postaci (`asset`, `service`,
`finding`). Migawki leżą w `crates/aegis-parsers/tests/snapshots/`; brak
migawki albo różnica kończy test błędem. Zmianę parsera akceptuje się
świadomie:

```bash
cargo test -p aegis-parsers --test golden
cargo insta accept          # po przejrzeniu diffu
```

## Fuzzing / Fuzzing

`fuzz/` to osobny crate (poza workspace), więc stabilne `cargo test` nie
wymaga nightly ani libFuzzer. Dwa cele:

- `parsers` — dowolne bajty jako tekst dla wszystkich dialektów XML/JSONL.
- `pcap` — dowolne bajty dla natywnego czytnika `.pcap`/`.pcapng`.

```bash
cargo install cargo-fuzz
cargo +nightly fuzz run parsers
cargo +nightly fuzz run pcap
```

Kontrakt jest prosty: parser zwraca `Result` i nigdy nie panikuje. Korpusy i
artefakty nie są commitowane (`fuzz/.gitignore`).

## Szybsze testy / Faster tests

`cargo-nextest` uruchamia testy równolegle i raportuje czasy per test, co ma
znaczenie przy katalogu 275 manifestów:

```bash
cargo install cargo-nextest --locked
cargo nextest run --workspace
```

`make check` pozostaje kanoniczną bramką (`fmt --check`, `clippy`,
`cargo test`), bo nie wymaga dodatkowych narzędzi.

## Zależności / Supply chain

`deny.toml` konfiguruje `cargo-deny`:

- licencje dozwolone: MIT, Apache-2.0 (także z LLVM exception), Unicode-3.0,
  Zlib i Unlicense — tylko te, których drzewo faktycznie używa; nowa licencja
  to świadoma decyzja w przeglądzie;
- `wildcards = "deny"` i nieznane rejestry/repozytoria git są odrzucane;
- `multiple-versions = "warn"` — duplikat w drzewie zależności jest pozycją do
  przeglądu, a nie powodem do blokowania każdego builda (obecnie `hashbrown`,
  `nix`, `syn`, `unicode-width` i `windows-sys`).

`cargo-audit` sprawdza znane CVE w `RustSec`. Jedynym świadomie przyjętym
wyjątkiem jest **RUSTSEC-2026-0543** (chrono nieutrzymywany, brak wersji
naprawionej): crate służy wyłącznie do znaczników czasu UTC, nie ma znanej
luki, a wpis jest w `deny.toml` i `.cargo/audit.toml`. Zamiana na
utrzymywany zegar jest osobnym zadaniem, nie warunkiem zielonego CI.

`cargo-audit` checks known RustSec advisories. The one deliberate exception is
**RUSTSEC-2026-0543** (chrono unmaintained, no fixed version): it is used only
for UTC timestamps, carries no known vulnerability, and the entry lives in
both `deny.toml` and `.cargo/audit.toml`. Moving to a maintained clock crate
is tracked separately, not a condition for a green CI.

```bash
cargo install cargo-deny cargo-audit --locked
cargo deny check
cargo audit
```

### Pozostałe ostrzeżenia / Remaining warnings

`cargo audit` kończy się kodem 0, bo poniższe pozycje to ostrzeżenia, nie
luki z poprawką — ale są widoczne i przypisane:

| Pozycja / Item | Źródło / Source | Status |
| --- | --- | --- |
| `paste` nieutrzymywany (RUSTSEC-2024-0436) | `serde_yaml` 0.9 | zależność przechodnia; zamiana parsera YAML jest osobnym zadaniem |
| `unsafe-libyaml` nieutrzymywany (RUSTSEC-2024-0449) | `serde_yaml` 0.9 | j.w.; brak znanej luki |
| `lru` unsound (RUSTSEC-2026-0002, -0253) | `criterion` (dev) | tylko benchmark, nie trafia do binarki |

`cargo audit` exits 0 because the entries below are warnings rather than
vulnerabilities with a fix, but they stay visible and assigned: `paste` and
`unsafe-libyaml` are unmaintained transitive dependencies of `serde_yaml`
0.9 (no known vulnerability; replacing the YAML parser is separate work), and
`lru` is unsound only inside the `criterion` dev-dependency, which never
ships in the binary.

## Pokrycie / Coverage

`scripts/coverage_gate.py` czyta JSON z `cargo llvm-cov` (format
`llvm-cov export`) i egzekwuje progi per plik:

| Plik / File | Próg / Target |
| --- | --- |
| `aegis-core/src/scope.rs` | ≥ 90% linii |
| `aegis-core/src/runner.rs` | ≥ 90% linii |
| `aegis-parsers/src/**` | ≥ 80% linii |

```bash
cargo llvm-cov --workspace --json --output-path coverage.json
python3 scripts/coverage_gate.py coverage.json
```

Skrypt nazywa każdy plik poniżej progu, więc CI pokazuje moduł do
doTestowania, a nie jedną nieprzejrzystą wartość procentową.

## Wydajność / Performance

`crates/aegis-pcap/benches/capture.rs` buduje deterministyczne przechwycenie
100 000 zapytań DNS w pamięci i mierzy `summarize_pcap`. Pozwala to śledzić
regresje bez commitowania dużego pliku; cel TC-04 (100 MB) mierzy się na
sprzęcie referencyjnym osobnym przebiegiem.

```bash
cargo bench -p aegis-pcap --bench capture
# szybki przebieg:
cargo bench -p aegis-pcap --bench capture -- --sample-size 10 --measurement-time 2
```

## Wydania / Releases

`.github/workflows/release.yml` uruchamia się na tagu `v*`:

1. `cross build --release --locked` dla `x86_64-unknown-linux-gnu` i
   `aarch64-unknown-linux-gnu`.
2. `checksums.txt` z sumami SHA-256 binarek.
3. SBOM CycloneDX (`anchore/sbom-action`).
4. `cosign sign-blob` na sumach (keyless, przez GitHub OIDC).
5. GitHub Release z binarkami, sumami, podpisem i SBOM-em.

Tag musi być **annotowany i podpisany** (`git tag -s v1.1.0 -m "..."`);
workflow odrzuca lekki tag. MSRV (`1.85`) jest zapisany w `Cargo.toml` i
sprawdzany osobnym jobem CI (`cargo check --workspace --lib --bins`).

## Gdzie co się uruchamia / What runs where

| Bramka / Gate | Lokalnie / Locally | CI |
| --- | --- | --- |
| `fmt`, `clippy -D warnings`, `cargo test` | `make check` | job `gate` |
| `nextest` | `make nextest` | job `nextest` |
| `cargo-deny`, `cargo-audit` | `make deny`, `make audit` | job `supply-chain` |
| progi pokrycia | `make cov` | job `coverage` |
| MSRV | — | job `msrv` |
| benchmark | `make bench` | poza CI (hałaśliwy sprzęt) |
| fuzzing | `make fuzz-parsers`, `make fuzz-pcap` | poza CI (nightly, czas) |
| wydanie | `git tag -s` | workflow `release` |

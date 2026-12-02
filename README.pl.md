<p align="center"><b>AegisForge</b><br/>
Warsztat bezpieczeństwa w Rust — z pilnowaniem zakresu i manifestami YAML.</p>

<p align="center">
<a href="README.md">English</a> · <a href="SECURITY.md">Polityka bezpieczeństwa</a>
</p>

AegisForge to platforma do prowadzenia **autoryzowanych** prac
rekonesansowych i audytowych (Nmap, httpx, nuclei, ffuf i podobne) bez
zamieniania historii terminala w stos zapomnianych one-linerów. Jeden binarny
plik, jeden plik zakresu, każdy przebieg w logu, każdy wynik znormalizowany
i gotowy do raportu.

> **Tylko cele objęte zgodą.** Scope guard odrzuca wszystko, czego nie ma
> w pliku zaangażowania. To bezpiecznik, nie pozwolenie — przeczytaj
> [SECURITY.md](SECURITY.md).

## Dlaczego nie kolejna nakładka na `sh -c`?

- **Najpierw zakres.** Każde polecenie sprawdza cel względem zatwierdzonej
  listy CIDR, IP i domen. Cel poza zakresem oznacza, że proces w ogóle nie
  powstaje.
- **Zero powłoki.** Narzędzia uruchamiane są przez `Command::new` z owned
  `Vec<String>`. Bez interpolacji, bez potoków, bez `sh -c`.
- **Narzędzia deklaratywne.** Każde narzędzie to manifest YAML, nie moduł
  w Rust. Dodanie kolejnego to jeden mały plik do review — drzewo skaluje się
  do 200–300 manifestów z założeń projektu.
- **Jedna baza.** Przebiegi, hosty, usługi, findings i artefakty trafiają do
  wbudowanego, transakcyjnego magazynu — raport jest zapytaniem, nie zbieraniem
  plików z `~/skany`.
- **Dwujęzyczność.** Każdy komunikat istnieje po polsku i angielsku
  (`aegis --lang pl`).
- **Przyjazne dla AI.** Małe crat(e)y, owned typy (`String`, `Vec<T>`,
  `Arc<T>`), ostre komunikaty kompilatora: asystent może pracować nad
  `crates/aegis-parsers` bez wczytywania całego projektu do kontekstu.

## Struktura workspace

```text
aegisforge/
├── Cargo.toml                  # root workspace
├── crates/
│   ├── aegis-cli/              # CLI (clap) + dashboard TUI (ratatui)
│   ├── aegis-core/             # scope guard, runner, rejestr, workflow, i18n
│   ├── aegis-db/               # wbudowany magazyn: schemat, repozytoria, statystyki
│   └── aegis-parsers/          # Nmap XML, JSON-lines, podsumowania PCAP
├── manifests/                  # deklaratywne definicje narzędzi (YAML)
│   ├── tools/                  # jedno narzędzie = jeden plik
│   └── workflows/              # wieloetapowe pipeline'y
├── config/                     # przykładowa konfiguracja
└── docs/                       # architektura i dokumentacja manifestów
```

## Szybki start

```bash
cargo build --release

./target/release/aegis init --lang pl        # tworzy aegis.toml i scope.json
./target/release/aegis scope show
./target/release/aegis scope check 192.0.2.10
./target/release/aegis doctor               # które narzędzia są zainstalowane?
./target/release/aegis tools list
./target/release/aegis run nmap-top1000 --target 192.0.2.10
./target/release/aegis report --format md --out reports/engagement.md
./target/release/aegis tui
```

Przykładowy przebieg:

```text
$ aegis scope check 10.10.0.5
DENY  10.10.0.5 — poza zakresem zaangażowania (brak pasującego CIDR lub domeny)

$ aegis run nmap-top1000 --target 192.0.2.10 --dry-run
PLAN  nmap -sT -sV --top-ports 1000 -oX data/runs/.../nmap.xml 192.0.2.10
```

## Jak wygląda przebieg

1. `aegis` wczytuje `aegis.toml`, rejestr manifestów i plik zakresu.
2. Cel jest normalizowany i sprawdzany względem zakresu. Odmowa → kod wyjścia 3.
3. Szablon argumentów z manifestu jest renderowany na owned stringach
   i walidowany placeholder po placeholderze. Brakująca wartość nie może
   „przeciec” do wektora argumentów.
4. Narzędzie działa bez powłoki, z limitem czasu; stdout/stderr trafia do
   `data/runs/<run-id>/`.
5. Parser normalizuje wynik; hosty, usługi, findings i artefakty lądują
   w SQLite, a log audytowy dostaje wpis.

## Dodawanie narzędzia

Bez Rusta. Wystarczy plik YAML w `manifests/tools/`:

```yaml
id: nmap-top1000
binary: nmap
category: network-discovery
phase: 1
description:
  en: TCP connect scan of the top 1000 ports with service detection.
  pl: Skan TCP 1000 najpopularniejszych portów z detekcją usług.
args: ["-sT", "-sV", "--top-ports", "1000", "-oX", "{output}", "{target}"]
placeholders:
  target: { kind: scope_target, required: true }
  output: { kind: output_path, required: true }
output: { format: nmap-xml }
timeout_secs: 600
```

`aegis tools validate` sprawdzi wszystkie manifesty w katalogu: nieznane
placeholdery, brakujące wymagane wartości, znaki powłoki i duplikaty id —
zanim cokolwiek zostanie uruchomione.

## Praca nad projektem

```bash
cargo test --workspace        # testy jednostkowe i integracyjne
cargo clippy --workspace --all-targets
cargo fmt --check
```

Na Windows potrzebny jest toolchain MSVC z workloadem C++ Visual Studio albo
pełny MinGW-w64 (`gcc`, `as`, `dlltool`, `ld`) w `PATH`; szczegóły w
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#build-environment).

Workspace zabrania `unsafe` i ostrzega przed `unwrap`, `expect`, `dbg!`
i `todo!` w kodzie bibliotek, bo skaner, który panikuje na uszkodzonym pliku
wyników, to skaner, który traci dowody.

## Dokumentacja

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — projekt, craty i invarianty
- [`docs/MANIFESTS.md`](docs/MANIFESTS.md) — manifesty i workflow
- [`SECURITY.md`](SECURITY.md) — autoryzacja i zgłaszanie luk

## Licencja

MIT — patrz [LICENSE](LICENSE). AegisForge to projekt portfolio; nie zastępuje
profesjonalnego osądu, zasad zaangażowania ani porady prawnej.

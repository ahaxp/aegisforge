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
  powstaje; dozwolona domena jest rozwiązywana dokładnie raz, każdy adres musi
  mieścić się w dozwolonych CIDR, a reguła deny zawsze wygrywa z allow.
  Zweryfikowane adresy są przypinane w argumentach (albo mapowane przez
  `--resolve`), więc narzędzie nie może wykonać drugiego DNS i wyprzedzić
  strażnika.
- **Zero powłoki.** Narzędzia uruchamiane są przez `Command::new` z owned
  `Vec<String>`. Bez interpolacji, bez potoków, bez `sh -c`.
- **Zabezpieczenia po sprawdzeniu.** Przekierowania są wyłączone, chyba że
  manifest wyraźnie je włączy (`nuclei` dostaje `-dr`, bo sam za nimi podąża);
  strona celów jest zapisana przypiętymi adresami, więc żadne narzędzie nie
  rozwiązuje jej ponownie; to, co narzędzie zgłosi poza zakresem, nie trafia do
  bazy; profile medium/high wymagają `--confirm`
  (`--lab-safe` blokuje najgroźniejsze); globalne i per-narzędzie limity
  ograniczają współbieżność; timeout i Ctrl+C zabijają całe drzewo procesów;
  dowody są redagowane; każdy allow/deny trafia do łańcucha SHA-256, który
  sprawdza `aegis audit verify`. Na Linuksie `sandbox = "bubblewrap"` może
  dodatkowo uruchomić każde narzędzie z read-only rootem i prywatnymi
  przestrzeniami nazw.
- **Narzędzia deklaratywne.** Każde narzędzie to manifest YAML, nie moduł
  w Rust. Dodanie kolejnego to jeden mały plik do review — drzewo zawiera już
  dziesięciodomenowy katalog z podręcznika: 275 narzędzi i 310 profili.
- **Jedna baza.** Przebiegi, hosty, usługi, findings i artefakty trafiają do
  wbudowanego, transakcyjnego magazynu — raport jest zapytaniem, nie zbieraniem
  plików z `~/skany`.
- **Dwujęzyczność.** Każdy komunikat istnieje po polsku i angielsku
  (`aegis --lang pl`), a raport powstaje w jednym języku albo w obu naraz
  (`aegis report --lang pl-en`).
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
│   ├── aegis-pcap/             # natywny czytnik PCAP/PCAPNG
│   ├── aegis-parsers/          # Nmap XML, JSON-lines + tshark
│   └── aegis-report/           # dwujęzyczne raporty Markdown/HTML
├── manifests/                  # deklaratywne definicje narzędzi (YAML)
│   ├── tools/                  # jedno narzędzie = jeden plik, foldery kategorii
│   └── workflows/              # wieloetapowe pipeline'y
├── config/                     # przykładowa konfiguracja
├── labs/                       # lab tylko na loopbacku: compose, zakres, fixtury
│   ├── docker-compose.yml      # przypięte obrazy, porty tylko 127.0.0.1
│   ├── scope.json              # autoryzuje tylko pętlę zwrotną, obie rodziny
│   ├── wordlist.txt            # wordlista dla kroku ffuf w web-recon
│   ├── sample_outputs/         # fixture XML Nmapa do testów offline
│   └── sample_pcaps/           # fixture pcap dla natywnego czytnika
└── docs/                       # architektura i dokumentacja manifestów
```

## Szybki start

```bash
cargo build --release

./target/release/aegis init --lang pl        # tworzy aegis.toml i scope.json
./target/release/aegis scope show
./target/release/aegis scope check 192.0.2.10
./target/release/aegis doctor               # które narzędzia są zainstalowane?
./target/release/aegis tools list --installed
./target/release/aegis run nmap --profile top1000 --target 192.0.2.10 --confirm
./target/release/aegis audit verify         # przelicz łańcuch hash
./target/release/aegis pcap capture.pcap        # ruch, DNS i HTTP bez Wiresharka
./target/release/aegis pcap capture.pcap --save # zapisuje przepływy i hosty do bazy
./target/release/aegis targets                 # endpointy HTTP w zakresie, odkryte dotąd
./target/release/aegis seed --target 192.0.2.10 # rekordy labu dla workflow bez skanu
./target/release/aegis run httpx --from-store   # jedno uruchomienie na endpoint
./target/release/aegis run tshark --pcap capture.pcap --dry-run
./target/release/aegis report --format md --out reports/engagement.md
./target/release/aegis report --lang pl-en --format html --out reports/engagement.html
./target/release/aegis report --format sarif --out reports/findings.sarif
./target/release/aegis tui                    # dashboard; samo `aegis` też go otwiera
```

Przykładowy przebieg:

```text
$ aegis scope check 10.10.0.5
DENY  10.10.0.5 — poza zakresem zaangażowania (brak pasującego CIDR lub domeny)

$ aegis run nmap --profile top1000 --target 192.0.2.10 --dry-run
PLAN  nmap -sT -sV --top-ports 1000 -oX data/runs/.../nmap.xml 192.0.2.10
```

## Pulpit w terminalu

Samo `aegis` otwiera warsztat: neonową kartę powitania z bannerem, nazwą
zaangażowania i stanem zakresu, a potem pulpit.

- `q`/`Esc` wychodzi, `←`/`→`/`Tab` przełącza zakładki, `↑`/`↓` (albo `j`/`k`)
  przesuwa wybór, `Home`/`End` skacze do pierwszego/ostatniego wiersza, `l`
  zmienia język PL/EN, `r` odświeża stan bazy.
- Przywitanie rysuje banner na deszczu znaków z krótkim paskiem bootowania;
  dowolny klawisz albo dwie sekundy i jesteś w warsztacie.
- Zakładka znalezisk trzyma wybrany wpis w panelu szczegółów (waga, cel,
  narzędzie, opis, dowód).
- Pulpit jest tylko do odczytu: pokazuje przebiegi, znaleziska, sumy wg
  wagi i ostatnie przebiegi, ale nie uruchamia narzędzi. Skanowanie nadal robi
  `aegis run`.

## Jak wygląda przebieg

1. `aegis` wczytuje `aegis.toml`, rejestr manifestów i plik zakresu.
2. Bramka ryzyka prosi o `--confirm` dla profili medium/high, potem cel jest
   normalizowany i autoryzowany dokładnie raz. Odmowa → kod wyjścia 3.
3. Szablon argumentów z manifestu jest renderowany na owned stringach
   i walidowany placeholder po placeholderze. Brakująca lub źle typed
   wartość nie może „przeciec” do wektora argumentów, a zweryfikowany adres
   jest przypinany.
4. Narzędzie działa bez powłoki, z limitem czasu i rate limitem; stdout/stderr
   trafia do `data/runs/<run-id>/`; timeout lub Ctrl+C kończy całe drzewo
   procesów.
5. Parser normalizuje wynik; hosty, usługi, findings i artefakty lądują
   we wbudowanej bazie, a każdy wpis audytu jest dołączony do poprzedniego.

## Analiza pakietów

Dwie warstwy, wybierane zależnie od pytania:

- **Natywna (`aegis pcap`).** Pliki `.pcap` i `.pcapng` są czytane bezpośrednio:
  liczba pakietów i bajtów, struktura protokołów, top talkers (najaktywniejsze
  źródła), zapytania DNS i jawne nagłówki żądań HTTP. Bez libpcap, bez
  kompilatora C i bez procesu dekodera; limit 512 MiB i ograniczenia pól
  chronią pamięć przed wrogim przechwyceniem.
- **Głęboka dekodacja (`tshark`).** Dołączony manifest uruchamia
  `tshark -r <plik> -T ek` z filtrem wyświetlania i normalizuje JSON: nazwy DNS
  trafiają jako domeny, żądania HTTP jako URL-e, a zaobserwowane adresy i porty
  jako usługi. Jak każde narzędzie działa bez powłoki i z limitem czasu, ale ma
  `requires_scope: false` i przyjmuje `--pcap`, bo czyta lokalny plik, a nie cel
  sieciowy.

`aegis pcap --save` zapisuje przepływy przechwycenia do `packet_flows`, a top
talkers do `hosts`; dzięki temu `aegis targets` wypisuje endpointy HTTP
w zakresie, a `aegis run <narzędzie> --from-store` uruchamia profil raz na
każdy z nich.

## Dodawanie narzędzia

Bez Rusta. Wystarczy plik YAML w folderze kategorii pod `manifests/tools/`:

```yaml
id: nmap
binary: nmap
category: network-discovery
phase: 1
name:
  en: "Nmap — network mapper"
  pl: "Nmap — skaner sieci"
description:
  en: TCP connect scan of the top 1000 ports with service detection.
  pl: Skan TCP 1000 najpopularniejszych portów z detekcją usług.
install: { apt: nmap, brew: nmap }
risk_level: medium
default_profile: top1000
profiles:
  top1000:
    description:
      en: Top 1000 ports with versions.
      pl: 1000 portów z wersjami usług.
    args: ["-sT", "-sV", "--top-ports", "1000", "-oX", "{output}", "{target}"]
  full_tcp:
    description:
      en: Full 65535-port scan; slow by design.
      pl: Pełny skan 65535 portów; wolny z założenia.
    args: ["-sT", "-p-", "-oX", "{output}", "{target}"]
    timeout_secs: 3600
placeholders:
  target: { kind: scope_target, required: true }
  output: { kind: output_path, required: true }
output: { format: nmap-xml }
timeout_secs: 900
```

`aegis tools validate` sprawdzi wszystkie manifesty w drzewie: nieznane
placeholdery, profile bez domyślnego, brakujące wymagane wartości, znaki
powłoki i duplikaty id — zanim cokolwiek zostanie uruchomione. Jedno
narzędzie = jeden plik, więc dwusetne narzędzie nie wymaga kodu w Rust;
układ katalogów i bramkę przeglądu opisuje
[`docs/MANIFESTS.md#scaling-to-200300-tools`](docs/MANIFESTS.md#scaling-to-200300-tools).

## Praca nad projektem

```bash
cargo test --workspace        # testy jednostkowe, własności, migawki i integracyjne
cargo clippy --workspace --all-targets
cargo fmt --check
```

Te same reguły mają bramki w opcjonalnych narzędziach:

```bash
make nextest                  # szybszy równoległy przebieg (cargo-nextest)
make deny                     # licencje, duplikaty, źródła (cargo-deny)
make audit                    # znane CVE (cargo-audit)
make cov                      # scope/runner >=90%, parsery >=80% (llvm-cov)
make bench                    # benchmark czytnika PCAP (criterion)
make fuzz-parsers             # cargo +nightly fuzz run parsers
```

`crates/aegis-core/tests/scope_properties.rs` generuje CIDR-y, IPv6 i formy
IPv4-mapped, więc invarianty Scope Guarda trzymają się poza nazwanymi
przykładami. `crates/aegis-parsers/tests/golden.rs` zapisuje znormalizowany
wynik każdego fixture'a jako migawkę, a `fuzz/` pilnuje, żeby parsery i
czytnik przechwyceń nie panikowały na dowolnych bajtach. Binarki, sumy,
SBOM i podpis keyless są w
[`.github/workflows/release.yml`](.github/workflows/release.yml), a CI
sprawdza też MSRV z `Cargo.toml`.

Na Windows potrzebny jest toolchain MSVC z workloadem C++ Visual Studio albo
pełny MinGW-w64 (`gcc`, `as`, `dlltool`, `ld`) w `PATH`; szczegóły w
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#build-environment).

Workspace zabrania `unsafe` i ostrzega przed `unwrap`, `expect`, `dbg!`
i `todo!` w kodzie bibliotek, bo skaner, który panikuje na uszkodzonym pliku
wyników, to skaner, który traci dowody.

Testy automatyczne nie potrzebują sieci: obejmują scope guard, walidację
manifestów i zapisane zrzuty skanów. Lokalny poligon Docker i checklista
THM/HTB są w [`labs/README.md`](labs/README.md).

## Dokumentacja

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — projekt, craty i invarianty
- [`docs/MANIFESTS.md`](docs/MANIFESTS.md) — manifesty i workflow
- [`docs/DATA-MODEL.md`](docs/DATA-MODEL.md) — model danych v2, deduplikacja i eksport JSON/CSV/SARIF
- [`docs/QUALITY.md`](docs/QUALITY.md) — testy własności, fuzzing, pokrycie, łańcuch dostaw i wydania
- [`docs/ACCEPTANCE.md`](docs/ACCEPTANCE.md) — checklista odbioru v1.0 i dowody
- [`docs/AUDIT-v1.0.md`](docs/AUDIT-v1.0.md) — odpowiedzi na audyt podręcznika v1.0
- [`SECURITY.md`](SECURITY.md) — autoryzacja i zgłaszanie luk

## Licencja

MIT — patrz [LICENSE](LICENSE). AegisForge to projekt portfolio; nie zastępuje
profesjonalnego osądu, zasad zaangażowania ani porady prawnej.

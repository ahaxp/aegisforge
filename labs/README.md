# Laboratorium testowe / Test lab

Ten katalog zawiera wyłącznie cele lokalne i dane offline. Nic tutaj nie
wysyła ruchu do internetu: zakres zaangażowania w `labs/scope.json`
autoryzuje wyłącznie pętlę zwrotną w obu rodzinach adresów
(`127.0.0.1/32` i `::1/128`) oraz nazwę `localhost`.
This directory holds local targets and offline evidence only. Nothing here
sends traffic to the internet: the engagement scope in `labs/scope.json`
authorizes loopback only, in both address families (`127.0.0.1/32` and
`::1/128`), plus the name `localhost`.

## Poziom 1 — testy automatyczne / Tier 1 — automated tests

```bash
cargo test --workspace
cargo clippy --workspace --all-targets
cargo fmt --check
```

Testy, które nie wymagają sieci ani Dockera / Tests that need neither network
nor Docker:

| Test | Co pilnuje / What it guards |
| --- | --- |
| `crates/aegis-core/tests/scope_guard.rs` | `8.8.8.8` i brama VPN `10.10.0.1` są odrzucane przy zakresie `10.10.11.24/32`; resolver, który panikuje, dowodzi, że sprawdzenie adresu nie otwiera gniazda DNS. / `8.8.8.8` and the VPN gateway `10.10.0.1` are refused with a `10.10.11.24/32` scope; a panicking resolver proves an address check opens no DNS socket. |
| `crates/aegis-cli/tests/scope_refusal.rs` | Cel poza zakresem kończy się kodem `3`, a `nmap` (celowo niezainstalowany) nie jest uruchamiany; katalog `data/runs` nie powstaje. / An out-of-scope target exits `3`, `nmap` (deliberately absent) is never spawned, and no `data/runs` directory is created. |
| `crates/aegis-core/tests/manifests.rs` | 200–300 manifestów, dziesięć domen, opisy `pl` i `en`, stabilna nazwa każdego parsera. / 200–300 manifests, ten domains, `pl` and `en` text, a stable name for every parser. |
| `crates/aegis-parsers/tests/offline.rs` | Przykładowy XML Nmapa i `labs/sample_pcaps/http_dns.pcap` bez sieci; uszkodzone dane kończą się błędem, nie paniką. / The Nmap XML sample and `labs/sample_pcaps/http_dns.pcap` offline; malformed input is an error, not a panic. |
| `crates/aegis-core/tests/lab_compose.rs` | `labs/docker-compose.yml` publikuje wyłącznie porty na `127.0.0.1` i autoryzuje tylko pętlę zwrotną w obu rodzinach, bo nazwa `localhost` ma oba adresy. / `labs/docker-compose.yml` publishes loopback ports only and the scope authorizes loopback only, in both families, because the name `localhost` has both addresses. |

Dowody offline bez celu / Offline evidence without a target:

```bash
aegis pcap labs/sample_pcaps/http_dns.pcap --json
aegis run tshark --pcap labs/sample_pcaps/http_dns.pcap --dry-run
```

## Poziom 2 — lokalny poligon Docker / Tier 2 — local Docker lab

Wymagany Docker Engine lub Docker Desktop. Obrazy są podatne z założenia,
dlatego każdy port jest przypięty do `127.0.0.1`.
Docker Engine or Docker Desktop is required. The images are vulnerable by
design, so every port is bound to `127.0.0.1`.

```bash
docker compose -f labs/docker-compose.yml up -d

aegis --config labs/aegis.toml scope check 127.0.0.1
aegis --config labs/aegis.toml workflow run quick-web-check --target 127.0.0.1 --dry-run
aegis --config labs/aegis.toml workflow run quick-web-check --target 127.0.0.1
aegis --config labs/aegis.toml report --lang pl-en --format html \
  --out labs/reports/lab-127.0.0.1.html

docker compose -f labs/docker-compose.yml down
```

`--dry-run` renderuje każdy krok, więc działa też bez zainstalowanych
`httpx`, `nikto` i `nuclei`. Bez tej flagi uruchamiane są prawdziwe
narzędzia, a raport trafia do `labs/reports/` (poza repozytorium).
`--dry-run` renders every step, so it works without `httpx`, `nikto` and
`nuclei` installed. Without the flag the real tools run and the report lands
in `labs/reports/` (outside version control).

### Pełny `web-recon` bez `--dry-run` / Full `web-recon` without `--dry-run`

`web-recon` zaczyna od pasywnej enumeracji, a pętla zwrotna nie ma subdomen
do odkrycia, więc pięć narzędzi odkrywczych (`subfinder`, `dnsx`, `httpx`,
`nuclei`, `ffuf`) uruchamia się na podstawionych binariach: przyjmują
argumenty z manifestu i piszą plik wskazany przez `-o`. Guard, baza i parsery
są prawdziwe.

Cel podawaj w formie absolutnej `localhost.`: parser uznaje gołą nazwę za
domenę tylko wtedy, gdy zawiera kropkę, a reguła `localhost` normalizuje się
do tej samej nazwy. `httpx` i `nuclei` mają domyślny binding `pinned`, więc
`labs/scope.json` włącza `verify_dns` i autoryzuje obie rodziny pętli
(`127.0.0.1/32`, `::1/128`); nazwę `localhost` odpowiada plik hosts, więc
żadne zapytanie nie opuszcza maszyny.

`web-recon` starts with passive enumeration, and loopback has no subdomain to
discover, so the five discovery tools (`subfinder`, `dnsx`, `httpx`, `nuclei`,
`ffuf`) run as stand-ins that accept the manifest flags and write the `-o`
file. The guard, the store and the parsers are the real ones.

Pass the target in its absolute form, `localhost.`: the parser treats a bare
host as a domain only when it contains a dot, and the `localhost` rule
normalizes to the same name. `httpx` and `nuclei` default to a pinned binding,
so `labs/scope.json` enables `verify_dns` and authorizes both loopback families
(`127.0.0.1/32`, `::1/128`); the hosts file answers `localhost`, so no query
leaves the machine.

```bash
# podstawione subfinder/dnsx/httpx/nuclei/ffuf w PATH / stand-in scanners on PATH
aegis --config labs/aegis.toml workflow run web-recon --target localhost. \
  --wordlist labs/wordlist.txt --confirm
```

Przebieg kończy się kodem `0` po pięciu krokach. `nuclei` dostaje `-dr`
z `no_redirect_args`, więc nie podąży za przekierowaniem poza zaangażowanie;
`labs/data/runs/workflow-*/templates/run-*/command.txt` kończy się tym
argumentem.
The run finishes with code `0` after all five steps. `nuclei` is passed `-dr`
from `no_redirect_args`, so it never follows a redirect out of the engagement;
`labs/data/runs/workflow-*/templates/run-*/command.txt` ends with that
argument.

Polecenia z podręcznika działają wprost / The handbook commands work directly:

- `aegis engagement create --name ... --platform local|thm|htb --lang pl-en`
  tworzy `aegis.toml` (z `platform` i `language`), `scope.json` i katalogi;
  demo `nmap.yaml` powstaje tylko przy pustym katalogu manifestów, więc nie
  duplikuje zatwierdzonego `nmap`. / `aegis engagement create` writes
  `aegis.toml` (with `platform` and `language`), `scope.json` and the
  directories; the demo `nmap.yaml` appears only for an empty catalog, so it
  never duplicates the reviewed `nmap`.
- `aegis scope add <CIDR|IP|domena>` i `aegis scope deny <...>` dopisują
  regułę do `scope.json` (`cidrs`/`ips`/`domains` albo `deny_cidrs`/...);
  nieczytelny cel kończy się kodem `2`. / `scope add` and `scope deny`
  rewrite `scope.json`; an unreadable target exits `2`.
- `aegis report generate ...` jest równoważne `aegis report ...`, a
  `aegis results summary` — `aegis stats`. / `report generate` is
  `report`, and `results summary` is `stats`.
- `aegis pcap <FILE>` oraz `aegis pcap inspect <FILE>` czytają zrzut
  wbudowanym parserem; `--use-tshark` wymaga `tshark` w `PATH`. /
  `pcap inspect` reads the capture with the built-in parser; `--use-tshark`
  requires `tshark` on `PATH`.
- workflow `web-surface-map` (httpx, whatweb, testssl, nikto) i
  `full-network-audit` (nmap, snmpwalk, nbtscan) są w katalogu; `web-recon`
  wymaga `--wordlist` dla profilu `ffuf`. / the workflows exist;
  `web-recon` needs `--wordlist` for the `ffuf` profile.

## Poziom 3 — THM / HTB / Tier 3 — THM / HTB

```bash
aegis engagement create --name thm-network-services --platform thm --lang pl-en

aegis scope add 10.10.145.82/32     # tylko adres pokoju / the room address only
aegis scope deny 10.10.0.1/32        # brama VPN / the VPN gateway

# Test negatywny — musi zwrócić 3, zanim powstanie proces:
aegis scope check 10.10.0.1
aegis run nmap --profile safe_discovery --target 10.10.0.1 --dry-run

# Pozytywny przebieg na maszynie labowej:
aegis scope check 10.10.145.82
aegis workflow run full-network-audit --target 10.10.145.82 --dry-run

# Przechwycenie na Linuxie (tun0) i analiza zrzutu:
sudo tcpdump -i tun0 host 10.10.145.82 -w capture_thm.pcap -G 60 -W 1
aegis pcap capture_thm.pcap
aegis pcap inspect capture_thm.pcap --use-tshark   # opcjonalnie / optional

# Pipeline na danych z bazy i raport:
aegis run nmap --profile safe_discovery --target 10.10.145.82
aegis run httpx --from-store --dry-run
aegis results summary
aegis report generate --format html --lang pl-en --out thm_10.10.145.82_report.html
```

Dla celu po samym IP `verify_dns` nie ma znaczenia; dla nazw domenowych
zostaw `"verify_dns": true`, bo wtedy każda odpowiedź DNS musi mieścić się
w dozwolonych sieciach. / For an IP-only target `verify_dns` does not
matter; for domain names keep `"verify_dns": true`, so every DNS answer
must stay inside the allowed networks.

`--use-tshark` bez zainstalowanego `tshark` kończy się czytelnym błędem;
bez flagi działa wbudowany parser. / `--use-tshark` without `tshark`
reports a clear error; without the flag the built-in reader works.

Bez weryfikacji zakresu nie uruchamiaj niczego na THM/HTB. Adresy spoza
`scope.json` są odrzucane lokalnie, przed utworzeniem procesu — testy
`scope_guard.rs`, `scope_refusal.rs` i `handbook_commands.rs` są dowodem.
Never run anything against THM/HTB before the scope is verified. Addresses
outside `scope.json` are refused locally, before a process exists — the
`scope_guard.rs`, `scope_refusal.rs` and `handbook_commands.rs` tests are
the proof.

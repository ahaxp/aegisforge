# Laboratorium testowe / Test lab

Ten katalog zawiera wyłącznie cele lokalne i dane offline. Nic tutaj nie
wysyła ruchu do internetu: zakres zaangażowania w `labs/scope.json`
autoryzuje wyłącznie `127.0.0.1/32`.
This directory holds local targets and offline evidence only. Nothing here
sends traffic to the internet: the engagement scope in `labs/scope.json`
authorizes `127.0.0.1/32` and nothing else.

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
| `crates/aegis-core/tests/lab_compose.rs` | `labs/docker-compose.yml` publikuje wyłącznie porty na `127.0.0.1` i autoryzuje tylko pętlę zwrotną. / `labs/docker-compose.yml` publishes loopback ports only and the scope authorizes loopback only. |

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

W stosunku do podręcznika / Compared to the handbook:

- `aegis scope add` nie istnieje — zakres edytuje się w `labs/scope.json`
  (`cidrs`, `domains`, `verify_dns`). / `aegis scope add` does not exist —
  edit `labs/scope.json` instead.
- `web-surface-map` zastępuje `quick-web-check` (szybki przegląd) lub
  `web-recon` (pełny łańcuch z `--target`). / `web-surface-map` is
  `quick-web-check` (quick pass) or `web-recon` (full chain with `--target`).
- `aegis report generate` to `aegis report --format ... --out ...`; język
  dokumentu ustawia globalna flaga `--lang`. / `aegis report generate` is
  `aegis report --format ... --out ...`; the document language is the global
  `--lang` flag.

## Poziom 3 — THM / HTB / Tier 3 — THM / HTB

1. Dopisz wyłącznie adres pokoju do `labs/scope.json` (albo do własnego
   `scope.json` w katalogu zaangażowania): `"cidrs": ["10.10.11.24/32"]`,
   `"verify_dns": false` dla celu po IP.
   Add only the room address to `labs/scope.json` (or your engagement
   `scope.json`): `"cidrs": ["10.10.11.24/32"]`, `"verify_dns": false` for an
   IP-only target.
2. Sprawdź odmowę **przed** jakimkolwiek ruchem:
   `aegis --config labs/aegis.toml scope check 10.10.11.24` musi zwrócić
   `0`, a `scope check 10.10.0.1` — `3`.
   Verify the refusal **before** any traffic: the first check must return `0`
   and `scope check 10.10.0.1` must return `3`.
3. Dopiero potem uruchamiaj narzędzia i raportuj:
   `aegis run nmap --target <IP>`, `aegis targets`,
   `aegis run httpx --from-store --dry-run`, `... --from-store`.
   Only then run tools and report: `aegis run nmap --target <IP>`,
   `aegis targets`, `aegis run httpx --from-store --dry-run`, then
   `--from-store`.

Bez weryfikacji zakresu nie uruchamiaj niczego na THM/HTB. Adresy spoza
`scope.json` są odrzucane lokalnie, przed utworzeniem procesu — testy
`scope_guard.rs` i `scope_refusal.rs` są tego dowodem.
Never run anything against THM/HTB before the scope is verified. Addresses
outside `scope.json` are refused locally, before a process exists — the
`scope_guard.rs` and `scope_refusal.rs` tests are the proof.

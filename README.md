<p align="center"><b>AegisForge</b><br/>
A scope-guarded, manifest-driven security workbench written in Rust.</p>

<p align="center">
<a href="README.pl.md">Polski</a> · <a href="SECURITY.md">Security policy</a>
</p>

AegisForge is a portfolio-grade platform for running authorized reconnaissance
and assessment tooling (Nmap, httpx, nuclei, ffuf and friends) without turning
your terminal history into a pile of half-remembered one-liners. One binary,
one engagement file, every run logged, every result normalized and reportable.

> **Authorized targets only.** The scope guard refuses anything that is not
> explicitly listed in the engagement file. That rail is a safety net, not a
> permission slip — see [SECURITY.md](SECURITY.md).

## Why another wrapper?

Most "pentest dashboards" are a menu of shell strings. AegisForge is built the
other way around:

- **Scope first.** Every command resolves the target against a signed-off list
  of CIDRs, IPs and domains. Out-of-scope means the process is never spawned;
  an allowed domain is resolved exactly once, every answer must stay inside
  those CIDRs, and a deny rule always beats an allow. Verified addresses are
  pinned into the argument vector (or mapped with `--resolve`) so the tool
  cannot perform a second lookup and race the guard.
- **No shell, ever.** Tools are started with `Command::new` and an owned
  `Vec<String>`. No interpolation, no pipes, no `sh -c`.
- **Guardrails after the check.** Redirects are off unless a manifest opts in
  (`nuclei` gets `-dr` because it follows them by default); a page of targets is
  written with the pinned addresses, so no tool resolves it again; anything a
  tool reports outside the engagement is dropped before it is stored;
  medium/high-risk profiles need `--confirm` (`--lab-safe` refuses the worst);
  global and per-tool rate limits bound concurrency; timeouts and Ctrl+C kill
  the whole process tree; evidence is redacted; and every allow/deny is
  chained into a SHA-256 audit log that `aegis audit verify` can check. On
  Linux, `sandbox = "bubblewrap"` can additionally run each tool with a
  read-only root and private namespaces.
- **Declarative tools.** Every tool is a YAML manifest, not a Rust module.
  Adding one is a pull request with a single small file, reviewable in a
  minute; the tree already holds the handbook's ten-domain catalog of 275
  tools and 310 profiles.
- **One store.** Runs, assets, services, findings and artifacts land in an
  embedded, transactional store, so reports are a query, not a scavenger hunt
  through `~/scans`.
- **Bilingual by design.** Every user-facing message exists in Polish and
  English (`aegis --lang pl`), and reports render in either language or both
  at once (`aegis report --lang pl-en`).
- **AI-friendly shape.** Small crates, owned types (`String`, `Vec<T>`,
  `Arc<T>`), strict compiler feedback: an assistant can work on
  `crates/aegis-parsers` without loading the whole workspace into context.

## Workspace layout

```text
aegisforge/
├── Cargo.toml                  # workspace root
├── crates/
│   ├── aegis-cli/              # clap CLI + ratatui dashboard
│   ├── aegis-core/             # scope guard, runner, registry, workflows, i18n
│   ├── aegis-db/               # embedded store: schema, repositories, stats
│   ├── aegis-pcap/             # native PCAP/PCAPNG reader
│   ├── aegis-parsers/          # Nmap XML, JSON-lines + tshark parsers
│   └── aegis-report/           # bilingual Markdown/HTML reports
├── manifests/                  # declarative tool definitions (YAML)
│   ├── tools/                  # one file per tool, grouped by category
│   └── workflows/              # multi-step pipelines
├── config/                     # example configuration
├── labs/                       # loopback-only lab: compose, scope, fixtures
│   ├── docker-compose.yml      # pinned, 127.0.0.1-only targets
│   ├── scope.json              # authorizes loopback only, both families
│   ├── wordlist.txt            # wordlist for the web-recon ffuf step
│   ├── sample_outputs/         # Nmap XML fixture for offline tests
│   └── sample_pcaps/           # pcap fixture for the native reader
└── docs/                       # architecture and manifest reference
```

## Quick start

```bash
cargo build --release

./target/release/aegis init --lang pl        # create aegis.toml + scope.json
./target/release/aegis scope show
./target/release/aegis scope check 192.0.2.10
./target/release/aegis doctor               # which tools are installed?
./target/release/aegis tools list --installed
./target/release/aegis tools schema --out docs/manifest.schema.json
./target/release/aegis run nmap --profile top1000 --target 192.0.2.10 --confirm
./target/release/aegis audit verify         # recompute the hash chain
./target/release/aegis pcap capture.pcap        # traffic, DNS and HTTP without Wireshark
./target/release/aegis pcap capture.pcap --save # store the flows and hosts
./target/release/aegis targets                 # in-scope HTTP endpoints found so far
./target/release/aegis seed --target 192.0.2.10 # lab rows for a workflow without a scan
./target/release/aegis run httpx --from-store   # one run per endpoint, no copy-pasting
./target/release/aegis run tshark --pcap capture.pcap --dry-run
./target/release/aegis report --format md --out reports/engagement.md
./target/release/aegis report --lang pl-en --format html --out reports/engagement.html
./target/release/aegis report --format sarif --out reports/findings.sarif
./target/release/aegis tui                    # dashboard; bare `aegis` opens it too
```

A first run looks like this:

```text
$ aegis scope check 10.10.0.5
DENY  10.10.0.5 — outside of the engagement scope (no matching CIDR or domain)

$ aegis run nmap --profile top1000 --target 192.0.2.10 --dry-run
PLAN  nmap -sT -sV --top-ports 1000 -oX data/runs/.../nmap.xml 192.0.2.10
```

## Terminal dashboard

`aegis` on its own opens the workbench: a neon welcome card with the banner,
the engagement and its scope state, then the dashboard.

- `q`/`Esc` quits, `←`/`→`/`Tab` switches tabs, `↑`/`↓` (or `j`/`k`) moves the
  selection, `Home`/`End` jumps to the first/last row, `l` toggles Polish and
  English, `r` reloads the store snapshot.
- The greeting draws the banner over a code rain with a short boot bar; any key
  or the two-second timer goes straight to the workbench.
- The findings tab keeps the selected finding in a details panel (severity,
  target, tool, description, evidence).
- The dashboard is read-only: it renders runs, findings, severity totals and the
  newest runs, and never starts a tool. `aegis run` stays the way to scan.

## How a run works

1. `aegis` loads `aegis.toml`, the manifest registry and the engagement scope.
2. The risk gate asks for `--confirm` on medium/high profiles, then the target
   is normalized and authorized once. Denied → exit 3 before rendering.
3. The manifest's argument template is rendered with owned strings and
   validated placeholder by placeholder. A missing or mistyped value can never
   leak into the argument vector, and a verified address is pinned.
4. The tool runs without a shell, with a timeout and rate limit, capturing
   stdout/stderr to `data/runs/<run-id>/`; a timeout or Ctrl+C terminates the
   whole process tree.
5. The configured parser normalizes the output; assets, services, findings and
   artifacts are stored in the embedded database and each audit record is
   chained to the previous one.

## Packet analysis

Two layers, picked by what the question needs:

- **Native (`aegis pcap`).** `.pcap` and `.pcapng` are parsed directly: packet
  and byte counts, the transport mix, top talkers (busiest sources), DNS
  questions and cleartext HTTP request headers. No libpcap, no C toolchain and
  no dissector process; a 512 MiB size cap and per-field bounds keep hostile
  captures from exhausting memory.
- **Deep dissection (`tshark`).** The shipped manifest runs
  `tshark -r <capture> -T ek` with a display filter and normalizes the JSON:
  DNS names become domain assets, HTTP requests become URL assets, and observed
  addresses and ports become services. Like every other tool it runs shell-free
  with the manifest timeout, but it is marked `requires_scope: false` and takes
  `--pcap`, because the input is a local file rather than a network target.

`aegis pcap --save` writes the capture's flows into `packet_flows` and its
talkers into `hosts`, so `aegis targets` can list the in-scope HTTP endpoints
and `aegis run <tool> --from-store` can run one profile for each of them.

## Adding a tool

No Rust required. Drop a YAML file into a category folder under
`manifests/tools/`:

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

Run `aegis tools validate` to lint every manifest in the tree: unknown
placeholders, profiles without a default, missing required values, shell
metacharacters and duplicate ids are reported before anything executes. One
file per tool means the 200th tool needs no Rust code; the handbook section
[`docs/MANIFESTS.md#scaling-to-200300-tools`](docs/MANIFESTS.md#scaling-to-200300-tools)
explains the layout and the review gate.

## Development

```bash
cargo test --workspace        # unit, property, golden and integration tests
cargo clippy --workspace --all-targets
cargo fmt --check
```

The same rules have machine-checked gates behind optional tools:

```bash
make nextest                  # faster parallel run (cargo-nextest)
make deny                     # licences, duplicates, sources (cargo-deny)
make audit                    # known advisories (cargo-audit)
make cov                      # scope/runner >=90%, parsers >=80% (llvm-cov)
make bench                    # PCAP reader benchmark (criterion)
make fuzz-parsers             # cargo +nightly fuzz run parsers
```

`crates/aegis-core/tests/scope_properties.rs` generates CIDRs, IPv6 and
IPv4-mapped forms so the scope invariants hold beyond the named examples;
`crates/aegis-parsers/tests/golden.rs` snapshots normalized parser output;
`fuzz/` keeps the parser and capture readers panic-free on arbitrary bytes.
Slices, checksums, SBOM and keyless signing are wired in
[`.github/workflows/release.yml`](.github/workflows/release.yml), and CI also
enforces the MSRV pinned in `Cargo.toml`.

On Windows either the MSVC toolchain with the Visual Studio C++ workload or a
GNU toolchain with a complete MinGW-w64 (`gcc`, `as`, `dlltool`, `ld`) on
`PATH` is required; see
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#build-environment).

The engine forbids `unsafe` at the workspace level and lints against `unwrap`,
`expect`, `dbg!` and `todo!` in library code, because a scanner that panics on
a malformed scan file is a scanner that loses evidence.

Automated tests need no network: they cover the scope guard, manifest
validation and committed scan fixtures. The local Docker lab and the THM/HTB
checklist live in [`labs/README.md`](labs/README.md).

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — design, crates and invariants
- [`docs/MANIFESTS.md`](docs/MANIFESTS.md) — manifest and workflow reference
- [`docs/DATA-MODEL.md`](docs/DATA-MODEL.md) — data model v2, deduplication and JSON/CSV/SARIF export
- [`docs/QUALITY.md`](docs/QUALITY.md) — property tests, fuzzing, coverage, supply chain and releases
- [`docs/ROADMAP-v1.1.md`](docs/ROADMAP-v1.1.md) — manifest v2, parser tiers and stateful workflows
- [`docs/ACCEPTANCE.md`](docs/ACCEPTANCE.md) — v1.0 acceptance checklist and evidence
- [`docs/AUDIT-v1.0.md`](docs/AUDIT-v1.0.md) — v1.0 handbook audit findings and their answers
- [`SECURITY.md`](SECURITY.md) — authorized use and disclosure

## License

MIT — see [LICENSE](LICENSE). AegisForge is a portfolio project; it is not a
replacement for professional judgment, rules of engagement or legal advice.

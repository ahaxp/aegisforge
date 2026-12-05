# Manifest reference

A manifest is a reviewed YAML file below `manifests/tools/`. It names a
binary, one or more named argument templates ("profiles") and the
placeholders the operator may fill. It cannot execute code, spawn a shell or
reference another manifest.

One tool is one file, and category directories keep a large catalog
navigable:

```text
manifests/tools/
├── 01_recon_osint/subfinder.yaml
├── 02_network_discovery/nmap.yaml
├── 03_web_assessment/ffuf.yaml
├── 04_traffic_wireshark/tshark.yaml
├── 05_dns_infrastructure/dig.yaml
├── 06_tls_cryptography/testssl.yaml
├── 07_cloud_containers/trivy.yaml
├── 08_forensics/exiftool.yaml
├── 09_binary_reverse/radare2.yaml
└── 10_directory_ad/ldapsearch.yaml
```

The ten directories are the ten domains of the architecture handbook, and
the catalog ships at the size that handbook plans for:

| Directory | Domain | Tools | Examples |
| --- | --- | --- | --- |
| `01_recon_osint` | Recon & OSINT | 35 | subfinder, amass, gau, shodan, trufflehog |
| `02_network_discovery` | Network discovery | 25 | nmap, masscan, rustscan, zmap, snmpwalk |
| `03_web_assessment` | Web assessment | 45 | httpx, ffuf, nuclei, sqlmap, Wapiti |
| `04_traffic_wireshark` | Traffic & Wireshark | 25 | tshark, tcpdump, Zeek, Suricata, YAF |
| `05_dns_infrastructure` | DNS & infrastructure | 20 | dig, dnsrecon, dnstracer, dnstwist, subjack |
| `06_tls_cryptography` | TLS & cryptography | 20 | testssl, SSLyze, sslscan, hashid, ssh-audit |
| `07_cloud_containers` | Cloud & containers | 30 | Trivy, Grype, Syft, kube-hunter, tfsec |
| `08_forensics` | Digital forensics | 25 | Volatility 3, binwalk, Sleuth Kit, plaso |
| `09_binary_reverse` | Binary & reverse engineering | 25 | radare2, Rizin, capa, checksec, ROPgadget |
| `10_directory_ad` | Directory & AD audit | 25 | enum4linux-ng, ldapsearch, Kerbrute, NetExec |

`aegis tools validate` prints the same grouping, so the catalog in the tree
and the catalog in this table stay one list.

The loader walks the tree recursively (up to four levels), so the directory
names are a filing convention, not code. A new category is a new folder.

## Tool manifest

```yaml
id: nmap
binary: nmap
category: network-discovery
phase: 1
name:
  en: "Nmap — network mapper and service auditor"
  pl: "Nmap — skaner sieci i audytor usług"
description:
  en: Discovers live hosts, open ports and service versions; writes nmap XML.
  pl: Wykrywa aktywne hosty, otwarte porty i wersje usług; zapisuje XML nmap.
install: { apt: nmap, brew: nmap, pacman: nmap }
risk_level: medium
requires_scope: true
target_binding: pinned
default_profile: top1000
profiles:
  top1000:
    description:
      en: TCP connect scan of the top 1000 ports with service detection.
      pl: Skan TCP 1000 najpopularniejszych portów z detekcją usług.
    args: ["-sT", "-sV", "--top-ports", "1000", "-Pn", "-oX", "{output}", "{target}"]
  full_tcp:
    description:
      en: Full 65535-port TCP scan with service detection; slow by design.
      pl: Pełny skan TCP 65535 portów z detekcją usług; wolny z założenia.
    args: ["-sT", "-sV", "-p-", "-Pn", "-oX", "{output}", "{target}"]
    timeout_secs: 3600
placeholders:
  target: { kind: scope_target, required: true }
  output: { kind: output_path, required: true }
output:
  format: nmap-xml
timeout_secs: 900
tags: [tcp, udp, ports, services]
references:
  - https://nmap.org/book/man.html
```

| Field | Required | Rules |
| --- | --- | --- |
| `id` | yes | lowercase kebab-case, unique in the registry |
| `binary` | yes | bare executable name (letters, digits, `-`, `_`, `.`, `+`); no paths |
| `category` | yes | grouping label, non-empty |
| `phase` | yes | 1–5 (1 recon, 2 enumeration, 3 assessment, …) |
| `name.en` / `.pl` | yes | short display name, both languages |
| `description.en` / `.pl` | yes | both non-empty; used by `tools list` and the TUI |
| `profiles` | yes | one or more named argument templates |
| `default_profile` | several profiles | must name one of `profiles` |
| `placeholders` | no | map of `name → { kind, required }` |
| `output.format` | no | `nmap-xml`, `httpx-jsonl`, `nuclei-jsonl`, `ffuf-json`, `text` |
| `version_arg` | no | flag for `doctor`, default `--version` |
| `install` | no | `apt` / `brew` / `pacman` hints shown when the binary is missing |
| `risk_level` | no | `info`, `low`, `medium` (default) or `high`; medium/high need `--confirm` |
| `requires_scope` | no | default `true`; a tool without a `scope_target` must set `false` |
| `target_binding` | no | `pinned` (default) substitutes a verified address; `resolve` keeps the host name and appends `resolve_args` |
| `resolve_args` | with `resolve` | host → address arguments, for example `["--resolve", "{target_host}:{target_port}:{target_ip}"]`; must use `{target_ip}` |
| `follow_redirects` | no | default `false`; redirect-following flags are rejected unless this is `true` |
| `no_redirect_args` | no | flags appended when redirects are off, for example `["--max-redirs", "0"]` |
| `rate_limit` | no | `{ requests_per_second, max_concurrency }` for this tool |
| `rate_args` | with `rate_limit` | arguments that pass `{rate}` to the tool, for example `["-rate-limit", "{rate}"]` |
| `privileges` | no | declared capabilities: `net_raw`, `net_admin` or `root`; `doctor` probes what this process holds |
| `timeout_secs` | no | 1–86400, default 600; a profile can override it, and `max_runtime_secs` caps it |
| `tags` | no | free-form labels for filtering and review |
| `references` | no | advisory links copied into findings where relevant |
| `requires` | no | extra binaries the tool needs, shown by `doctor` |

## Profiles

A profile is an argument template plus its own bilingual description. It is
how one binary covers several techniques without duplicating the tool entry:

```bash
aegis run nmap --profile safe_discovery --target 192.0.2.10 --dry-run
aegis run nuclei --profile cves --target https://lab.example --dry-run
aegis run tshark --pcap data/captures/engagement.pcap --dry-run
aegis tools show nmap        # every profile, rendered as YAML
```

- `aegis run <id>` uses `default_profile`. A tool with several profiles and no
  `default_profile` fails `tools validate`; nothing is guessed.
- `aegis tools list` prints `top1000* +3` — the default profile and how many
  others exist. `tools show` prints the full set.
- `timeout_secs` inside a profile overrides the tool-level timeout.
- Required placeholders must appear in **every** profile, so a profile can
  never render a command with a hole in it.
- Workflow steps select a profile with `profile:`.

## Target binding and redirects

The guard resolves a domain once and hands the runner an `AuthorizedTarget`
with every verified address. The manifest chooses how that target reaches the
tool:

```yaml
# Default: the tool sees an address, so it cannot perform a second lookup.
target_binding: pinned

# TLS/SNI needs the host name; map it to the verified address explicitly.
target_binding: resolve
resolve_args: ["--resolve", "{target_host}:{target_port}:{target_ip}"]
```

- `pinned` is correct for most scanners. It substitutes the verified address
  for `{target}` (and keeps the original host available to the engine).
- `resolve` keeps the host name in `{target}` and appends `resolve_args` after
  the profile arguments. `{target_ip}`, `{target_host}`, `{target_hostport}`,
  `{target_port}`, `{target_url}` and `{target_rule}` are reserved placeholders
  filled from the authorized target; `resolve_args` must use `{target_ip}` at
  least once, otherwise the tool would resolve independently.
- Redirects are off by default. No argument template — a profile, `resolve_args`,
  `rate_args` or `no_redirect_args` — may contain `--location`,
  `-fr`, `--follow-redirects` or `-follow-redirects` unless the manifest sets
  `follow_redirects: true`. Short flags such as `-L`, `-r` and `-l` are
  deliberately not classified as redirect flags because tools use them for
  unrelated purposes. `no_redirect_args` is appended to disable redirects
  explicitly when the tool has such a switch.

## Rate limits

`aegis.toml` has workspace defaults (`max_concurrency`, `requests_per_second`
and `max_runtime_secs`); a manifest can tighten them per tool:

```yaml
rate_limit:
  requests_per_second: 5
  max_concurrency: 2
rate_args: ["-rate-limit", "{rate}"]
```

The limiter controls process starts, not individual HTTP requests inside a
tool. `rate_args` is how a manifest forwards the configured value to a tool
that has its own request budget; `{rate}` is available only when
`rate_limit.requests_per_second` is set.

## Risk and privileges

`risk_level` is shown by `tools list` and gates real runs:

| Level | Typical use | Real run |
| --- | --- | --- |
| `info` | local parsing, formatting | allowed |
| `low` | passive or read-only lookup | allowed |
| `medium` | normal active scanning | needs `--confirm` |
| `high` | intrusive, privileged or disruptive | needs `--confirm`; `--lab-safe` refuses it |

A dry run renders and records the plan without the confirmation gate;
`--lab-safe` also lets a dry run through because no process is created.

`privileges` makes an elevated requirement explicit instead of hiding it in a
description:

```yaml
privileges: [net_raw]
```

`net_raw` is `CAP_NET_RAW` (SYN scans, ARP, captures), `net_admin` is
`CAP_NET_ADMIN` and `root` is an effective UID of zero. On Linux `aegis doctor`
reads `CapEff` from `/proc/self/status` and reports granted, denied or unknown;
file capabilities and setuid binaries are invisible to that process-level
probe, so the result is advisory. The engine never elevates a child.

## Placeholders

| Kind | Intended value | Extra validation |
| --- | --- | --- |
| `scope_target` | a checked target | cannot start with `-`; no whitespace or shell metacharacters |
| `ip` | one IPv4 or IPv6 address | parsed as `IpAddr`; a host name is refused |
| `cidr` | a network in CIDR notation | parsed as an IP network; prefix required |
| `domain` | a domain name without a scheme | normalized; no scheme, path, port or whitespace |
| `url` | an absolute URL | scheme and host required; embedded credentials refused |
| `path` | a filesystem path | cannot start with `-`; no control characters |
| `int` | a signed decimal integer | parsed as an integer; no units or decimals |
| `output_path` | file inside `data/runs/<run>/` | engine-owned: the operator never supplies it, and the file name is fixed per dialect |
| `wordlist` | path to a wordlist | resolved to an absolute native path |
| `input_pcap` | local `.pcap`/`.pcapng` file | must exist; resolved absolute; cannot start with `-` |
| `value` | any operator literal | no control characters; ≤ 4096 bytes |

Typed placeholders fail before rendering when the value has the wrong shape.
For example, `kind: ip` rejects `example.com`, `kind: cidr` rejects `10.0.0.1`
without a prefix, and `kind: url` rejects `http://user:secret@example.com/`
so a credential cannot reach `command_argv`.

Literal argument templates are scanned as well: a profile, `resolve_args`,
`no_redirect_args` or `rate_args` entry that matches a known token shape
(GitHub, Slack, OpenAI, AWS, JWT), an `Authorization`/`Cookie` header or a
`token=`/`password=` assignment is refused at manifest load. Workflow step
inputs are checked the same way when the workflow is validated. There is no
secret placeholder by design; tools read credentials from their own
environment or config file.

Rendering rules:

- `{name}` is replaced with the value for `name`; `{name}:443` works.
- Typed placeholders parse their value before substitution; a mismatch (for
  example `kind: ip` with a domain) is refused before the process exists.
- A placeholder used in `args` must be declared, and a declared placeholder
  must be used by at least one profile.
- Required values must be supplied. Missing values are reported by name.
- Templates with `$`, backticks, `|`, `&`, `;`, `>` or `<` are rejected when
  the registry loads, before any process exists.
- If a manifest declares an `output` file but no `output` placeholder, the
  parser reads stdout instead (useful for `dig`, `whois`, `sqlmap`).

## Output formats

| Format | Producer | Normalized into |
| --- | --- | --- |
| `nmap-xml` | `nmap -oX`, `masscan -oX` | assets (IP/domain), open services |
| `httpx-jsonl` | `httpx -json` | URL/domain assets, info findings per endpoint |
| `nuclei-jsonl` | `nuclei -jsonl` | findings with severity, references, evidence |
| `ffuf-json` | `ffuf -of json` | URL assets, info findings per hit |
| `tshark-json` | `tshark -T ek` | IP/domain/URL assets, TCP/UDP services |
| `text` | anything | artifact only; no findings |

Three parser tiers keep 300 manifests from meaning 300 Rust parsers:

1. **Native normalizer** — one per structured dialect (`nmap-xml`,
   `httpx-jsonl`, `nuclei-jsonl`, `ffuf-json`, `tshark-json`). Every tool
   that emits that dialect shares it, so `nmap` and `masscan` both declare
   `nmap-xml` and neither needs its own parser.
2. **Artifact-only** — `format: text` keeps the raw output as a hashed
   artifact and stores no findings, which is the right tier for a tool whose
   output has no stable schema yet.
3. **No `output` block** — the engine captures stdout as the artifact and
   parses nothing. Use it for a tool without a parser rather than inventing
   a dialect.

`aegis tools validate` rejects an unknown dialect and the exhaustive match
in `crates/aegis-core/tests/manifests.rs` keeps every declared name stable,
so a new parser is a deliberate change, not a side effect of a new manifest.

## Workflow manifest

Workflows live in `manifests/workflows/` and are a DAG of tool steps:

```yaml
name: web-recon
description:
  en: Subdomain discovery, resolution, HTTP probing and content discovery.
  pl: Odkrywanie subdomen, resolucja, sondowanie HTTP i odkrywanie zasobów.
steps:
  - id: subdomains
    tool: subfinder
  - id: probe
    tool: httpx
    needs: [subdomains]
  - id: content
    tool: ffuf
    needs: [probe]
    inputs:
      wordlist: /usr/share/wordlists/common.txt
  - id: cves
    tool: nuclei
    profile: cves
    needs: [probe]
```

- `steps[].id` must be unique; `needs` must reference existing steps.
- `tool` must exist in the registry; `profile` must exist on that tool.
- `inputs` keys must be declared placeholders of that tool.
- Cycles are rejected by validation, not discovered at run time.
- Execution order is a stable topological sort; ties keep declaration order.
- The engine supplies `target` and `output` for every step. `--wordlist`
  supplies `{wordlist}`, `aegis run --pcap` supplies `{input_pcap}`; step
  `inputs` can supply additional literals.
- A denial stops the workflow (`exit 3`). A failure stops the workflow unless
  `--keep-going` is passed (`exit 4`). `Ctrl+C` kills the running child,
  records that step as `interrupted` and exits `130`.
- `aegis workflow run <name> --resume` picks the newest unfinished run of that
  workflow, reuses its target and skips the steps recorded as `succeeded`;
  progress lives in `data/runs/workflow-*/workflow.json`.
- `aegis workflow run <name> --from-store` runs the workflow once per
  in-scope HTTP endpoint already in the store. The endpoints are recomputed at
  the start of every wave, so a later step sees the hosts an earlier step
  discovered.
- `--parallel` runs independent steps of the same wave concurrently; a step
  only starts after every step listed in its `needs`.

The catalog ships five pipelines: `network-triage` (TCP/UDP inventory),
`quick-web-check` (probe, server checks, CVE templates), `web-recon`
(subdomains to content discovery), `tls-audit` (chain, ciphers, configuration)
and `osint-lookup` (registration and certificate transparency).

## Scaling to 200–300 tools

The point of this schema is that the 200th tool costs one YAML file and no
Rust code. There is no `run_nmap()`, `run_ffuf()` or match arm per tool:

1. **One file per tool, one entry per technique.** Adding a profile to
   `nmap.yaml` is cheaper than a second manifest that repeats the binary and
   category.
2. **Category folders instead of a flat directory.** `manifests/tools/` is walked
   recursively, so `11_wireless/` is a new directory, not a code change.
3. **Everything is data.** Binary, flags, timeout, risk, install hints, parser
   and bilingual text live in YAML; the registry validates the whole tree in
   one pass (`aegis tools validate` prints how long it took).
4. **Availability is discovered, not hard-coded.** `aegis doctor` resolves each
   binary through `PATH`, probes it with the declared `version_arg` and, when it
   is missing, prints the manifest's package-manager hint as a paste-ready
   command (`[MISS] zeek : Brak w PATH -> zainstaluj: sudo apt install zeek`).
   Manifests without an `install` block say so instead of guessing.
   `aegis tools list --installed` filters the catalog to what this host can
   actually run.
5. **Risk is visible.** `risk_level` is shown by `tools list` so a review can
   sort the catalog by blast radius instead of guessing; medium/high profiles
   need `--confirm`.
6. **One review gate for every entry.** `aegis tools validate` plus a dry run
   is the same gate for tool one and tool three hundred. `aegis doctor` also
   reports declared privileges and the rate limits in force.

The repository ships the handbook's ten-domain catalog — 275 tools and 310
profiles — and `aegis tools validate` is the gate for every one of them. A
manifest with the wrong flag produces broken evidence, which is worse than a
missing manifest, so a profile written for a binary that is not installed on
the authoring host carries the same review rule as a new workflow step:
`aegis run <id> --profile <name> --target <lab target> --dry-run` prints the
exact argv before it is used for evidence, and `aegis doctor` names the
binaries this host is missing. The loader is exercised against a generated
300-manifest tree in `crates/aegis-core/src/registry.rs`, so the scaling
claim is tested, not assumed.

### Review checklist for a new manifest

1. Does the binary exist in `PATH` (`aegis doctor`)?
2. Do the flags match the installed version's help output?
3. Is the timeout realistic for the target size (per profile if needed)?
4. Does the tool write to `{output}` when one is declared?
5. Is the declared `output.format` the dialect the tool actually writes?
6. Would the tool need credentials or elevated privileges? Declare
   `privileges`, set a realistic `risk_level`, and never put a secret in
   `args`, `resolve_args`, `rate_args` or `no_redirect_args`.
7. Is the technique within the signed scope and rules of engagement?

### Authoring tips

- Prefer explicit, non-interactive flags (`-batch`, `-silent`, `-no-banner`).
- Keep `args` static; put every variable behind a typed placeholder.
- Do not encode shell redirection; if a tool only prints to stdout, omit the
  `output` placeholder and let the engine capture stdout.
- Reuse a profile name for the same technique across tools (`enum`, `scan`,
  `audit`) so `aegis run` feels predictable.
- Use `aegis run <id> --profile <name> --target <lab target> --dry-run` to
  inspect the exact argv before running anything.

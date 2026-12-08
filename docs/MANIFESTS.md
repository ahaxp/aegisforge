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
| `schema_version` | no | `1` (default) or `2`; `params`, `fixtures` and a declarative `parser` need `2` |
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
| `params` | no | typed workflow interface: `type`, `source`, `scope`, `required` (v2) |
| `fixtures` | no | parser fixtures relative to the manifest directory; the catalog test requires them (v2) |

## Schema v2: typed params and parsers

A v2 manifest can describe *what a step reads and writes*, not only how the
binary is spelled. The v1 shape is unchanged and still loads; the version
field only becomes mandatory when a v2 feature is used.

```yaml
schema_version: 2
params:
  targets:
    type: url_list
    source: "services[where=http|https]"
  output:
    type: path
    scope: run_dir
    required: true
```

- `type` is `url_list`, `domain_list`, `ip_list`, `path`, `string` or `int`.
- `source` names the store query that produces the value:
  `services[where=http|https]`, `services[where=ssh;port=22]`,
  `assets[kind=url]`, `hosts`, `findings[severity>=high]` or `target`.
  A source that cannot produce the declared type fails validation.
- `scope` applies to `path` only: `run_dir`, `engagement_dir`, `workspace`
  or `any`.
- Quote a source expression in YAML (`"services[where=http|https]"`); an
  unquoted one opens a nested flow sequence.

A param with a `source` is a value, not a promise: the engine resolves it when
the step runs, authorizes every record exactly like a `consumes` entry, and
fills it into the placeholder **of the same name**. A `targets_file`
placeholder receives the whole page, one value per line; every other
placeholder takes exactly one value, and a longer page is refused with the
param name instead of being truncated. A value supplied as a step `input` wins
over the resolved one, and a param without a matching placeholder only
documents the workflow interface (`consumes` decides what the step reads).

```yaml
params:
  targets:
    type: url_list
    source: "services[where=http|https]"
placeholders:
  targets: { kind: targets_file, required: true }   # written to <run>/targets.txt
profiles:
  list:
    description: { en: Read the page from a file., pl: Czyta stronę z pliku. }
    args: ["-l", "{targets}"]
```

A param whose name matches a placeholder must fit that slot: a list can only
fill a file (`targets_file`) or a single-value slot of the same shape, and a
mismatch fails `tools validate` instead of the run. A `scope_target` slot is
engine-owned and cannot be filled by a param or a step `input`: only a target
the scope guard authorized may fill it, so the tool always receives the
verified address instead of a name it would resolve again.

Every profile can override the tool defaults, which is how one manifest
carries a gentle default and a slower, riskier technique:

| Profile field | Effect |
| --- | --- |
| `risk_level` | what the risk gate asks about; replaces the tool value |
| `requires_scope` | whether this profile needs a scope-checked target |
| `timeout_s` | timeout for this profile (alias of `timeout_secs`) |
| `rate_limit: { rps, concurrency }` | start rate and concurrency for this profile |
| `privileges` | extra capabilities, merged with the tool's declarations |
| `parser` | declarative (tier A) or external (tier C) output mapping |
| `host_header_args` | arguments that restore a virtual host's `Host` header for a pinned name, for example `["-H", "Host: {target_hostport}"]` |

`aegis tools schema` prints the JSON Schema generated from the Rust types
(`schemars`). Editors and assistants can use `docs/manifest.schema.json` for
autocompletion, so a typo in a field name is caught while writing YAML.

### Fixtures

A declarative parser is only real if it parses something. Every v2 manifest
with a tier A parser declares at least one fixture:

```yaml
fixtures: ["testdata/httpx/basic.jsonl"]
```

The path is relative to the manifest and may not leave that directory. The
loader refuses a missing fixture and `crates/aegis-parsers/tests/catalog.rs`
runs the real parser over it, which turns a renamed field into a failing
test.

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

# A passive tool whose own query is the name:
# no address is needed, so nothing is pinned.
target_binding: name
```

- `pinned` is correct for most scanners. It substitutes the verified address
  for `{target}` (and keeps the original host available to the engine). A
  target without a verified address is refused, not silently downgraded.
- `name` keeps the host name and pins nothing: `subfinder -d domain` and
  `dnsx -d domain` ask the name itself, so there is no second lookup to
  prevent and an offline lab (`verify_dns: false`) can still run them. Use it
  for passive enumeration only — a scanner that connects to the host must keep
  `pinned` or `resolve`.
- `resolve` keeps the host name in `{target}` and appends `resolve_args` after
  the profile arguments. `{target_ip}`, `{target_host}`, `{target_hostport}`,
  `{target_port}`, `{target_url}` and `{target_rule}` are reserved placeholders
  filled from the authorized target; `resolve_args` must use `{target_ip}` at
  least once, otherwise the tool would resolve independently.
- A pinned name reaches the tool as an address, so an HTTP scanner would send
  that address as `Host` and miss a virtual host. A profile can append
  `host_header_args` for that case, for example
  `["-H", "Host: {target_hostport}"]`. They may use only `{target_host}` and
  `{target_hostport}`, and the engine appends them only when the authorized
  target carries a name; the connection target stays pinned. TLS SNI is still
  the pinned address, so a host that needs SNI should use `resolve`.
- Redirects are off by default. No argument template — a profile, `resolve_args`,
  `rate_args` or `no_redirect_args` — may contain `--location`,
  `-fr`, `--follow-redirects` or `-follow-redirects` unless the manifest sets
  `follow_redirects: true`. Short flags such as `-L`, `-r` and `-l` are
  deliberately not classified as redirect flags because tools use them for
  unrelated purposes. `no_redirect_args` is appended to disable redirects
  explicitly when the tool has such a switch: `nuclei` follows redirects unless
  it is passed `-dr`, so its manifest carries `no_redirect_args: ["-dr"]` and a
  catalog test keeps that line in place. `httpx` and `ffuf` need no entry, they
  follow only when asked. Whatever a tool still reports, the store re-checks
  every asset and service against the scope rules before recording it.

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
| `targets_file` | file holding the authorized target | engine-owned: written as `targets.txt` in the run directory; satisfies `requires_scope` for a list-style profile |
| `wordlist` | path to a wordlist | resolved to an absolute native path |
| `input_pcap` | local `.pcap`/`.pcapng` file | must exist; resolved absolute; cannot start with `-` |
| `value` | any operator literal | no control characters; ≤ 4096 bytes |

Arguments are templates: `{name}` is replaced from the declared placeholders.
The doubled spelling `{{name}}` means the same slot and is accepted so
published examples that use it keep working.

### The bulk pattern: `target` and `targets`

A tool that can scan one endpoint or a whole page declares exactly one shape.
`httpx` (`probe`, `headers`, `probe_list`) and `nuclei` (`scan`, `cves`,
`scan_list`) are the reference pair:

```yaml
params:
  targets:
    type: url_list
    source: "services[where=http|https]"
  output:
    type: path
    scope: run_dir
    required: true
profiles:
  probe:
    args: ["-u", "{target}", "-silent", "-o", "{output}"]        # one endpoint
  probe_list:
    args: ["-l", "{{targets}}", "-silent", "-o", "{output}"]     # the whole page
placeholders:
  target: { kind: scope_target, required: false }
  targets: { kind: targets_file }
  output: { kind: output_path, required: true }
```

- `target` stays a `scope_target` but is **not** required: a required
  placeholder has to appear in every profile, and the page profile has no
  `{target}`. `requires_scope` still holds, because `targets_file` carries the
  scope obligation; every run that renders `{target}` reaches it through the
  engine, which authorizes the target first.
- `targets` is the page: `kind: targets_file` and never required, plus a list
  param of the same name with a `source`. The param is what tells the engine
  the tool expects many targets instead of one.
- A profile uses either `{target}` or `{{targets}}`, never both. The catalog
  test `every_bulk_profile_follows_the_page_pattern` enforces all of this for
  any manifest that declares a `targets_file` slot, so a third bulk tool
  cannot invent a different vocabulary.

A profile with `{target}` runs once per target. The page profile receives one
file instead: the engine writes the authorized targets to `targets.txt` in the
run directory before the process starts and substitutes that path, so the
argument never carries a raw string the tool would parse itself. The file holds
one line per process, and a step that both `consumes` records and selects a
page profile runs **once over the whole page** — one line per consumed record,
one process. Without a file slot the step keeps running once per record, each
with its own file. `web-recon` uses `httpx`'s `probe_list` for its `probe`
step; `nuclei`'s `scan_list` shows the same shape for a tier B parser, where
the profile only swaps `-u {target}` for `-l {{targets}}`.

To review a bulk step without owning the scanner, `aegis seed --target
<address|domain>` writes the rows a first pass would have found — an address
with 8080/8443/22, or a domain with its `www`/`api` siblings and 80/443 — and
`aegis seed --dry-run` prints them first. Every seeded value passes the scope
guard, so the store never holds a row the next step would have to deny.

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

| Tier | What | Examples | Share |
| --- | --- | --- | --- |
| A — generic | declarative YAML mapping: `jsonl`, `json`, `csv`, `regex_lines`, `xml_xpath`; no Rust | httpx, subfinder, dnsx, naabu, ffuf, gobuster, whatweb | ~70–80% |
| B — dedicated | a Rust normalizer for a complex or critical format, with golden-file tests | nmap XML, nuclei, tshark, Zeek, Trivy, testssl | ~15–20% |
| C — external | the declared command receives the raw output as JSON on stdin and returns normalized JSON on stdout | experimental, community parsers | ~5% |

**Tier A** is declared per profile and applied in process:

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

- `emits` is `service_http`, `service`, `asset`, `host` or `finding`; the
  allowed `map` keys are defined once, in `EmitKind::fields()`.
- `jsonl` and `json` use `$.field`, `$.nested.field` and `$.items[0].name`;
  `csv` maps header column names; `regex_lines` takes a `pattern` entry with
  named groups; `xml_xpath` takes a `record` entry plus relative paths such
  as `address/@addr` and `hostnames/hostname/text()`.
- A `json` mapping may also take a `record` entry naming the repeated array,
  such as `record: "$.results"` for a dirsearch report or
  `record: "$.vulnerabilities"` for a nikto host. The path is resolved against
  every top-level document, so a report that is an array of hosts works too.
  Without `record`, the document itself is the record.
- `$.answers[*]` expands an array into one record per element, which is how
  dnsx records every A answer as its own IP asset. A plain `$.answers` joins
  the array with `, `, so an httpx `tech` list stays evidence on one endpoint
  instead of becoming three endpoints. Expansion is limited to `jsonl` and
  `json`.
- A value that starts with `/` is joined to the target the parser was given
  before it is classified. A path-only tool such as `gobuster` therefore records
  `https://app.example.com/admin`, not a bare `/admin`; a target path and scheme
  are preserved.
- A manifest with a tier A parser declares `fixtures`; the loader refuses a
  missing file and `crates/aegis-parsers/tests/catalog.rs` runs the parser
  over it.

**Tier B** stays what v1.0 shipped: one normalizer per structured dialect
(`nmap-xml`, `httpx-jsonl`, `nuclei-jsonl`, `ffuf-json`, `tshark-json`).
Every tool that emits a shared dialect reuses it, so `nmap` and `masscan`
both declare `nmap-xml` and neither needs its own parser.

**Tier C** runs a separate process. It gets
`{"tool", "target", "format", "content"}` on stdin and returns
`{"assets": [], "services": [], "findings": []}` on stdout. The process goes
through the same shell-free runner as a scanner, with a timeout and a
process-tree kill, so a stuck normalizer cannot outlive the run. Its command
must be a bare binary name and must pass `allow_binaries`, so a reviewed tool
manifest cannot smuggle an unreviewed normalizer past the config. It also
runs inside the configured sandbox and waits for a limiter slot, and the
scanner's own slot is released before parsing starts, so a normalizer never
deadlocks against a `max_concurrency` of one.

`format: text` and a manifest without any parser remain valid: the raw
output is kept as a hashed artifact and nothing is normalized.

Parsers bound what they emit: one invocation may produce at most 100 000
records and one field at most 4 096 characters. A compact JSON document can
otherwise expand a capped 64 MiB stdout into millions of records; the field
cap keeps a pasted certificate or blob readable, and a record count over the
limit is reported as a parse failure instead of a partial success.

`aegis tools validate` rejects an unknown dialect or mapping field, and the
exhaustive match in `crates/aegis-core/tests/manifests.rs` keeps every
declared name stable, so a new parser is a deliberate change.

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
  `inputs` can supply additional literals. A `scope_target` slot other than
  `target` is engine-owned too: only a target the scope guard authorized can
  fill it, so `inputs` cannot name a host the guard never saw.
- A denial stops the workflow (`exit 3`). A failure stops the workflow unless
  `--keep-going` is passed (`exit 4`). `Ctrl+C` kills the running child,
  records that step as `interrupted` and exits `130`.
- `schema_version: 2` adds two optional declarations per step:
  `consumes` (the store query the step reads, for example
  `["services[where=http|https]"]`) and `produces` (the records it writes,
  for example `[service_http]`). They are validated, so a step cannot claim
  a record type the engine does not know.
- `consumes` also decides the targets: such a step runs once per matching
  in-scope record (`services[...]` become `http(s)://host:port`, `assets[kind=…]`
  and `hosts` become the stored value), and `--target` is no longer needed for
  it. A stored row that fell out of scope is denied and audited, never handed
  to a tool. When the profile reads a page from a `targets_file` placeholder
  and the tool declares a list param, the step instead runs once over the whole
  page. With nothing stored yet a real run stops with a message naming the
  step; `--dry-run` plans against `--target` and says so.
- Every transition (`pending`, `running`, `succeeded`, `failed`, `skipped`,
  `blocked`, `interrupted`) is written to the `workflow_runs` and `step_runs`
  tables before the next step starts. `workflow.json` in the evidence
directory mirrors the same state for a human reading the run folder.
- `aegis workflow status [<run_id>]` prints the persisted runs, the state of
every step and its attempt count; `--json` prints the records unchanged.
- `aegis workflow resume <run_id>` continues exactly that run, reusing its
  directory, target and wordlist, and skipping the steps recorded as
  `succeeded`. `aegis workflow run <name> --resume` keeps working for the
  newest unfinished run.
- `aegis workflow retry <run_id>` resets failed, blocked and interrupted
  steps and resumes; `--step <id>` retries one step. Nothing failed means
  nothing is invented.
- `aegis seed --target <address|domain>` writes a small lab surface (an
  address with 8080/8443/22, or a domain with its `www`/`api` siblings) so a
  workflow can be planned against real rows without running a scanner first;
  `--dry-run` prints them, and every value passes the scope guard. A domain
  seed writes no services: a pinned scanner cannot connect to a name in an
  engagement without DNS, so seed an address when you need endpoints. The audit trail records one `store.seed` entry. `aegis seed --clear`
  removes exactly what a seed wrote — assets whose `source_tool` is
  `aegis-seed`, services with the `seed-svc-` id prefix, and hosts that no
  scan ever named — so a lab surface cannot leak into a real engagement.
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

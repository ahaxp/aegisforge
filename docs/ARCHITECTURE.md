# AegisForge architecture

AegisForge is a single binary that runs authorized security tooling from
declarative YAML manifests. This document explains how the pieces fit, which
invariants the engine relies on, and why a few implementation choices differ
from the original v1.0 design notes.

## Goals and non-goals

**Goals**

- Make an engagement reproducible: scope file in, evidence and report out.
- Keep the dangerous part small: one scope guard, one process runner.
- Make tool definitions reviewable data, not code.
- Keep crates small enough that a human or an assistant can work on one
  without loading the whole workspace into context.

**Non-goals**

- A replacement for project management, reporting suites or a SIEM.
- Exploitation automation. The catalog stops at assessment and discovery.
- Hiding what happens. Every process launch is audited, every argument vector
  is validated and every artifact is hashed.

## Workspace

| Crate | Responsibility |
| --- | --- |
| `aegis-core` | Scope guard, shell-free runner, manifest schema v2/registry, typed parameters and JSON Schema, workflow DAG and run records, PL/EN catalog, audit log, configuration, domain model, SHA-256 helpers |
| `aegis-db` | Embedded transactional store: schema version, repository API, deduplication, engagement statistics |
| `aegis-pcap` | Native PCAP/PCAPNG reader: packet and byte counts, transport mix, top talkers, DNS questions and cleartext HTTP requests |
| `aegis-parsers` | Three parser tiers: declarative mappings (`jsonl`, `json`, `csv`, `regex_lines`, `xml_xpath`), dedicated normalizers for Nmap XML, httpx/nuclei/ffuf JSON and tshark `-T ek`, and an out-of-process tier |
| `aegis-report` | Bilingual (PL/EN/PL-EN) Markdown and HTML engagement reports rendered from a store snapshot |
| `aegis-cli` | `aegis` binary: clap command surface, command implementations, ratatui dashboard |

Dependencies point one way: `aegis-cli` → (`aegis-core`, `aegis-db`,
`aegis-parsers`, `aegis-pcap`, `aegis-report`), `aegis-parsers` →
(`aegis-core`, `aegis-pcap`), `aegis-report` → (`aegis-core`, `aegis-db`) and
`aegis-db` → `aegis-core`. No crate in the workspace depends on the CLI.

## Safety model

1. **Deny by default.** `ScopeGuard::authorize` returns an `AuthorizedTarget`
   only for an exact IP match, an address inside an authorized CIDR, a fully
   contained network, an exact domain, or a subdomain of a `*.` wildcard rule.
   An expired engagement denies everything, and so does an empty or unmatched
   file (exit code 3 before any child process is spawned). Malformed input is
   denied, never guessed. Domain rules are compiled at load time, so an
   IP-shaped entry is an error instead of a rule that could never match.
   IPv4-mapped IPv6 addresses (`::ffff:10.0.0.5`), mapped `/96`-or-longer
   networks and resolver answers are canonicalized to IPv4 before matching, so
   a mapped form cannot bypass a deny rule written as `10.0.0.5`. `ScopeGuard::check` remains as a
   compatibility wrapper that only returns the decision; only `authorize` can
   construct the owned, pinned target the runner receives.
2. **Deny beats allow.** `deny_cidrs`, `deny_ips` and `deny_domains` are
   checked first, both for the target and for every address an allowed name
   resolves to, so a wide allow cannot re-open the VPN gateway inside it. A
   network target is denied when any deny network or denied address touches it,
   not only when a deny rule covers the whole range: authorizing `10.0.0.0/24`
   must not sweep the denied `10.0.0.64/26` slice just because the target is
   wider.
3. **DNS is resolved exactly once.** An allowed domain is resolved through the
   system resolver (`verify_dns`, on by default). Every A/AAAA answer must be
   inside an authorized CIDR/IP and outside every deny rule; the answers are
   deduplicated, sorted and stored in the `AuthorizedTarget`. The default
   `target_binding: pinned` substitutes a verified address, so the tool cannot
   perform a second lookup and race the guard. `target_binding: resolve` keeps
   the host name for TLS/SNI and appends the manifest's `resolve_args` host →
   address mapping. A pinned profile may append `host_header_args` to keep a
   virtual host's `Host` header; those arguments may use only `{target_host}`
   and `{target_hostport}`. A pre-existing bug that accepted a name when only one of
   several answers was in scope is fixed: every answer must pass.
4. **No shell and a strict target grammar.** `runner::run` calls
   `Command::new(program).args(&args)` with an owned `Vec<String>`. There is no
   `sh -c`, no string concatenation and no redirection. Manifest arguments
   containing `$`, backticks, `|`, `&`, `;`, `>` or `<` are rejected at load
   time. Targets are limited to a conservative character set and may not start
   with `-`, so a value cannot turn into an option.
5. **Typed placeholders.** `scope_target`, `ip`, `cidr`, `domain`, `url`,
   `path`, `int`, `wordlist` and `input_pcap` values are parsed and validated
   before rendering. A mismatch is refused before a process exists; values are
   capped at 4096 bytes and checked for control characters. URL credentials are
   rejected in URL placeholders, and path placeholders cannot start with `-`.
6. **Redirects are off by default.** Following an HTTP redirect can leave the
   authorized scope after the guard has passed. A manifest must opt in with
   `follow_redirects: true`; otherwise known redirect flags are refused at load
   time and `no_redirect_args` can be appended to tell the tool explicitly.
   Even then a tool can report a host it reached through a link, a certificate
   or a crawl, so every asset and service a parser produces is reviewed by the
   guard once more before it is recorded (`ScopeGuard::review`: rules only, no
   DNS, because a discovered name need not resolve). An out-of-scope record is
   dropped, counted in the run output and recorded in the audit log as
   `ingest.out_of_scope`; findings are kept, because their target is the
   authorized input. A page of targets is filled the same way a single target
   is: under `pinned`, `targets.txt` holds the verified addresses, so the tool
   still performs no DNS lookup of its own.
7. **Risk gate.** Every manifest declares `risk_level: info|low|medium|high`
   (medium when omitted). A real run of a medium- or high-risk profile needs
   `--confirm`; `--lab-safe` refuses high-risk profiles even with confirmation.
   `--dry-run` creates no process, so it stays available without a confirmation
   and is not blocked by `--lab-safe`. Policy refusals are recorded as blocked
   and exit 3.
8. **Bounded execution.** Every manifest declares a timeout (1 second to 24
   hours), and the global `max_runtime_secs` caps it. A global and per-tool
   limiter enforce concurrency and process-start rate; a per-tool limit can
   tighten the global budget but never loosen it. Manifests can pass the
   configured rate to the tool through `rate_args`. On timeout or Ctrl+C the
   runner terminates the whole child process group — SIGTERM followed by
   SIGKILL on Unix, `taskkill /T` followed by `/T /F` on Windows — and reaps
   the direct child so no scan is left running. stdout/stderr are drained on
   separate threads and capped at 64 MiB per stream; after the child exits the
   readers get a bounded grace period, so a descendant that inherited a pipe
   cannot hang the run.
9. **Explicit binary allow-list.** `allow_binaries` in `aegis.toml` is enforced
   before rendering: when the list is non-empty, a manifest whose binary is not
   listed is refused and recorded as blocked. Entries must be bare names, so a
   path cannot sneak in. The same list covers the command of a tier C
   normalizer, because that command is another child process a manifest could
   otherwise smuggle past the review, and the `tshark` helper behind
   `aegis pcap inspect --use-tshark`, which spawns outside `aegis run`.
10. **Evidence, not vibes.** stdout, stderr and the rendered command are
    written to `data/runs/<run id>/`; parsed artifacts are hashed with streamed
    SHA-256, so a multi-gigabyte capture is fingerprinted without being loaded
    into memory. `aegis_core::Redactor` strips credential-like environment
    values plus `Authorization`/`Cookie` headers, token assignments, URL
    userinfo and well-known token shapes before evidence is written, parsed or
    rendered into a report. Manifest argument templates and workflow step
    inputs are checked for the same shapes at load time, so a token cannot be
    committed to the catalog and persisted in `command_argv`. The audit log is
    append-only JSON-lines with a SHA-256 hash chain; `aegis audit verify`
    recomputes it and exits 2 at the first broken record.
11. **No elevation.** The runner starts the manifest's binary directly; it
    never invokes `sudo`, `doas` or `su` and never asks for a password. A
    capture tool that needs raw sockets is installed with capabilities
    (`setcap cap_net_raw`) or run by the operator in a separate, explicitly
    approved step. Manifests can declare `privileges: [net_raw]` (also
    `net_admin` or `root`), and `aegis doctor` probes the current process on
    Linux so a silently degraded scan is visible before it starts. The probe is
    advisory because the binary itself may carry file capabilities or be
    setuid. A catalog test rejects a profile or workflow that names an
    elevation binary.
12. **Optional sandbox.** `sandbox = "bubblewrap"` in `aegis.toml` wraps every
    plan in `bwrap` on Linux: a read-only root bind, private PID/IPC/UTS
    namespaces, a fresh `/tmp`, `--die-with-parent`, and a writable bind mount
    only for the active run's evidence directory. Networking
    is shared so the scope guard, pinned targets and the tool's own protocol
    handling stay authoritative. The wrapped process still goes through the
    same limiter, timeout, process-tree kill and audit path; a missing `bwrap`
    fails the run instead of silently running unsandboxed. The default is
    `off`, and the setting is refused at config load on non-Linux platforms.
    `aegis pcap inspect --use-tshark` is a direct spawn outside `aegis run`,
    so it takes the same limiter, sandbox, `max_runtime_secs` cap and
    allow-list check explicitly, and writes `run.start`/`run.finish` (or
    `run.blocked`) to the same audit chain.
13. **Authorized use.** The scope guard is a rail, not a license. Rules of
    engagement and the law still apply; see `SECURITY.md`.

## Run lifecycle

1. `App::load` resolves `aegis.toml` (or defaults) and the language override.
2. The registry parses every manifest in `manifests/tools` and validates ids,
   binaries, phases, timeouts, placeholders and shell metacharacters.
3. The scope file is deserialized and compiled; invalid domains fail before
   any command is built.
4. `Execution::execute` checks the risk gate and the binary allow-list, then
   authorizes the target **once**. The resulting `AuthorizedTarget` carries
   every verified address; the renderer either substitutes a pinned address or
   keeps the host name and appends the manifest's resolve mapping. A denial
   stores the run as `blocked` and exits 3 before rendering. Manifests marked
   `requires_scope: false` read a local file (`--pcap`) instead, so no target is
   checked. `--from-store` uses every in-scope HTTP endpoint in the store as
   the target, recomputed per wave.
5. With `--dry-run` the run is stored as `planned`, `command.txt` is written
   (with secrets redacted), and nothing is spawned.
6. Otherwise a limiter permit is acquired and the process runs with its
   manifest timeout. Output is captured, redacted, hashed and recorded; a
   timeout or interrupt terminates the whole process tree.
7. The declared parser normalizes the output; assets are deduplicated by
   `kind:value`, services and findings are appended, and the run's final status
   is persisted.
8. `aegis report` renders the store snapshot; `aegis tui` — and bare `aegis`,
   which defaults to it — shows the same data interactively.

## Storage

The store is an embedded, transactional key/value database (`redb`) with the
tables of the relational model from the handbook (see
`crates/aegis-db/src/schema.rs` and [DATA-MODEL.md](DATA-MODEL.md)). Values are
JSON documents from the shared domain model, keyed by stable identifiers, so
evidence can be inspected without the tool.

Schema version 4 is data model v2. `meta` carries both `schema_version` and
`user_version`; opening runs the pending steps of `MIGRATIONS` once each, so
v4 backfills `last_seen`, `fingerprint`, the artifact run/mime/redaction
columns and the workflow id/params, then rebuilds the uniqueness indexes. A
store written by a newer build is refused instead of being silently
downgraded. `finding_index` (`fingerprint -> finding id`) and `service_index`
(`asset:port:protocol -> service id`) stand in for SQL's `UNIQUE` constraints:
a rescan refreshes `last_seen` or the banner fields instead of appending a
duplicate. A capture writes its flows in one transaction (`save_flows`),
which is the batched write a million-packet import needs.

| Table | Key columns | Role |
|---|---|---|
| `engagements` | `id`, `name`, `platform`, `created_at`, `lang` | isolates projects and labs from each other |
| `scope_rules` | `id`, `engagement_id`, `rule_type`, `target`, `expires_at` | approved targets; every runner checks them, deny beats allow |
| `hosts` | `id`, `engagement_id`, `ip_address`, `hostname`, `os_family`, `status` | normalised register of discovered hosts |
| `services` | `id`, `asset`, `port`, `proto`, `name`, `product`, `version` | network services; the input of later steps |
| `findings` | `id`, `asset`, `tool`, `severity`, `title`, `evidence` | observations, misconfigurations and vulnerabilities |
| `packet_flows` | `id`, `engagement_id`, `pcap_file`, `src_ip`, `dst_ip`, `dst_port`, `proto`, `bytes` | streams extracted from a capture |
| `execution_runs` | `id`, `tool_id`, `command_argv`, `exit_code`, `duration_ms`, `raw_output_path` | audit of every command that ran |
| `workflow_runs` | `id`, `engagement_id`, `workflow_id`, `status`, `started_at`, `finished_at`, `params` | identity, timing and inputs of one DAG run |
| `step_runs` | `run/step`, `state`, `attempts`, `execution_run_id`, `error`, `run_ids` | one row per step, rewritten on every transition |
| `artifacts` | `id`, `execution_run_id`, `path`, `sha256`, `bytes`, `mime`, `redacted` | raw output files and their integrity metadata |
| `finding_index` | `fingerprint -> finding id` | uniqueness for findings; a rescan updates `last_seen` |
| `service_index` | `asset:port:protocol -> service id` | uniqueness for services; one row per exposed port |

Where the model names `execution_runs`, the redb store keeps the `runs`
table written by earlier releases; the fields map one-to-one (argv, exit
status, duration and the path to the raw output). The `assets` and
`artifacts` tables sit next to the model, since findings reference an asset
rather than a host. `aegis report --format json|csv|sarif` exports the
findings as a JSON document, a CSV table or SARIF 2.1.0; all three redact
evidence like the rendered reports, and SARIF maps high/critical to `error`,
medium to `warning` and the rest to `note`.

The scope file stays the source of truth the guard reads. `aegis run` mirrors
it into `engagements` and `scope_rules` before the first check, and
`aegis pcap --save` records `packet_flows` plus `hosts`. That is what makes
`aegis targets` and `aegis run --from-store` possible: the next step queries
the store for in-scope HTTP endpoints instead of the operator copying ports
from one tool's output into the next command.

## Manifest schema v2

A manifest is still data, and `schema_version: 2` extends the vocabulary
without a second file format. A v1 manifest loads unchanged; the version
field is required only when a v2 feature is used.

- **Typed parameters.** `params` declares the workflow-visible interface:
  the value shape (`url_list`, `domain_list`, `ip_list`, `path`, `string`,
  `int`), the store query that produces it (`services[where=http|https]`,
  `assets[kind=url]`, `hosts`, `findings[severity>=high]`, `target`), the
  directory a path belongs to, and whether it is required. The expression
  grammar lives in `aegis-core::params`: it is parsed at load time, so a typo
  fails the catalog instead of silently matching nothing, and the same
  expression is resolved at run time, where every record passes the scope
  guard and lands in the placeholder that names the param.
- **Profile overrides.** `risk_level`, `requires_scope`, `timeout_s`,
  `rate_limit: {rps, concurrency}`, `privileges` and `parser` may be set per
  profile. `risk_for`, `requires_scope_for`, `rate_limit_for` and
  `privileges_for` are the only accessors the CLI uses, so the override
  cannot be honoured in one path and forgotten in another.
- **Declarative parser.** A profile names a dialect and a field map instead
  of relying on a Rust normalizer (see below).
- **Fixtures.** A tier A manifest ships at least one committed fixture; the
  loader refuses a missing file and the catalog test runs the real parser
  over it.

`ToolManifest::json_schema()` derives a JSON Schema from these Rust types
with `schemars`, and `aegis tools schema` prints it. The committed
`docs/manifest.schema.json` is that output, so an editor completes manifest
fields from the same definitions the engine validates.

## Parser tiers

| Tier | Mechanism | Cost of a new tool |
| --- | --- | --- |
| A | `parser: {kind: jsonl|json|csv|regex_lines|xml_xpath}` plus `emits` and `map` in YAML | one map, no Rust |
| B | a dedicated Rust normalizer selected by `output.format` | a parser with golden-file tests |
| C | `parser: {kind: external, command, args}`: raw output as JSON on stdin, normalized JSON on stdout | any language, no recompile |

The engine picks the tier in `parse_profile_output`: a profile `parser`
wins, then the manifest's `output.format`, and a manifest with neither keeps
the raw artifact and normalizes nothing.

Tier A is deliberately closed. `EmitKind::fields()` is the single list of
mapping keys per record type, validated when the manifest loads, so a typo
in `titel:` is an error rather than a silently missing column. JSON paths
support `$.a.b` and `$.items[0].name`; CSV uses the header; `regex_lines`
takes a named-group `pattern`; `xml_xpath` takes a `record` element and
relative paths such as `address/@addr` and `hostnames/hostname/text()`.

Tier C runs through `runner::run_with_input_sandboxed` in the CLI, which shares
the shell-free spawn, timeout, sandbox, limiter, output caps and process-tree
kill of every other run. The JSON contract is covered by an injected runner in
tests, so the suite needs no script and no network.

Every parser tier bounds its output: at most `MAX_PARSER_RECORDS` records per
invocation and `MAX_PARSER_FIELD_CHARS` characters per field. The runner's
64 MiB stdout cap alone is not enough, because compact JSON can expand into
millions of domain records; an oversized field is truncated and a record
count over the cap is an error rather than a silently partial parse.

## Stateful workflows

A workflow is a DAG. Every step declares `needs`, and at schema v2 also
`consumes` (the store query it reads) and `produces` (the record types it
writes), which validation checks against `ParamSource` and `EmitKind`.

`consumes` is not documentation: it resolves the step's targets from the
store. `services[where=http|https]` yields one `http(s)://host:port` per
matching service, while `assets[kind=domain]` and `hosts` yield the stored
value. `Service::is_http`, `Service::http_scheme` and `Service::http_url` are
the only implementation, so `--from-store` and `consumes` produce the same URL
and bracket an IPv6 literal. Each candidate goes through the scope guard on its
own, so a stale row is denied and audited rather than passed to a binary, and a
step with nothing to consume fails loudly instead of silently scanning the
wrong target (a dry run still renders its command and says the fallback was
used).

A consumed step runs once per record, unless the profile it selects reads a
page: when that profile uses a `targets_file` placeholder and the manifest
declares a list param, the records become one file and the tool starts once,
which is what makes a bulk scanner worth wiring into a pipeline. The same tool
can still scan per record through its single-target profile.

Progress is durable:

- `aegis workflow run` creates a `WorkflowRun`, writes it to the store and
  prints its id (also the evidence directory name).
- Before a wave starts, every step in it is marked `running` and the attempt
  counter is incremented. After the wave, each step is marked `succeeded`,
  `failed`, `blocked`, `interrupted` or `planned` (dry run) with its error
  and the `ToolRun` ids it produced. Both writes go to the store first.
- `aegis workflow resume <run_id>` rebuilds the loop input from the store,
  reuses the directory and skips `succeeded` steps; `--resume` on `run`
  still finds the newest unfinished run.
- `aegis workflow retry <run_id>` resets failed, blocked or interrupted steps
  (or one `--step`) and resumes. Attempt counts are kept, so a status query
  shows how often a step was tried.
- `aegis workflow status [<run_id>] [--json]` reads the store; the JSON file
  next to the evidence is a human-readable mirror, not the source of truth.

## Audit trail

Every scope allow/deny, plan, start, finish and blocked decision is appended to
`data/audit.jsonl`. Each record carries `seq`, the hash of the previous record
and its own SHA-256 over `seq/at/action/detail/outcome/prev`, so editing,
reordering or deleting a line breaks every later record. The file is opened in
append mode; a new process reads the tail and continues the chain instead of
starting over. Logs written before the chain existed are still readable: the
next chained record adopts the raw SHA-256 of the legacy line, and
`aegis audit verify` reports how many legacy records were adopted. Legacy
adoption is limited to the prefix: once a chained record is present, an
unchained line, or one with only some chain fields, is reported as the break
instead of being accepted, so appending a forged entry does not pass
verification. A broken chain exits 2 and names the first bad line.

The chain is tamper-evident, not tamper-proof. An actor who can rewrite the
whole file can recompute every hash, and truncating the newest records leaves
the remaining chain internally valid. It detects a local edit, a reordered or
missing middle record and accidental corruption. For a stronger integrity
claim, ship the log off-host or anchor the latest `seq`/`hash` in a signed
checkpoint outside the workspace.

## Remaining gaps

These are real and tracked:

- **Scope has two stores.** The engagement file is what the guard reads;
  `aegis run` mirrors it into `engagements`/`scope_rules` for queries. A
  future `aegis scope import/export` will make the database authoritative.
  Until then, editing `scope.json` is the way to change the guard.
- **The workflow JSON mirror is best-effort.** `workflow_runs`/`step_runs`
  are authoritative and are written first; `workflow.json` is saved next to
  the evidence so a run folder is readable without a database. A crash
  between the two leaves the store ahead, which is the safer direction:
  `aegis workflow status` and `aegis workflow resume --resume` read the store,
  never the file, so a stale or tool-rewritten mirror cannot skip steps.
- **An external normalizer is trusted input.** Tier C returns normalized
  JSON, so a hostile normalizer can invent assets and findings. It runs
  through the same runner, timeout, sandbox and limiter as a scanner, but its
  output is still treated as evidence rather than ground truth; treat a
  community parser as reviewed code.
- **The sandbox is coarse and Linux-only.** `sandbox = "bubblewrap"` isolates
  the filesystem and PID/IPC/UTS namespaces but shares the host network, so it
  does not contain a malicious tool that exploits a network-facing kernel bug
  or escapes `bwrap` itself. It is a containment layer, not a replacement for
  an unprivileged account or a disposable VM. Windows and macOS refuse the
  setting at config load instead of pretending to sandbox.
- **The privilege probe is advisory.** Linux reads `CapEff` from
  `/proc/self/status`; file capabilities and setuid binaries are invisible to
  that check. Other platforms report `Unknown` rather than guessing.
- **The audit chain assumes one writer at a time.** `AuditLog` serializes
  appends inside one process, but there is no cross-process file lock: two
  `aegis` commands appending at the same instant can fork `seq`/`prev` and
  `audit verify` will report the second branch as a break. Run one command per
  workspace at a time, or add an OS lock when the MSRV allows `File::lock`
  (stabilized after the declared 1.85).

**Why not SQLite?** The v1.0 notes named SQLite (`sqlx`). This build uses a
pure-Rust engine instead so `cargo test` stays hermetic on machines without a C
toolchain: the bundled SQLite build needs a working C compiler, and linking
`rusqlite` also implies native build scripts. The repository API is small
enough that swapping the backend later only touches `aegis-db`.

## Packet analysis

Packet captures are handled in two layers:

1. **Native engine (`aegis-pcap`).** Classic PCAP (both byte orders,
   micro- and nanosecond magics) and PCAPNG blocks are parsed in memory. The
   summary counts packets and bytes, classifies IPv4/IPv6 transport, ranks the
   five busiest sources, and extracts DNS questions plus cleartext HTTP request
   lines and headers. No libpcap, no C toolchain, no child process. Because the
   input is untrusted, the reader loads at most 512 MiB, inspects at most 8 KiB
   of a TCP payload, keeps at most 512 DNS names and 256 distinct HTTP requests,
   and sanitizes every string before it reaches a report.
2. **TShark orchestration (`tshark` manifest).** When a full protocol tree is
   needed, `tshark -r <capture> -T ek` runs through the same shell-free runner,
   with the binary allow-list, limiter, optional sandbox and
   `max_runtime_secs` cap applied. `aegis-parsers::tshark` normalizes the
   Elasticsearch JSON into domain assets and services, so capture evidence
   lands in the store next to Nmap and httpx results.

Both layers treat the capture as attacker-controlled. The native reader applies
the scope guard to every extracted host and flow before `--save` writes it, and
the TShark path redacts its stdout, refuses to parse a failed or timed-out run,
and runs its parsed records through the same review as a scanner, so a capture
cannot inject an out-of-scope host into the store or a report.

The manifest is `requires_scope: false`: it reads a local capture, so there is
no network target for the guard to authorize, and `aegis run tshark --pcap
capture.pcap` does not need a scope file. A Zeek manifest is deliberately not
shipped yet: Zeek writes a log directory rather than one file, which needs an
output-directory placeholder the engine does not have.

## Reports

`aegis report` renders Markdown or HTML from one store snapshot; nothing is
networked and no template files are read from disk. Every label lives in
`aegis-report` in Polish and English, and `--lang` accepts three modes:

- `pl` — Polish document.
- `en` — English document.
- `pl-en` — one bilingual document where each heading and column reads
  `polski / English` (the HTML root is marked `lang="pl-en"`).

Values taken from tool output are escaped before they reach Markdown or HTML,
so a hostile scan result cannot inject markup into a client deliverable. The
report language is independent of the UI language: the CLI still shows its
messages in one language, while the report can be bilingual.

## Invariants

- No `unsafe` in first-party crates (`unsafe_code = "forbid"` at workspace
  level); third-party engines encapsulate their own.
- Public domain types own their data (`String`, `Vec<T>`); no borrowed
  lifetimes in the model, scope, registry or storage APIs.
- Deterministic ordering: tools sort by phase then id, findings by severity
  then recency, workflow order is a stable topological sort.
- Manifests are data. A manifest cannot add a step, call a shell or change the
  argument vector of another tool.
- Secrets never enter `command_argv`, evidence files or reports: credentials
  are rejected in URL placeholders and `Redactor` strips values and known
  credential shapes before anything is persisted. A target URL is sanitized
  before it is authorized, so `user:password@` cannot reach an audit line, a
  run record or a refusal message even when the guard then denies it.
- Every allow and deny leaves an audit record, and every record is chained to
  the one before it.
- Every user-facing message exists in Polish and English; the catalog test
  enforces non-empty entries and unique keys.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success (including a dry run) |
| `1` | Unexpected error (I/O, store, parse of configuration) |
| `2` | Invalid configuration or manifest; `tools validate` failure; broken audit chain |
| `3` | Refused before spawn: scope denial, risk gate, `--lab-safe` or unavailable binding |
| `4` | Tool failed, timed out or could not be spawned |
| `130` | Interrupted; the running process tree was terminated |

## Testing

Three tiers separate automated tests from live lab targets; see
[`labs/README.md`](../labs/README.md) for the commands.

1. **Automated tests** (`crates/*/tests/`) need neither network nor Docker.
   They pin the refusal of `8.8.8.8` and a VPN gateway when the engagement
   authorizes only a lab range, the exit code `3` before a process exists,
   the validation of the 200–300 manifest catalog, the audit chain's
   tamper detection, and parsing of committed Nmap XML and pcap fixtures. A
   guard whose resolver panics proves an address check opens no DNS socket,
   and a Unix process-group test proves a timed-out scan leaves no descendant
   writing evidence after the runner returns.
2. **Local Docker lab**: `labs/docker-compose.yml` publishes the
   intentionally vulnerable Juice Shop and DVWA images on `127.0.0.1` only,
   and a test fails if a mapping escapes loopback. `labs/scope.json`
   authorizes loopback only, in both families (`127.0.0.1/32`, `::1/128`),
   with `verify_dns: true`: `httpx` and `nuclei` default to a pinned binding,
   so the guard resolves `localhost` once and puts the addresses on the
   command line. That name is answered by the hosts file, so the resolution
   never leaves the machine, and `labs/README.md` runs the whole `web-recon`
   chain against it without `--dry-run`.
3. **THM / HTB**: only a room address is added to the engagement scope,
   and the scope check is run before any tool. Nothing in this repository
   targets third-party systems on its own.

The gate is `make check` (`fmt --check`, `clippy --all-targets`,
`test --workspace`); no test requires credentials, a live host or internet
access.

### Quality gates and supply chain

`make check` is the contract; the rest of the quality plan is wired so a
review can reproduce it (see [QUALITY.md](QUALITY.md)):

- **Property tests** (`crates/aegis-core/tests/scope_properties.rs`) generate
  networks, addresses, IPv4-mapped IPv6 and decimal/hex/octal spellings. They
  pin that nothing outside every allow rule is authorized, that a deny always
  wins, and that a name is allowed only when every resolver answer is in
  scope.
- **Golden files** (`crates/aegis-parsers/tests/golden.rs`, `insta`) snapshot
  the normalized output of every committed fixture, so a parser change shows
  up as a diff instead of a silently different count.
- **Fuzzing** (`fuzz/`, cargo-fuzz) targets the XML/JSONL parsers and the
  native capture reader with arbitrary bytes. The crate is detached from the
  workspace, so stable `cargo test` does not need nightly or libFuzzer.
- **Coverage** (`scripts/coverage_gate.py`) enforces ≥90% lines for
  `scope.rs`/`runner.rs` and ≥80% for `aegis-parsers/src` from the
  `cargo llvm-cov` JSON report.
- **Supply chain** (`deny.toml`) allows a reviewed licence set, refuses
  wildcard dependencies and unknown registries, and reports duplicate crate
  versions for review; `cargo audit` covers RustSec advisories.
- **Benchmark** (`crates/aegis-pcap/benches/capture.rs`, criterion) measures
  a deterministic 100 000-packet capture, so a parser regression is visible
  without committing a large fixture. TC-04 itself stays a reference-hardware
  measurement.
- **Releases** build Linux x86_64/aarch64 with `cross`, publish SHA-256 sums,
  a CycloneDX SBOM and a keyless cosign signature, and refuse a lightweight
  tag; the MSRV from `Cargo.toml` is checked in its own CI job.

## Build environment

`cargo test --workspace` is the contract. On Windows, two toolchain setups are
common:

- **MSVC toolchain** (`stable-x86_64-pc-windows-msvc`) with the Visual Studio
  C++ workload and a Windows SDK.
- **GNU toolchain** with MinGW-w64 (`gcc`, `as`, `dlltool`, `ld`) on `PATH`.
  The binutils bundled inside a rustup GNU sysroot are a stripped subset and
  cannot generate the import libraries some crates need.

Nothing in the project requires a C compiler; the requirement comes from the
linker only.

## Extending

- **New tool:** add `manifests/tools/<category>/<id>.yaml` with at least one
  profile, run `aegis tools validate`, then a `--profile` dry run against a lab
  target. No Rust change: the registry walks category folders and validates
  the whole tree.
- **New output dialect:** first try tier A — a `parser` map and a fixture in
  the manifest. If the format needs real logic, add a parser in
  `aegis-parsers`, a variant in `OutputFormat`, and a file-name mapping in
  `aegis-cli` (tier B). A format nobody wants to recompile for can be a tier C
  normalizer instead.
- **New workflow:** add `manifests/workflows/<name>.yaml`; the DAG must be
  acyclic and every step must reference a known tool.

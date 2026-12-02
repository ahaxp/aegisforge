# Manifest reference

A manifest is a reviewed YAML file under `manifests/tools/`. It names a
binary, a fixed argument template and the placeholders the operator may fill.
It cannot execute code, spawn a shell or reference another manifest.

## Tool manifest

```yaml
id: nmap-top1000
binary: nmap
category: network-discovery
phase: 1
description:
  en: TCP connect scan of the top 1000 ports with service detection.
  pl: Skan TCP 1000 najpopularniejszych portów z detekcją usług.
args: ["-sT", "-sV", "--top-ports", "1000", "-Pn", "-oX", "{output}", "{target}"]
placeholders:
  target: { kind: scope_target, required: true }
  output: { kind: output_path, required: true }
output:
  format: nmap-xml
timeout_secs: 900
tags: [tcp, ports, services]
references:
  - https://nmap.org/book/man.html
```

| Field | Required | Rules |
| --- | --- | --- |
| `id` | yes | lowercase kebab-case, unique in the registry |
| `binary` | yes | bare executable name (letters, digits, `-`, `_`, `.`, `+`); no paths |
| `category` | yes | free-form grouping label, non-empty |
| `phase` | yes | 1–5 (1 recon, 2 enumeration, 3 assessment, …) |
| `description.en` / `.pl` | yes | both non-empty; used by `tools list` and the TUI |
| `args` | yes | non-empty template; no shell metacharacters |
| `placeholders` | no | map of `name → { kind, required }` |
| `output.format` | no | `nmap-xml`, `httpx-jsonl`, `nuclei-jsonl`, `ffuf-json`, `text` |
| `timeout_secs` | no | 1–86400, default 600 |
| `tags` | no | free-form labels for filtering and review |
| `references` | no | advisory links copied into findings where relevant |
| `requires` | no | extra binaries the tool needs, shown by `doctor` |

### Placeholders

| Kind | Intended value | Extra validation |
| --- | --- | --- |
| `scope_target` | a checked target | cannot start with `-`; no whitespace |
| `output_path` | file inside `data/runs/<run>/` | engine-owned; created before the run |
| `wordlist` | path to a wordlist | resolved to an absolute native path |
| `value` | any operator literal | no control characters; ≤ 4096 bytes |

Rendering rules:

- `{name}` is replaced with the value for `name`; `{name}:443` works.
- A placeholder used in `args` must be declared, and a declared *required*
  placeholder must appear in `args`.
- Required values must be supplied. Missing values are reported by name.
- Templates with `$`, backticks, `|`, `&`, `;`, `>` or `<` are rejected when
  the registry loads, before any process exists.
- If a manifest declares an `output` file but no `output` placeholder, the
  parser reads stdout instead (useful for `dig`, `openssl`, `sqlmap`).

### Output formats

| Format | Producer | Normalized into |
| --- | --- | --- |
| `nmap-xml` | `nmap -oX` | assets (IP/domain), open services |
| `httpx-jsonl` | `httpx -json` | URL/domain assets, info findings per endpoint |
| `nuclei-jsonl` | `nuclei -jsonl` | findings with severity, references, evidence |
| `ffuf-json` | `ffuf -of json` | URL assets, info findings per hit |
| `text` | anything | artifact only; no findings |

## Workflow manifest

Workflows live in `manifests/workflows/` and are a DAG of tool steps:

```yaml
name: web-recon
description:
  en: Subdomain discovery, resolution, HTTP probing and content discovery.
  pl: Odkrywanie subdomen, resolucja, sondowanie HTTP i odkrywanie zasobów.
steps:
  - id: subdomains
    tool: subfinder-enum
  - id: probe
    tool: httpx-probe
    needs: [subdomains]
  - id: content
    tool: ffuf-content
    needs: [probe]
    inputs:
      wordlist: /usr/share/wordlists/common.txt
```

- `steps[].id` must be unique; `needs` must reference existing steps.
- `tool` must exist in the registry; `inputs` keys must be declared
  placeholders of that tool.
- Cycles are rejected by validation, not discovered at run time.
- Execution order is a stable topological sort; ties keep declaration order.
- The engine supplies `target` and `output` for every step. `--wordlist`
  supplies `{wordlist}`; step `inputs` can supply additional literals.
- A denial stops the workflow (`exit 3`). A failure stops the workflow unless
  `--keep-going` is passed (`exit 4`).

## Catalog scale

The v1.0 notes target 200–300 tools. This repository ships a reviewed starter
catalog of 21 tools instead of hundreds of untested entries: a manifest that
points at the wrong flag produces broken evidence, which is worse than a
missing manifest. Growing the catalog is one file per tool — that is the whole
point of the architecture — and `aegis tools validate` plus a dry run are the
review gate.

Recommended review checklist for a new manifest:

1. Does the binary exist in `PATH` (`aegis doctor`)?
2. Do the flags match the installed version's help output?
3. Is the timeout realistic for the target size?
4. Does the tool write to `{output}` when one is declared?
5. Is the declared `output.format` the dialect the tool actually writes?
6. Would the tool need credentials or elevated privileges? Document it in the
   description or `requires`.
7. Is the technique within the signed scope and rules of engagement?

## Authoring tips

- Prefer explicit, non-interactive flags (`-batch`, `-silent`, `-no-banner`).
- Keep `args` static; put every variable behind a typed placeholder.
- Do not encode shell redirection; if a tool only prints to stdout, omit the
  `output` placeholder and let the engine capture stdout.
- Use `aegis run <id> --target <lab target> --dry-run` to inspect the exact
  argv before running anything.

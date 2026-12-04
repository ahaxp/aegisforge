# Acceptance checklist (v1.0)

Status of the product acceptance checklist, with the evidence behind each
criterion. `make check` is the gate: formatting, `clippy -D warnings` and the
workspace tests, which is also what `.github/workflows/ci.yml` runs.

| ID | Criterion | Status |
| --- | --- | --- |
| TC-01 | Out-of-scope block: no packet leaves the interface | automated, tcpdump leg untested here |
| TC-02 | Manifest validation: 200+ YAMLs load, installed binaries detected | verified |
| TC-03 | Nmap → HTTPX data flow through the store | verified in the store and the CLI refusal path |
| TC-04 | 100 MB capture analyzed in under 2 s, DNS and hosts stored | measured: 104.8 MB in 1.27–1.43 s |
| TC-05 | Ctrl+C closes children and resumes an interrupted workflow | **open: no resume yet** |
| TC-06 | Bilingual report with Polish diacritics and English sections | verified |

## TC-01 — out-of-scope block

`crates/aegis-core/tests/scope_guard.rs` checks the decision itself: an address
outside the engagement file is denied, a denied rule wins, an expired engagement
blocks everything, and the guards install a resolver that panics, so a passing
test also proves no DNS query was made. `crates/aegis-cli/tests/scope_refusal.rs`
checks the consequence: `aegis run nmap --target 10.10.0.5` exits with code `3`,
prints `DENY nmap — Blocked by the scope guard — no process was started.` and
leaves `data/runs` empty.

The handbook asks for confirmation with `tcpdump` on the interface. That leg
needs a real `nmap` and a capture tool, neither of which is installed on this
workstation; it remains a manual check:

```bash
sudo tcpdump -i any -n host 10.10.0.5 &
aegis run nmap --profile top1000 --target 10.10.0.5
# expect: DENY line, exit code 3, and zero packets in tcpdump
```

## TC-02 — manifest validation

```bash
aegis tools validate     # ALLOW 275 manifests / 310 profiles valid
aegis doctor             # [OK] Załadowane manifesty / Manifests : 275 narzędzi w 10 kategoriach
```

`aegis-core/tests/manifests.rs` keeps the catalog inside 200–300 entries and
walks every manifest; `aegis-cli/tests/handbook_commands.rs`
(`doctor_reports_the_handbook_checks_and_install_hints`) checks that `doctor`
loads the same catalog and lists each binary as `[OK]` with its version or as
`[MISS]` with a paste-ready install command
(`[MISS] zeek : Brak w PATH -> zainstaluj: sudo apt install zeek`).

## TC-03 — Nmap → HTTPX

The bridge is the store: `nmap` runs write `services`, and `httpx --from-store`
reads in-scope HTTP endpoints back from it. `crates/aegis-db/src/store.rs`
(`discovered_http_services_become_endpoints`) proves the derivation — ports 80
and 443 become `http://10.20.0.5:80` and `https://10.20.0.5:443`, port 22 stays
out — and `crates/aegis-cli/tests/handbook_commands.rs`
(`from_store_refuses_when_nothing_was_discovered_yet`) proves the CLI refuses to
run before anything was discovered instead of scanning a guessed target.

The end-to-end run (`aegis run nmap ...` then `aegis run httpx --from-store`)
needs `nmap` and `httpx` on `PATH`; both are missing on this workstation.

## TC-04 — capture analysis

The built-in reader is compiled into the binary, so analysis never shells out.
Measured on this workstation (Windows, `target/release/aegis`, 3 runs) with a
synthetic capture of 1,152,000 Ethernet/IPv4/UDP DNS queries, 75-byte frames,
104,832,024 bytes on disk:

```
run 1: 1430 ms
run 2: 1277 ms
run 3: 1271 ms
capture .tmp/hundred.pcap
format pcap · link type 1 · packets 1152000 · bytes 86400000
window 2023-11-14T22:13:20+00:00 -> 2023-11-14T22:32:31.999+00:00 (1151s)
protocols udp 1152000
```

The 100 MB criterion holds with margin. The `tshark` path
(`aegis pcap inspect --use-tshark`) is a separate, slower implementation and is
not covered by this measurement; `tshark` is not installed here. Adding
`--save` writes the flows and hosts into the store, covered by the store tests.

## TC-05 — Ctrl+C and resume

**Open.** `aegis` installs no signal handler. On a terminal, `Ctrl+C` reaches
the whole console process group, so a running child normally dies with the
parent — but that is the operating system's behavior, not a guarantee this
project makes or tests.

Resuming a workflow from the interrupted step is not implemented: `aegis
workflow run` always starts at the first step, and there is no flag that skips
the steps whose runs already succeeded. Until that exists, TC-05 fails.

## TC-06 — bilingual report

`crates/aegis-report/src/lib.rs`
(`polish_reports_keep_diacritics_and_pl_en_keeps_both_languages`) renders
`Usługi`, `Zasoby`, `Uruchomienia narzędzi` with their diacritics for `--lang pl`
and keeps both languages in `--lang pl-en`. `aegis report --lang pl-en --format
html` is the manual check, and `html_escapes_tool_output` keeps the renderer
escaping tool output while the Polish text passes through unchanged.

## Reproducing the gate

```bash
make check                                   # fmt, clippy, tests
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
aegis tools validate
aegis doctor
```

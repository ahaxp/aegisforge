# Acceptance checklist (v1.0)

Status of the product acceptance checklist, with the evidence behind each
criterion. `make check` is the gate: formatting, `clippy -D warnings` and the
workspace tests, which is also what `.github/workflows/ci.yml` runs.

| ID | Criterion | Status |
| --- | --- | --- |
| TC-01 | Out-of-scope block: no packet leaves the interface | automated, tcpdump leg untested here |
| TC-02 | Manifest validation: 200+ YAMLs load, installed binaries detected | verified |
| TC-03 | Nmap → HTTPX data flow through the store | verified end-to-end on loopback |
| TC-04 | 100 MB capture analyzed in under 2 s, DNS and hosts stored | measured: 104.8 MB in 1.27–1.43 s |
| TC-05 | Ctrl+C closes children and resumes an interrupted workflow | verified |
| TC-06 | Bilingual report with Polish diacritics and English sections | verified |

## TC-01 — out-of-scope block

`crates/aegis-core/tests/scope_guard.rs` checks the decision itself: an address
outside the engagement file is denied, a denied rule wins, an expired engagement
blocks everything, and the guards install a resolver that panics, so a passing
test also proves no DNS query was made. `crates/aegis-cli/tests/scope_refusal.rs`
checks the consequence: `aegis run nmap --target 10.10.0.5` exits with code `3`,
prints `DENY nmap — Blocked by the scope guard — no process was started.` and
leaves `data/runs` empty.

The handbook asks for confirmation with `tcpdump` on the interface. Nmap 7.92
is available in the local `.toolchain/nmap` directory, but `tcpdump` is not
installed on this workstation, so the capture leg remains a manual check:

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

The end-to-end run was performed against the loopback lab (`labs/scope.json`
authorizes loopback only) with Nmap 7.92 from the Windows zip (connect mode,
no Npcap), httpx 1.6.9 and a local server on `127.0.0.1:8080`:

```
$ aegis run nmap --profile safe_discovery --target 127.0.0.1
  succeeded nmap
  assets 2 · services 3 · findings 0
$ aegis targets
targets 1 endpoint(s), 0 out of scope
  http://127.0.0.1:8080
$ aegis run httpx --from-store
INFO 1 endpoint(s) from the store
httpx http://127.0.0.1:8080
  succeeded httpx
  assets 2 · services 0 · findings 1
```

Nmap found ports 135, 445 and 8080 on `127.0.0.1`; the store derived exactly
one HTTP endpoint from port 8080, and `httpx` recorded status `200`, the title
`Aegis TC-03` and the server `aegis-tc03/1.0`. `aegis stats` then reported
`assets 3 · services 3 · findings 1` with the finding at severity `info`.

The first attempt exposed a real bug: the scope check normalized the URL to
`127.0.0.1`, so the rendered command was `httpx -u 127.0.0.1` and httpx probed
port 80, silently writing an empty JSONL. `tool_target` in
`crates/aegis-cli/src/commands.rs` now keeps the scheme, host, port, path and
query of a URL while removing `user:password@`, so a password never reaches
`command.txt`; the host is still what the guard authorizes.
`urls_keep_their_port_for_the_tool_and_lose_their_password` pins both halves.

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
`--save` writes the flows and hosts into the store only after the scope guard
reviewed each one; `pcap_allow_list.rs` checks that an out-of-scope capture
leaves the store empty and that the `tshark` helper honours `allow_binaries`.

## TC-05 — Ctrl+C and resume

`aegis` installs a Ctrl+C handler (`ctrlc`) that raises the flag in
`aegis_core::interrupt`. The runner reads it: before a spawn it refuses to
start the tool, and while the tool runs it kills and reaps the child, writes
the captured output and records the run as `interrupted`. The command then
exits with `130` instead of being torn down mid-write.

`aegis workflow run <name> --resume` picks the newest run of that workflow
that did not finish (the state lives in `data/runs/workflow-*/workflow.json`),
reuses its target, prints `step <id> already succeeded, skipping` for the
steps recorded as `succeeded` and starts again at the first unfinished one.
Without an interrupted run it fails with `no interrupted run of workflow ...`.

Automated evidence: `crates/aegis-core/src/runner.rs`
(`an_interrupt_before_the_spawn_never_starts_the_tool`,
`an_interrupt_kills_a_running_child`), `crates/aegis-core/src/workflow.rs`
(`a_state_round_trips_and_remembers_finished_steps`),
`crates/aegis-cli/src/commands.rs`
(`step_states_collapse_to_the_first_reason_to_stop`, `exit_for` returning
`130`) and `crates/aegis-cli/tests/handbook_commands.rs`
(`workflow_resume_reuses_the_run_and_skips_finished_steps`).

Manual check: start `aegis workflow run web-recon --target 127.0.0.1` against
a long scan, press `Ctrl+C` once — the child stops, the run is recorded as
`interrupted`, and `aegis workflow run web-recon --resume` continues after the
last successful step.

## TC-06 — bilingual report

`crates/aegis-report/src/lib.rs`
(`polish_reports_keep_diacritics_and_pl_en_keeps_both_languages`) renders
`Usługi`, `Zasoby`, `Uruchomienia narzędzi` with their diacritics for `--lang pl`
and keeps both languages in `--lang pl-en`. `aegis report --lang pl-en --format
html` is the manual check, and `html_escapes_tool_output` keeps the renderer
escaping tool output while the Polish text passes through unchanged.

## `web-recon` end to end on the loopback lab

`labs/aegis.toml` runs the full `web-recon` chain — subfinder, dnsx, httpx,
nuclei, ffuf — without `--dry-run`. Passive enumeration has nothing to find on
loopback, so the five discovery binaries were stand-ins that accept the
manifest flags and write the `-o` file; the scope guard, the store and the
parsers are the real ones.

The target is `localhost.` in its absolute form: the declarative parser treats
a bare host as a domain only when it contains a dot, and the `localhost` scope
rule normalizes to the same name. `httpx` and `nuclei` default to a pinned
binding, so `labs/scope.json` enables `verify_dns` and authorizes both loopback
families (`127.0.0.1/32`, `::1/128`); the hosts file answers `localhost`, so no
query leaves the machine.

```
$ aegis --config labs/aegis.toml workflow run web-recon --target localhost. \
    --wordlist labs/wordlist.txt --confirm
INFO subdomains (subfinder/enum)    succeeded
INFO resolve    (dnsx/resolve_a)    succeeded
INFO probe      (httpx/probe_list)  succeeded · services 1
INFO templates  (nuclei/scan)       succeeded · findings 1
INFO content    (ffuf/content)      succeeded · findings 1
$ cat labs/data/runs/workflow-*/templates/run-*/command.txt
nuclei -u http://127.0.0.1:8080 -silent -jsonl -severity low,medium,high,critical -o "…\nuclei.jsonl" -dr
```

The argv recorded by the stand-in process ended with the same `-dr`, so the
flag is in the spawned command line, not only in the rendered plan. On the lab
run the store then held `runs 5 · assets 5 · services 1 · findings 3`, with the
nuclei and ffuf records at severity `low` and the httpx endpoint at `info`.

## Scope Guard 2.0 evidence

The hardening pass keeps every guarantee pinned by an automated test; this
section maps each one to its evidence so the claim is reviewable without
reading the whole tree.

| Guarantee | Automated evidence |
| --- | --- |
| One DNS resolution; every answer checked; verified addresses pinned | `scope::tests::authorize_resolves_a_name_exactly_once_and_pins_every_answer`, `every_resolved_address_must_be_inside_the_networks`, `a_denied_resolved_address_beats_the_name_rule` |
| A page of targets holds the pinned addresses, not names the tool would resolve again | `aegis-cli` `commands::tests::a_page_is_written_with_the_addresses_the_guard_pinned` |
| A pinned name can keep a virtual host's `Host` header without changing the connection target | `registry::tests::a_pinned_named_target_restores_the_host_header`, `host_header_args_reject_other_placeholders` |
| A path-only parser output becomes a full URL asset | `aegis-parsers` `declarative::tests::a_reported_path_is_joined_to_the_target`, the `gobuster` fixture and golden snapshot |
| IPv4-mapped IPv6 cannot bypass an IPv4 deny rule | `scope::tests::ipv4_mapped_targets_are_checked_as_ipv4`, `ipv4_mapped_networks_are_canonicalized_on_both_sides` |
| A network target never includes a denied address or slice | `scope::tests::a_network_target_may_not_touch_a_deny_rule` |
| Typed placeholders reject a mismatch before spawn | `registry::tests::typed_placeholders_reject_a_mismatched_value`, `target_values_cannot_look_like_flags`, `url_parameters_never_carry_credentials` |
| A workflow input cannot fill a `scope_target` slot | `aegis-cli` `commands::tests::a_workflow_input_cannot_fill_a_scope_target_slot`, `a_store_param_cannot_fill_a_scope_target_slot` |
| Redirects are off unless a manifest opts in | `registry::tests::redirect_following_flags_are_refused_by_default`, `redirect_flags_cannot_hide_in_supporting_arguments` |
| Reported assets and services are re-checked by the rules before they are recorded | `scope::tests::review_checks_the_rules_without_a_lookup`, `scope::tests::review_still_honours_an_expired_engagement`, `aegis-cli` `commands::tests::a_reported_host_outside_the_engagement_is_not_recorded` |
| Medium/high risk needs `--confirm`; `--lab-safe` blocks real high-risk runs | `aegis-cli/tests/scope_refusal.rs::medium_risk_needs_confirm_and_lab_safe_refuses_high_risk` |
| Global and per-tool concurrency and start rate | `limits::tests::concurrent_callers_respect_the_limit`, `a_start_rate_spaces_processes` |
| Hash-chained audit log and tamper detection | `audit::tests::editing_a_record_breaks_the_chain`, `an_unchained_line_appended_after_the_chain_is_a_break`, `a_record_with_partial_chain_fields_is_a_break`, `aegis-cli/tests/audit_chain.rs` |
| Declared privileges and advisory probe | `registry::tests::declared_privileges_round_trip_and_duplicates_are_rejected`, the `Privileges` section of `aegis doctor` |
| Whole process tree terminated on timeout/interrupt | `runner::tests::timeout_kills_the_whole_process_group` (Unix) |
| A descendant holding an inherited pipe cannot hang a finished run | `runner::tests::a_descendant_holding_the_pipe_does_not_hang_the_run` (Unix) |
| Evidence and reports redact credentials | `redact::tests::*`, `aegis-report` `reports_redact_credentials_in_evidence`, `registry::tests::literal_credentials_are_rejected_before_a_run`, `scope::tests::sanitizing_removes_credentials_even_from_a_refused_target` |
| Optional bubblewrap sandbox builds a correct argument vector | `runner::tests::bubblewrap_wraps_the_original_plan` (Linux), `bubblewrap_is_refused_outside_linux` |

The sandbox plan is covered by unit tests; a real `bwrap` run is deliberately
not part of CI because GitHub's default runner does not install bubblewrap and
some distributions restrict unprivileged user namespaces. It remains an
operator-installed, optional layer, not a test prerequisite.

## Reproducing the gate

```bash
make check                                   # fmt, clippy, tests
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
aegis tools validate
aegis doctor
```

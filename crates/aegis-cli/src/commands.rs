//! Command implementations.
//!
//! Every path that spawns a process goes through [`Execution`], which enforces
//! the scope guard first, records the plan, captures evidence and normalizes
//! the output. Commands themselves stay small: load context, call the engine,
//! print a summary and choose an exit code.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use aegis_core::audit::AuditLog;
use aegis_core::model::{
    Artifact, Asset, AssetKind, Host, PacketFlow, Platform, RunStatus, Service, Severity, ToolRun,
};
use aegis_core::params::ParamSource;
use aegis_core::registry::{
    OutputFormat, PlaceholderKind, RateLimit, RiskLevel, ToolManifest, ToolProfile,
};
use aegis_core::runner::{self, CommandPlan, RunOutcome};
use aegis_core::scope::{
    normalize_domain, sanitize_target, AuthorizedTarget, DenialReason, ScopeGuard,
};
use aegis_core::workflow::WorkflowStep;
use aegis_core::{
    Config, Lang, Limiter, Privilege, PrivilegeStatus, Redactor, Sandbox, StepState, TargetScope,
    Workflow, WorkflowRun, WorkflowState,
};
use aegis_db::Store;
use aegis_parsers::{
    parse_output, parse_profile_output_with, ExternalRunner, ParseContext, ParseOutput,
};
use chrono::Utc;

use crate::app::App;
use crate::cli::{
    AuditCommand, Cli, Command, EngagementCommand, InitArgs, PcapArgs, PcapCommand, ReportArgs,
    ReportFormat, ResultsCommand, RunArgs, ScopeCommand, SeedArgs, TargetsArgs, ToolsCommand,
    WorkflowCommand,
};
use crate::error::CliError;
use crate::style;
use crate::tui;
use aegis_report::{
    render_findings_csv, render_findings_json, render_findings_sarif, render_html, render_markdown,
    ReportData,
};

/// Prefix stored in `ToolRun::error` when `allow_binaries` refuses a tool.
const ALLOW_LIST_REFUSAL: &str = "allow_binaries:";
/// Prefix stored in `ToolRun::error` when the risk gate refuses a profile.
const RISK_GATE_REFUSAL: &str = "risk_gate:";
/// Prefix stored in `ToolRun::error` when `--lab-safe` refuses a profile.
const LAB_SAFE_REFUSAL: &str = "lab_safe:";
/// `source_tool` of a row written by `aegis seed`.
const SEED_TOOL: &str = "aegis-seed";
/// Id prefix of a seeded service: deterministic, and the marker `--clear` uses.
const SEED_SERVICE_PREFIX: &str = "seed-svc-";

const EXIT_OK: u8 = 0;
const EXIT_CONFIG: u8 = 2;
const EXIT_SCOPE: u8 = 3;
const EXIT_RUN: u8 = 4;
const EXIT_INTERRUPTED: u8 = 130;

/// A manifest shipped as a starting point by `aegis init`.
const DEMO_MANIFEST: &str = include_str!("../../../manifests/tools/02_network_discovery/nmap.yaml");

/// Routes a parsed command line to its implementation.
pub fn dispatch(cli: Cli) -> Result<ExitCode, CliError> {
    let app = App::load(cli.config, cli.lang)?;
    // Bare `aegis` opens the workbench: the welcome screen, then the
    // dashboard. `aegis tui` is the same dashboard without the greeting.
    let code = match cli.command {
        None => tui::run(&app, true)?,
        Some(Command::Tui) => tui::run(&app, false)?,
        Some(Command::Init(args)) => init(&app, args)?,
        Some(Command::Engagement { command }) => engagement(&app, command)?,
        Some(Command::Doctor) => doctor(&app)?,
        Some(Command::Audit { command }) => audit(&app, command)?,
        Some(Command::Scope { command }) => scope(&app, command)?,
        Some(Command::Tools { command }) => tools(&app, command)?,
        Some(Command::Run(args)) => run(&app, args)?,
        Some(Command::Targets(args)) => targets(&app, args)?,
        Some(Command::Seed(args)) => seed(&app, args)?,
        Some(Command::Workflow { command }) => workflow(&app, command)?,
        Some(Command::Pcap(args)) => pcap(&app, args)?,
        Some(Command::Report(args)) => report(&app, args)?,
        Some(Command::Stats) => stats(&app)?,
        Some(Command::Results { command }) => results(&app, command)?,
    };
    Ok(ExitCode::from(code))
}

fn init(app: &App, args: InitArgs) -> Result<u8, CliError> {
    create_engagement(app, &args.engagement, None, args.force)
}

fn engagement(app: &App, command: EngagementCommand) -> Result<u8, CliError> {
    match command {
        EngagementCommand::Create(args) => {
            create_engagement(app, &args.name, Some(&args.platform), args.force)
        }
    }
}

/// Shared implementation of `init` and `engagement create`.
fn create_engagement(
    app: &App,
    engagement: &str,
    platform: Option<&str>,
    force: bool,
) -> Result<u8, CliError> {
    let mut config = app.config.clone();
    // `--lang` is global; persist the active language so later runs and
    // reports keep it without repeating the flag.
    config.language = app.lang;
    if let Some(platform) = platform {
        config.platform = Some(platform.to_string());
    }
    if app.config_path.is_file() && !force {
        println!("{} {}", style::warn(), app.t("config.exists"));
    } else {
        config.save(&app.config_path)?;
        println!(
            "{} {} {}",
            style::info(),
            app.t("config.created"),
            app.config_path.display()
        );
    }

    let scope_path = app.resolve(&config.scope_path);
    let mut scope = TargetScope::new(
        engagement,
        "replace with the person who signed the rules of engagement",
    );
    scope.allow_cidr("192.0.2.0/24")?;

    for directory in [
        config.data_dir.as_str(),
        config.manifests_dir.as_str(),
        config.workflows_dir.as_str(),
        config.reports_dir.as_str(),
    ] {
        let path = app.resolve(directory);
        create_dir(&path)?;
    }
    create_dir(&app.runs_dir())?;

    if !scope_path.is_file() || force {
        let json = serde_json::to_string_pretty(&scope)
            .map_err(|error| CliError::Message(format!("cannot serialize scope: {error}")))?;
        write_file(&scope_path, format!("{json}\n").as_bytes())?;
        println!("{} {}", style::info(), scope_path.display());
    }

    // The demo manifest exists for an empty catalog only. Writing it next to a
    // reviewed `nmap` manifest would duplicate the tool id.
    let demo_tool = app.resolve(&config.manifests_dir).join("nmap.yaml");
    let catalog_has_nmap = app
        .registry()
        .map(|registry| registry.get("nmap").is_some())
        .unwrap_or(true);
    if !catalog_has_nmap && !demo_tool.is_file() {
        write_file(&demo_tool, DEMO_MANIFEST.as_bytes())?;
        println!("{} {}", style::info(), demo_tool.display());
    }

    println!();
    println!("{}", style::heading("Next steps"));
    println!(
        "  1. Edit {} and list only authorized targets.",
        scope_path.display()
    );
    println!("  2. Run `aegis doctor` to see which tools are installed.");
    println!("  3. Try `aegis run nmap --profile top1000 --target 192.0.2.10 --dry-run`.");
    Ok(EXIT_OK)
}

/// The doctor report from the handbook: one marker column, one bilingual
/// label per check and a detail that is either a path or a fix command.
fn doctor(app: &App) -> Result<u8, CliError> {
    println!(
        "{} {}",
        style::heading(&format!("[AegisForge v{}]", env!("CARGO_PKG_VERSION"))),
        bilingual(app, "Diagnostyka środowiska", "Environment Diagnostics")
    );
    println!("{}", "-".repeat(78));
    let mut warnings = 0usize;

    let store_label = bilingual(app, "Magazyn danych (redb)", "Embedded store (redb)");
    match app.store() {
        Ok(store) => doctor_ok(
            &store_label,
            &format!(
                "{} (v{})",
                display_path(&app.resolve(&app.config.db_path)),
                store.schema_version()
            ),
        ),
        Err(error) => {
            warnings += 1;
            doctor_fail(&store_label, &error.to_string());
        }
    }

    let registry = app.registry();
    match &registry {
        Ok(registry) => {
            let categories = registry.categories().len();
            doctor_ok(
                &bilingual(app, "Załadowane manifesty", "Manifests"),
                &bilingual(
                    app,
                    &format!("{} narzędzi w {} kategoriach", registry.len(), categories),
                    &format!("{} tools in {} categories", registry.len(), categories),
                ),
            );
        }
        Err(error) => {
            warnings += 1;
            doctor_fail(
                &bilingual(app, "Załadowane manifesty", "Manifests"),
                &error.to_string(),
            );
        }
    }

    // The built-in reader is compiled into the binary, so the engine is
    // always there; `pcap inspect --use-tshark` is covered by the tshark
    // tool check below.
    doctor_ok(
        &bilingual(app, "Silnik PCAP (natywny)", "Native PCAP"),
        &bilingual(
            app,
            "Aktywny (silnik Rust zero-copy)",
            "Active (Rust zero-copy engine)",
        ),
    );

    let rate = if app.config.requests_per_second == 0 {
        bilingual(app, "bez limitu startów/s", "no process-start limit/s")
    } else {
        bilingual(
            app,
            &format!("{} startów/s", app.config.requests_per_second),
            &format!("{} starts/s", app.config.requests_per_second),
        )
    };
    doctor_ok(
        &bilingual(app, "Limity", "Limits"),
        &format!(
            "{}: {}, {}: {}",
            bilingual(app, "współbieżność", "concurrency"),
            app.config.max_concurrency,
            bilingual(app, "tempo", "rate"),
            rate
        ),
    );

    match app.config.sandbox {
        Sandbox::Off => doctor_ok(
            &bilingual(app, "Piaskownica", "Sandbox"),
            &bilingual(
                app,
                "wyłączona; bezpośredni runner bez powłoki",
                "off; direct shell-free runner",
            ),
        ),
        Sandbox::Bubblewrap => match runner::find_in_path("bwrap") {
            Some(path) => doctor_ok(
                &bilingual(app, "Piaskownica", "Sandbox"),
                &format!("bubblewrap ({})", display_path(&path)),
            ),
            None => {
                warnings += 1;
                doctor_fail(
                    &bilingual(app, "Piaskownica", "Sandbox"),
                    &bilingual(
                        app,
                        "bubblewrap włączony, ale `bwrap` nie ma w PATH; zainstaluj bubblewrap albo ustaw sandbox = \"off\"",
                        "bubblewrap is enabled but `bwrap` is not on PATH; install bubblewrap or set sandbox = \"off\"",
                    ),
                );
            }
        },
    };

    if let Ok(registry) = &registry {
        let mut binaries: BTreeMap<String, (usize, &ToolManifest)> = BTreeMap::new();
        for tool in registry.iter() {
            binaries
                .entry(tool.binary.clone())
                .and_modify(|entry| entry.0 += 1)
                .or_insert((1, tool));
        }
        // Two passes: the heading needs the totals, and the rows put every
        // installed binary before the missing ones so the fix list is last.
        let mut found = Vec::new();
        let mut absent = Vec::new();
        for (binary, (count, manifest)) in binaries {
            match runner::find_in_path(&binary) {
                Some(path) => {
                    let version = runner::version_line(&runner::version_plan_with(
                        &binary,
                        &manifest.version_arg,
                    ));
                    found.push((binary, count, path, version, manifest.version_arg.clone()));
                }
                None => absent.push((binary, count, manifest)),
            }
        }
        let installed: usize = found.iter().map(|(_, count, ..)| count).sum();
        let missing: usize = absent.iter().map(|(_, count, _)| count).sum();
        println!();
        println!(
            "{} {}",
            style::heading(&bilingual(app, "Narzędzia", "Tools")),
            style::dim(&bilingual(
                app,
                &format!("{installed} zainstalowanych, {missing} brakujących"),
                &format!("{installed} installed, {missing} missing"),
            ))
        );
        for (binary, count, path, version, version_arg) in found {
            let label = tool_label(&binary, count);
            match version {
                Some(version) => doctor_ok(&label, &format!("{} ({version})", display_path(&path))),
                None => {
                    warnings += 1;
                    doctor_miss(
                        &label,
                        &bilingual(
                            app,
                            &format!(
                                "{} — `{version_arg}` nie odpowiada; czy to właściwe narzędzie?",
                                display_path(&path)
                            ),
                            &format!(
                                "{} — `{version_arg}` failed; is this the right tool?",
                                display_path(&path)
                            ),
                        ),
                    );
                }
            }
        }
        for (binary, count, manifest) in absent {
            warnings += 1;
            let label = tool_label(&binary, count);
            let detail = match manifest.install.as_ref().and_then(|hints| hints.hint()) {
                Some(hint) => format!("{} {hint}", app.t("doctor.missing")),
                None => app.t("doctor.missing_plain").to_string(),
            };
            doctor_miss(&label, &detail);
        }

        // Declared privileges are advisory: a binary may hold file
        // capabilities or be setuid, which this process cannot see.
        let mut required: BTreeMap<Privilege, Vec<&str>> = BTreeMap::new();
        for tool in registry.iter() {
            for privilege in &tool.privileges {
                required.entry(*privilege).or_default().push(&tool.id);
            }
        }
        if !required.is_empty() {
            println!();
            println!(
                "{}",
                style::heading(&bilingual(app, "Uprawnienia", "Privileges"))
            );
            for (privilege, tools) in required {
                let tools = tools.join(", ");
                match privilege.check() {
                    PrivilegeStatus::Granted => doctor_ok(
                        privilege.as_str(),
                        &bilingual(
                            app,
                            &format!("wymagane przez {tools} — dostępne w tym procesie"),
                            &format!("required by {tools} — granted to this process"),
                        ),
                    ),
                    PrivilegeStatus::Denied => {
                        warnings += 1;
                        doctor_miss(
                            privilege.as_str(),
                            &bilingual(
                                app,
                                &format!(
                                    "wymagane przez {tools} — brak w tym procesie; narzędzie może działać wolniej lub odmówić"
                                ),
                                &format!(
                                    "required by {tools} — not granted to this process; the tool may fall back or refuse"
                                ),
                            ),
                        );
                    }
                    PrivilegeStatus::Unknown { reason } => {
                        warnings += 1;
                        doctor_miss(
                            privilege.as_str(),
                            &bilingual(
                                app,
                                &format!("wymagane przez {tools} — nie można sprawdzić ({reason})"),
                                &format!("required by {tools} — cannot verify here ({reason})"),
                            ),
                        );
                    }
                }
            }
        }
    }

    println!();
    doctor_ok(
        &bilingual(app, "Konfiguracja", "Configuration"),
        &format!(
            "{} ({})",
            display_path(&app.config_path),
            if app.config_path.is_file() {
                bilingual(app, "wczytana", "loaded")
            } else {
                bilingual(app, "wartości domyślne", "defaults")
            }
        ),
    );

    if !app.config.allow_binaries.is_empty() {
        doctor_ok(
            &bilingual(app, "Lista dozwolonych", "Binary allow-list"),
            &bilingual(
                app,
                &format!(
                    "{} binarek; pozostałe manifesty są odrzucane",
                    app.config.allow_binaries.len()
                ),
                &format!(
                    "{} binaries; every other manifest is refused",
                    app.config.allow_binaries.len()
                ),
            ),
        );
    }

    match app.scope() {
        Ok(guard) => doctor_ok(
            &bilingual(app, "Zakres zaangażowania", "Engagement scope"),
            &bilingual(
                app,
                &format!(
                    "{} reguł · {}",
                    guard.rule_count(),
                    guard.scope().engagement
                ),
                &format!(
                    "{} rules · {}",
                    guard.rule_count(),
                    guard.scope().engagement
                ),
            ),
        ),
        Err(error) => {
            warnings += 1;
            doctor_fail(
                &bilingual(app, "Zakres zaangażowania", "Engagement scope"),
                &error.to_string(),
            );
        }
    }

    match app.workflows() {
        Ok(workflows) => doctor_ok(
            &bilingual(app, "Workflowy", "Workflows"),
            &bilingual(
                app,
                &format!("{} dostępnych", workflows.len()),
                &format!("{} available", workflows.len()),
            ),
        ),
        Err(error) => {
            warnings += 1;
            doctor_fail(
                &bilingual(app, "Workflowy", "Workflows"),
                &error.to_string(),
            );
        }
    }

    println!();
    if warnings == 0 {
        println!(
            "{} {}",
            style::ok(),
            bilingual(app, "Wszystko gotowe.", "Everything looks ready.")
        );
    } else {
        println!(
            "{} {}",
            style::miss(),
            bilingual(
                app,
                &format!("{warnings} spraw(y) do przejrzenia — brakujące narzędzia nie są błędem."),
                &format!("{warnings} item(s) need attention — missing tools are not fatal."),
            )
        );
    }
    Ok(EXIT_OK)
}

/// Column width of the `[OK]`/`[MISS]`/`[FAIL]` marker.
const DOCTOR_MARK_WIDTH: usize = 7;

/// Column width of the doctor label, so every `:` lines up.
const DOCTOR_LABEL_WIDTH: usize = 35;

/// Renders one doctor row; the marker is padded by its plain width so the
/// label column stays aligned even when the marker is coloured.
fn doctor_row(plain: &str, marker: String, label: &str, detail: &str) -> String {
    let padding = " ".repeat(DOCTOR_MARK_WIDTH.saturating_sub(plain.len()));
    format!(
        "{marker}{padding}{label:<width$} : {detail}",
        width = DOCTOR_LABEL_WIDTH
    )
}

fn doctor_ok(label: &str, detail: &str) {
    println!("{}", doctor_row("[OK]", style::ok(), label, detail));
}

fn doctor_miss(label: &str, detail: &str) {
    println!("{}", doctor_row("[MISS]", style::miss(), label, detail));
}

fn doctor_fail(label: &str, detail: &str) {
    println!("{}", doctor_row("[FAIL]", style::fail(), label, detail));
}

/// Recomputes the audit hash chain and reports the first broken record.
fn audit(app: &App, command: AuditCommand) -> Result<u8, CliError> {
    match command {
        AuditCommand::Verify => {
            let log = app.audit();
            let verified = log.verify()?;
            println!(
                "{} {}",
                style::heading(app.t("audit.header")),
                display_path(log.path())
            );
            if verified.records == 0 {
                println!("{} {}", style::info(), app.t("audit.empty"));
                return Ok(EXIT_OK);
            }
            println!("  {} {}", verified.records, app.t("audit.records"));
            if verified.legacy > 0 {
                println!("  {} {}", verified.legacy, app.t("audit.legacy"));
            }
            if verified.valid {
                println!("{} {}", style::ok(), app.t("audit.ok"));
                Ok(EXIT_OK)
            } else {
                println!(
                    "{} {} (line {})",
                    style::fail(),
                    app.t("audit.broken"),
                    verified.broken_at.unwrap_or_default()
                );
                if let Some(reason) = verified.reason {
                    println!("  {reason}");
                }
                Ok(EXIT_CONFIG)
            }
        }
    }
}

/// A label in the active language; `pl-en` keeps both halves, like the
/// handbook's `aegis doctor` sample.
fn bilingual(app: &App, pl: &str, en: &str) -> String {
    match app.lang {
        Lang::Pl => pl.to_string(),
        Lang::En => en.to_string(),
        Lang::PlEn => format!("{pl} / {en}"),
    }
}

/// Renders a path with the home directory shortened to `~`.
fn display_path(path: &Path) -> String {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    if let Some(home) = home {
        if let Ok(rest) = path.strip_prefix(&home) {
            let rest = rest.display().to_string().replace('\\', "/");
            return if rest.is_empty() {
                "~".to_string()
            } else {
                format!("~/{rest}")
            };
        }
    }
    path.display().to_string()
}

/// Binary name plus the manifest count when one binary backs several tools.
fn tool_label(binary: &str, count: usize) -> String {
    if count > 1 {
        format!("{binary} ({count} tools)")
    } else {
        binary.to_string()
    }
}

fn scope(app: &App, command: ScopeCommand) -> Result<u8, CliError> {
    let guard = app.scope()?;
    match command {
        ScopeCommand::Show => {
            let scope = guard.scope();
            println!("{}", style::heading(app.t("scope.header")));
            println!("  engagement  {}", scope.engagement);
            println!("  authorized  {}", scope.authorized_by);
            match scope.expires_at {
                Some(expires) => println!("  expires     {}", expires.to_rfc3339()),
                None => println!("  expires     no expiry recorded"),
            }
            println!("  rules       {}", guard.rule_count());
            for cidr in &scope.cidrs {
                println!("    cidr    {cidr}");
            }
            for ip in &scope.ips {
                println!("    ip      {ip}");
            }
            for domain in &scope.domains {
                println!("    domain  {domain}");
            }
            for cidr in &scope.deny_cidrs {
                println!("    deny-cidr    {cidr}");
            }
            for ip in &scope.deny_ips {
                println!("    deny-ip      {ip}");
            }
            for domain in &scope.deny_domains {
                println!("    deny-domain  {domain}");
            }
            if guard.rule_count() == 0 {
                println!("  {}", app.t("scope.no_rules"));
            }
            Ok(EXIT_OK)
        }
        ScopeCommand::Check { target } => match guard.authorize(&target) {
            Ok(authorized) => {
                let pinned = pinned_summary(&authorized);
                app.audit().record(
                    "scope.allow",
                    &target,
                    &format!("rule={} pinned={pinned}", authorized.rule()),
                )?;
                println!(
                    "{} {} — {} ({}){}",
                    style::allow(),
                    authorized.decision_target(),
                    app.t("scope.allowed"),
                    authorized.rule(),
                    if pinned.is_empty() {
                        String::new()
                    } else {
                        format!(" · pinned {pinned}")
                    }
                );
                Ok(EXIT_OK)
            }
            Err(denied) => {
                let reason = denied.reason().unwrap_or(DenialReason::Invalid);
                app.audit().record("scope.deny", &target, reason.as_str())?;
                let key = match reason {
                    DenialReason::Empty => "scope.denied.empty",
                    DenialReason::Expired => "scope.denied.expired",
                    DenialReason::Invalid => "scope.denied.invalid",
                    DenialReason::NotListed => "scope.denied.not_listed",
                    DenialReason::DeniedByRule => "scope.denied.denied_by_rule",
                    DenialReason::Unresolved => "scope.denied.unresolved",
                    DenialReason::ResolvedOutsideScope => "scope.denied.resolved_outside_scope",
                };
                println!("{} {} — {}", style::deny(), denied.target(), app.t(key));
                Ok(EXIT_SCOPE)
            }
        },
        ScopeCommand::Add { target } => update_scope(app, &target, true),
        ScopeCommand::Deny { target } => update_scope(app, &target, false),
    }
}

/// One rule accepted by `aegis scope add` and `aegis scope deny`.
enum ScopeRule {
    Cidr(ipnet::IpNet),
    Ip(IpAddr),
    Domain(String),
}

impl ScopeRule {
    fn parse(raw: &str) -> Result<ScopeRule, String> {
        let trimmed = raw.trim();
        if let Ok(net) = trimmed.parse::<ipnet::IpNet>() {
            return Ok(ScopeRule::Cidr(net));
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Ok(ScopeRule::Ip(ip));
        }
        normalize_domain(trimmed)
            .map(ScopeRule::Domain)
            .map_err(|error| format!("{raw:?} is not an address, network or domain: {error}"))
    }

    fn label(&self) -> String {
        match self {
            ScopeRule::Cidr(net) => format!("cidr:{net}"),
            ScopeRule::Ip(ip) => format!("ip:{ip}"),
            ScopeRule::Domain(domain) => format!("domain:{domain}"),
        }
    }

    /// Adds the rule on the allow or deny side; false when already present.
    fn apply(&self, scope: &mut TargetScope, allow: bool) -> bool {
        match self {
            ScopeRule::Cidr(net) => push_unique(
                if allow {
                    &mut scope.cidrs
                } else {
                    &mut scope.deny_cidrs
                },
                *net,
            ),
            ScopeRule::Ip(ip) => push_unique(
                if allow {
                    &mut scope.ips
                } else {
                    &mut scope.deny_ips
                },
                *ip,
            ),
            ScopeRule::Domain(domain) => push_unique(
                if allow {
                    &mut scope.domains
                } else {
                    &mut scope.deny_domains
                },
                domain.clone(),
            ),
        }
    }
}

fn push_unique<T: PartialEq>(rules: &mut Vec<T>, rule: T) -> bool {
    if rules.contains(&rule) {
        return false;
    }
    rules.push(rule);
    true
}

/// Applies one allow or deny rule and rewrites the engagement file.
fn update_scope(app: &App, raw: &str, allow: bool) -> Result<u8, CliError> {
    let rule = match ScopeRule::parse(raw) {
        Ok(rule) => rule,
        Err(message) => {
            println!("{} {message}", style::deny());
            return Ok(EXIT_CONFIG);
        }
    };
    let path = app.resolve(&app.config.scope_path);
    let text = std::fs::read_to_string(&path).map_err(|source| CliError::Io {
        path: path.clone(),
        source,
    })?;
    let mut scope: TargetScope = serde_json::from_str(&text).map_err(|source| CliError::Json {
        path: path.clone(),
        source,
    })?;
    let added = rule.apply(&mut scope, allow);
    let encoded = serde_json::to_string_pretty(&scope)
        .map_err(|error| CliError::Message(format!("cannot serialize scope: {error}")))?;
    write_file(&path, format!("{encoded}\n").as_bytes())?;
    app.audit().record(
        if allow { "scope.allow" } else { "scope.deny" },
        &rule.label(),
        if added { "added" } else { "present" },
    )?;
    println!(
        "{} {} — {} {}",
        if allow { style::allow() } else { style::deny() },
        rule.label(),
        if added {
            "added to"
        } else {
            "already listed in"
        },
        path.display()
    );
    Ok(EXIT_OK)
}

fn tools(app: &App, command: ToolsCommand) -> Result<u8, CliError> {
    match command {
        ToolsCommand::Validate => {
            let started = std::time::Instant::now();
            match app.registry() {
                Ok(registry) => {
                    println!(
                        "{} {} manifests / {} profiles valid in {} ms",
                        style::allow(),
                        registry.len(),
                        registry.profile_count(),
                        started.elapsed().as_millis()
                    );
                    for (category, count) in registry.categories() {
                        println!("  {category:<24} {count}");
                    }
                    Ok(EXIT_OK)
                }
                Err(error) => {
                    println!("{} {error}", style::deny());
                    Ok(EXIT_CONFIG)
                }
            }
        }
        ToolsCommand::List {
            phase,
            category,
            installed,
            json,
        } => {
            let registry = app.registry()?;
            let mut available: BTreeMap<String, bool> = BTreeMap::new();
            for tool in registry.iter() {
                available
                    .entry(tool.binary.clone())
                    .or_insert_with(|| runner::find_in_path(&tool.binary).is_some());
            }
            let selected: Vec<&ToolManifest> = registry
                .iter()
                .filter(|tool| phase.map(|phase| tool.phase == phase).unwrap_or(true))
                .filter(|tool| {
                    category
                        .as_ref()
                        .map(|category| tool.category.eq_ignore_ascii_case(category))
                        .unwrap_or(true)
                })
                .filter(|tool| !installed || available.get(&tool.binary).copied().unwrap_or(false))
                .collect();
            if json {
                let encoded = serde_json::to_string_pretty(&selected)
                    .map_err(|error| CliError::Message(format!("cannot encode tools: {error}")))?;
                println!("{encoded}");
                return Ok(EXIT_OK);
            }
            if selected.is_empty() {
                println!("{}", app.t("tools.none"));
                return Ok(EXIT_OK);
            }
            println!(
                "{:<5} {:<16} {:<20} {:<7} {:<9} {:<22} {}",
                style::heading("PHASE"),
                style::heading("ID"),
                style::heading("CATEGORY"),
                style::heading("RISK"),
                style::heading("INSTALLED"),
                style::heading("PROFILES"),
                style::heading("BINARY")
            );
            for tool in selected {
                let state = if available.get(&tool.binary).copied().unwrap_or(false) {
                    "yes"
                } else {
                    "missing"
                };
                println!(
                    "{:<5} {:<16} {:<20} {:<7} {:<9} {:<22} {}",
                    tool.phase,
                    tool.id,
                    tool.category,
                    tool.risk_level.as_str(),
                    state,
                    profile_label(tool),
                    tool.binary
                );
            }
            Ok(EXIT_OK)
        }
        ToolsCommand::Show { id } => {
            let registry = app.registry()?;
            let tool = registry.require(&id)?;
            let yaml = serde_yaml::to_string(tool)?;
            println!("{yaml}");
            Ok(EXIT_OK)
        }
        ToolsCommand::Schema { out } => {
            let schema = ToolManifest::json_schema();
            let text = serde_json::to_string_pretty(&schema).map_err(|error| {
                CliError::Message(format!("cannot encode the manifest schema: {error}"))
            })?;
            match out {
                Some(path) => {
                    let path = app.absolute(path);
                    if let Some(parent) = path.parent() {
                        create_dir(parent)?;
                    }
                    write_file(&path, format!("{text}\n").as_bytes())?;
                    println!("{} manifest schema {}", style::info(), path.display());
                }
                None => println!("{text}"),
            }
            Ok(EXIT_OK)
        }
    }
}

struct Execution<'a> {
    config: &'a Config,
    scope: Option<&'a ScopeGuard>,
    store: &'a Store,
    audit: &'a AuditLog,
    limiter: &'a Limiter,
    wordlist: Option<PathBuf>,
    pcap: Option<PathBuf>,
    dry_run: bool,
    confirm: bool,
    lab_safe: bool,
}

struct Executed {
    run: ToolRun,
    parsed: ParseOutput,
    output_path: Option<PathBuf>,
    /// i18n key for a note about normalization, when the tool produced output
    /// that did not become records.
    notice: Option<&'static str>,
}

/// How one run of a profile is requested.
#[derive(Clone, Copy)]
struct RunRequest<'a> {
    /// Records the run covers: empty for local analysis and for a requested
    /// target, one for a single target, many for a page the profile reads from
    /// a file.
    page: &'a [AuthorizedTarget],
    /// Target as written into the run record and the audit line.
    target: &'a str,
    /// Directory the evidence tree grows under.
    base_dir: &'a Path,
    /// Placeholder values supplied by a workflow step.
    overrides: &'a BTreeMap<String, String>,
    /// One record of a per-record step: that record, not the store query, is
    /// the page a param source would otherwise produce.
    consumed: bool,
}

/// Runs tier C normalizers under the workspace sandbox and limiter.
///
/// The scanner's own permit is released before parsing starts, so a normalizer
/// cannot deadlock against a `max_concurrency` of one, and the normalizer takes
/// the same tool slot a second scan of that tool would.
struct SandboxedNormalizer<'a> {
    sandbox: Sandbox,
    writable: Vec<PathBuf>,
    limiter: &'a Limiter,
    tool: &'a str,
    limit: Option<RateLimit>,
}

impl ExternalRunner for SandboxedNormalizer<'_> {
    fn run(
        &self,
        plan: &CommandPlan,
        payload: &[u8],
        timeout: Duration,
    ) -> Result<RunOutcome, String> {
        let _permit = self.limiter.acquire(self.tool, self.limit.as_ref());
        runner::run_with_input_sandboxed(plan, timeout, payload, self.sandbox, &self.writable)
            .map_err(|error| error.to_string())
    }
}

impl Execution<'_> {
    /// Authorizes a requested target and executes the profile.
    fn execute(
        &self,
        manifest: &ToolManifest,
        profile_name: &str,
        target: &str,
        base_dir: &Path,
        overrides: &BTreeMap<String, String>,
    ) -> Result<Executed, CliError> {
        let (_, profile) = manifest.profile(Some(profile_name))?;
        // URL credentials are stripped before the target reaches an audit line,
        // a run record or a refusal message; the host is unchanged.
        let target = sanitize_target(target);
        if !manifest.requires_scope_for(profile) {
            // Local evidence analysis: nothing leaves the machine, so there is
            // no network target for the scope guard to authorize.
            return self.execute_inner(
                manifest,
                profile_name,
                &RunRequest {
                    page: &[],
                    target: &target,
                    base_dir,
                    overrides,
                    consumed: false,
                },
            );
        }
        let guard = self.scope.ok_or_else(|| {
            CliError::Message(format!(
                "{} needs an engagement scope; run `aegis init` first",
                manifest.id
            ))
        })?;
        let detail = format!("{}:{} -> {target}", manifest.id, profile_name);
        match guard.authorize(&target) {
            Ok(authorized) => {
                self.audit.record(
                    "scope.allow",
                    &detail,
                    &format!(
                        "rule={} pinned={}",
                        authorized.rule(),
                        pinned_summary(&authorized)
                    ),
                )?;
                self.execute_authorized(
                    manifest,
                    profile_name,
                    &authorized,
                    base_dir,
                    overrides,
                    false,
                )
            }
            Err(denied) => {
                let reason = denied.reason().unwrap_or(DenialReason::Invalid);
                self.audit.record("scope.deny", &detail, reason.as_str())?;
                self.blocked_run(
                    manifest,
                    &target,
                    reason.as_str(),
                    &format!("{detail} ({})", reason.as_str()),
                )
            }
        }
    }

    /// Executes a profile whose target already passed the scope guard.
    ///
    /// This is the only path that renders `{target}`: it substitutes the
    /// verified address (or appends the declared resolve mapping), so the
    /// tool never performs a second, independent DNS lookup.
    ///
    /// `consumed` marks a run that is one record of a per-record step. Such a
    /// run takes its input from that record, so a param `source` is not
    /// resolved: the record, not the store-wide query, is the page.
    fn execute_authorized(
        &self,
        manifest: &ToolManifest,
        profile_name: &str,
        authorized: &AuthorizedTarget,
        base_dir: &Path,
        overrides: &BTreeMap<String, String>,
        consumed: bool,
    ) -> Result<Executed, CliError> {
        self.execute_inner(
            manifest,
            profile_name,
            &RunRequest {
                page: std::slice::from_ref(authorized),
                target: authorized.original(),
                base_dir,
                overrides,
                consumed,
            },
        )
    }

    /// Executes a profile once over a page of authorized targets.
    ///
    /// The page reaches the tool as one file, so a bulk profile costs one
    /// process for the whole page instead of one process per record. Every
    /// line already passed the scope guard when the page was collected.
    fn execute_page(
        &self,
        manifest: &ToolManifest,
        profile_name: &str,
        page: &[AuthorizedTarget],
        base_dir: &Path,
        overrides: &BTreeMap<String, String>,
    ) -> Result<Executed, CliError> {
        let target = match page {
            [] => {
                return Err(CliError::Message(format!(
                    "{} pages a step but the page is empty",
                    manifest.id
                )))
            }
            [only] => only.original().to_string(),
            _ => format!("page of {} targets", page.len()),
        };
        self.execute_inner(
            manifest,
            profile_name,
            &RunRequest {
                page,
                target: &target,
                base_dir,
                overrides,
                consumed: true,
            },
        )
    }

    /// Records a refusal without spawning anything.
    fn blocked_run(
        &self,
        manifest: &ToolManifest,
        target: &str,
        reason: &str,
        detail: &str,
    ) -> Result<Executed, CliError> {
        let mut run = ToolRun::planned(manifest.id.clone(), target);
        run.finish(RunStatus::Blocked, None, Some(reason.to_string()));
        self.store.save_run(&run)?;
        self.audit.record("run.blocked", detail, reason)?;
        Ok(Executed {
            run,
            parsed: ParseOutput::default(),
            output_path: None,
            notice: None,
        })
    }

    fn execute_inner(
        &self,
        manifest: &ToolManifest,
        profile_name: &str,
        request: &RunRequest<'_>,
    ) -> Result<Executed, CliError> {
        let RunRequest {
            page,
            target,
            base_dir,
            overrides,
            consumed,
        } = *request;
        // One record behaves exactly like a single authorized target; a longer
        // page has no `{target}` to render, so the profile must read the file.
        let single = match page {
            [only] => Some(only),
            _ => None,
        };
        let (_, profile) = manifest.profile(Some(profile_name))?;
        let risk = manifest.risk_for(profile);
        let mut run = ToolRun::planned(manifest.id.clone(), target);
        let detail = format!("{}:{} -> {}", manifest.id, profile_name, target);

        if !self.dry_run && self.lab_safe && risk == RiskLevel::High {
            return self.blocked_run(
                manifest,
                target,
                &format!(
                    "{LAB_SAFE_REFUSAL} {} is high risk; lab-safe mode refuses intrusive profiles",
                    manifest.id
                ),
                &detail,
            );
        }
        if !self.dry_run && !self.confirm && risk.needs_confirmation() {
            return self.blocked_run(
                manifest,
                target,
                &format!(
                    "{RISK_GATE_REFUSAL} {} is {} risk; pass --confirm to run it",
                    manifest.id,
                    risk.as_str()
                ),
                &detail,
            );
        }

        if !self.config.binary_allowed(&manifest.binary) {
            run.finish(
                RunStatus::Blocked,
                None,
                Some(format!(
                    "{ALLOW_LIST_REFUSAL} binary {} is not listed in allow_binaries",
                    manifest.binary
                )),
            );
            self.store.save_run(&run)?;
            self.audit
                .record("run.blocked", &detail, "binary not allowed")?;
            return Ok(Executed {
                run,
                parsed: ParseOutput::default(),
                output_path: None,
                notice: None,
            });
        }

        // A tier C parser is a second process, so the same allow-list must
        // cover it; otherwise a reviewed tool manifest could smuggle an
        // unreviewed binary in through its normalizer command.
        if let Some(parser) = manifest.external_parser_for(profile) {
            if let Some(command) = parser.command.as_deref() {
                if !self.config.binary_allowed(command) {
                    return self.blocked_run(
                        manifest,
                        target,
                        &format!(
                            "{ALLOW_LIST_REFUSAL} parser binary {command} is not listed in allow_binaries"
                        ),
                        &detail,
                    );
                }
            }
        }

        run.target = single
            .map(|item| item.original().to_string())
            .unwrap_or_else(|| target.to_string());
        let run_dir = base_dir.join(&run.id);
        create_dir(&run_dir)?;

        let mut values: BTreeMap<String, String> = BTreeMap::new();
        if page.is_empty() {
            values.insert("target".to_string(), target.to_string());
        }
        let rate = manifest
            .rate_limit_for(profile)
            .and_then(|limit| limit.requests_per_second)
            .unwrap_or(self.config.requests_per_second);
        if rate > 0 {
            values.insert("rate".to_string(), rate.to_string());
        }
        let output_path = manifest
            .placeholders
            .contains_key("output")
            .then(|| run_dir.join(output_filename(manifest)));
        if let Some(path) = &output_path {
            values.insert("output".to_string(), path.to_string_lossy().into_owned());
        }
        // A param with a `source` is a value, not a promise: it is read from
        // the store and filled into the argument slot that names it, so the
        // manifest never renders a command with a hole in it. This runs before
        // the file block so a resolved page wins over the single target.
        if !consumed {
            let resolved = param_values(
                self.scope, self.store, self.audit, manifest, target, &detail,
            )?;
            inject_params(manifest, &resolved, &run_dir, &mut values)?;
        }
        // A list-style profile reads its targets from a file. The lines come
        // from the records that already passed the guard, so the file holds
        // exactly what the audit trail approved: one line per record, or the
        // single requested target when no record backs this run.
        for (name, placeholder) in &manifest.placeholders {
            if name != "targets_file" && placeholder.kind != PlaceholderKind::TargetsFile {
                continue;
            }
            if values.contains_key(name) {
                // A param source already wrote its page into this slot.
                continue;
            }
            let file_name = if name == "targets_file" {
                "targets.txt".to_string()
            } else {
                format!("{name}.txt")
            };
            let path = run_dir.join(file_name);
            let mut text = String::new();
            if page.is_empty() {
                text.push_str(target);
                text.push('\n');
            }
            // One line per record, in the same form `{target}` would take for
            // this manifest: a pinned profile gets addresses, so the tool does
            // not resolve the page again on its own.
            for item in page {
                text.push_str(&item.tool_target(manifest.target_binding));
                text.push('\n');
            }
            write_file(&path, text.as_bytes())?;
            values.insert(name.clone(), path.to_string_lossy().into_owned());
        }
        if let Some(wordlist) = &self.wordlist {
            let absolute = std::path::absolute(wordlist).unwrap_or_else(|_| wordlist.clone());
            values.insert(
                "wordlist".to_string(),
                absolute.to_string_lossy().into_owned(),
            );
        }
        apply_overrides(manifest, overrides, &mut values)?;
        if manifest.placeholders.contains_key("input_pcap") {
            let capture = self.pcap.as_ref().ok_or_else(|| {
                CliError::Message(format!(
                    "{} reads a capture file; pass --pcap <PATH>",
                    manifest.id
                ))
            })?;
            let absolute = std::path::absolute(capture).unwrap_or_else(|_| capture.clone());
            if !absolute.is_file() {
                return Err(CliError::Message(format!(
                    "capture file {} does not exist",
                    absolute.display()
                )));
            }
            values.insert(
                "input_pcap".to_string(),
                absolute.to_string_lossy().into_owned(),
            );
        }

        let plan = match single {
            Some(only) => manifest.render_authorized(Some(profile_name), only, &values),
            None => manifest.render(Some(profile_name), &values),
        };
        let plan = match plan {
            Ok(plan) => plan,
            Err(aegis_core::ManifestError::BindingUnavailable {
                binding, reason, ..
            }) => {
                let reason = format!("target binding ({binding}): {reason}");
                run.finish(RunStatus::Blocked, None, Some(reason.clone()));
                self.store.save_run(&run)?;
                self.audit.record("run.blocked", &detail, &reason)?;
                return Ok(Executed {
                    run,
                    parsed: ParseOutput::default(),
                    output_path,
                    notice: None,
                });
            }
            Err(error) => return Err(error.into()),
        };
        // The command line is persisted as `command_argv`-style evidence; a
        // secret passed through a workflow input must not survive there.
        let redactor = Redactor::from_env();
        run.command = redactor.text(&plan.display());
        write_file(
            &run_dir.join("command.txt"),
            format!("{}\n", run.command).as_bytes(),
        )?;

        if self.dry_run {
            self.store.save_run(&run)?;
            self.audit.record("run.plan", &detail, "planned")?;
            return Ok(Executed {
                run,
                parsed: ParseOutput::default(),
                output_path,
                notice: None,
            });
        }

        let permit = self
            .limiter
            .acquire(&manifest.id, manifest.rate_limit_for(profile));
        run.mark_running();
        self.store.save_run(&run)?;
        self.audit.record("run.start", &detail, "running")?;

        let timeout = Duration::from_secs(
            manifest
                .timeout_for(profile)
                .min(self.config.max_runtime_secs),
        );
        // Tools may write only into the evidence tree this run owns. Binding
        // all of `data_dir` would also hand the child the audit log and the
        // database, the two files the chain and the store depend on.
        let writable = [base_dir.to_path_buf()];
        let outcome = match runner::run_sandboxed(&plan, timeout, self.config.sandbox, &writable) {
            Ok(outcome) => outcome,
            Err(error) => {
                run.finish(RunStatus::Failed, None, Some(error.to_string()));
                self.store.save_run(&run)?;
                self.audit.record("run.finish", &detail, "spawn_error")?;
                return Ok(Executed {
                    run,
                    parsed: ParseOutput::default(),
                    output_path,
                    notice: None,
                });
            }
        };
        // The scanner exited; free its slot before a tier C normalizer asks for
        // one, otherwise `max_concurrency = 1` would wait on itself.
        drop(permit);

        // A tool that echoes its token must not persist it in the evidence.
        write_file(
            &run_dir.join("stdout.txt"),
            &redactor.bytes(&outcome.stdout),
        )?;
        write_file(
            &run_dir.join("stderr.txt"),
            &redactor.bytes(&outcome.stderr),
        )?;
        let mut error = None;
        if outcome.timed_out {
            error = Some("timeout exceeded".to_string());
        } else if !outcome.succeeded() {
            error = Some(format!(
                "exit code {}",
                outcome
                    .exit_code
                    .map(|code| code.to_string())
                    .unwrap_or_else(|| "unknown".to_string())
            ));
        }
        run.finish(outcome.status, outcome.exit_code, error);

        let mut parsed = ParseOutput::default();
        let source = output_path
            .as_ref()
            .filter(|path| path.is_file())
            .cloned()
            .unwrap_or_else(|| run_dir.join("stdout.txt"));
        let raw = std::fs::read(&source).map_err(|source_error| CliError::Io {
            path: source.clone(),
            source: source_error,
        })?;
        let bytes = redactor.bytes(&raw);
        let was_redacted = bytes != raw;
        if was_redacted {
            // The tool's own `-o` file is evidence too; redact it in place
            // before hashing so the artifact matches what is stored.
            write_file(&source, &bytes)?;
        }
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let has_parser = profile.parser.is_some() || manifest.output.is_some();
        let normalizes = profile.parser.is_some()
            || manifest
                .output
                .as_ref()
                .is_some_and(|spec| spec.format != OutputFormat::Text);
        let has_text = !text.trim().is_empty();
        let mut notice = None;
        if has_text && !normalizes {
            notice = Some("run.no_normalizer");
        }
        if has_parser {
            if has_text {
                let normalizer = SandboxedNormalizer {
                    sandbox: self.config.sandbox,
                    writable: writable.to_vec(),
                    limiter: self.limiter,
                    tool: &manifest.id,
                    limit: manifest.rate_limit_for(profile).cloned(),
                };
                match parse_profile_output_with(
                    &normalizer,
                    manifest,
                    profile,
                    &text,
                    &ParseContext::new(manifest.id.clone(), run.target.clone()),
                ) {
                    Ok(result) => {
                        parsed = result;
                        if normalizes && parsed.is_empty() {
                            notice = Some("run.no_records");
                        }
                    }
                    Err(parse_error) => {
                        run.error = Some(format!("parse failed: {parse_error}"));
                        notice = None;
                    }
                }
            }
            if let Ok((digest, size)) = aegis_core::sha256_file(&source) {
                let kind = profile
                    .parser
                    .as_ref()
                    .map(|parser| parser.kind.as_str())
                    .or_else(|| manifest.output.as_ref().map(|spec| spec.format.as_str()))
                    .unwrap_or("text");
                let artifact = Artifact::new(
                    kind,
                    source.display().to_string(),
                    size,
                    digest,
                    manifest.id.clone(),
                )
                .for_run(run.id.clone())
                .with_redaction(was_redacted);
                self.store.save_artifact(&artifact)?;
            }
        }

        // The guard authorized the input target; a web tool can still report a
        // host it reached on its own, so every record is reviewed once more
        // before it becomes evidence.
        let (parsed, refused) = keep_reported_in_scope(parsed, self.scope);
        if !refused.is_empty() {
            self.audit.record(
                "ingest.out_of_scope",
                &detail,
                &format!(
                    "{} not recorded: {}",
                    refused.len(),
                    summarize_records(&refused)
                ),
            )?;
            println!(
                "{} {} reported record(s) outside the engagement, not recorded: {}",
                style::warn(),
                refused.len(),
                summarize_records(&refused)
            );
        }

        for asset in &parsed.assets {
            self.store.upsert_asset(asset)?;
        }
        let engagement = self
            .scope
            .map(|guard| guard.scope().engagement.as_str())
            .unwrap_or("local");
        for service in &parsed.services {
            self.store.record_service(engagement, service)?;
        }
        for finding in &parsed.findings {
            self.store.save_finding(finding)?;
        }

        run.output_path = output_path.as_ref().map(|path| path.display().to_string());
        self.store.save_run(&run)?;
        self.audit
            .record("run.finish", &detail, run.status.as_str())?;
        if !parsed.is_empty() {
            let (assets, services, findings) = parsed.counts();
            self.audit.record(
                "parse",
                &detail,
                &format!("{assets} assets, {services} services, {findings} findings"),
            )?;
        }

        Ok(Executed {
            run,
            parsed,
            output_path,
            notice,
        })
    }
}

fn run(app: &App, args: RunArgs) -> Result<u8, CliError> {
    let registry = app.registry()?;
    let manifest = registry.require(&args.tool)?;
    let (profile_name, profile) = manifest.profile(args.profile.as_deref())?;
    let requires_scope = manifest.requires_scope_for(profile);
    let profile_name = profile_name.to_string();
    if args.from_store {
        return run_from_store(app, manifest, &profile_name, &args);
    }
    let target = match (&args.target, requires_scope) {
        (Some(target), _) => target.clone(),
        (None, false) => args
            .pcap
            .as_ref()
            .map(|path| path.display().to_string())
            .ok_or_else(|| {
                CliError::Message(format!(
                    "{} reads a capture file; pass --pcap <PATH>",
                    manifest.id
                ))
            })?,
        (None, true) => {
            return Err(CliError::Message(format!(
                "{} needs --target (address, network, domain or URL)",
                manifest.id
            )))
        }
    };
    let scope = requires_scope.then(|| app.scope()).transpose()?;
    let store = app.store()?;
    if let Some(guard) = &scope {
        sync_scope(app, &store, guard)?;
    }
    let audit = app.audit();
    let limiter = Limiter::new(app.config.max_concurrency, app.config.requests_per_second);
    let execution = Execution {
        config: &app.config,
        scope: scope.as_ref(),
        store: &store,
        audit: &audit,
        limiter: &limiter,
        wordlist: args.wordlist,
        pcap: args.pcap,
        dry_run: args.dry_run,
        confirm: args.confirm,
        lab_safe: args.lab_safe,
    };
    let executed = execution.execute(
        manifest,
        &profile_name,
        &target,
        &app.runs_dir(),
        &BTreeMap::new(),
    )?;
    print_execution(app, &executed);
    Ok(exit_for(executed.run.status))
}

/// Runs one profile for every in-scope HTTP endpoint in the store.
///
/// This is the second step of the handbook's pipeline: Nmap writes
/// `services`, and `httpx --from-store` reads them back instead of the
/// operator copying ports between commands.
fn run_from_store(
    app: &App,
    manifest: &ToolManifest,
    profile_name: &str,
    args: &RunArgs,
) -> Result<u8, CliError> {
    let guard = app.scope()?;
    let store = app.store()?;
    sync_scope(app, &store, &guard)?;
    let audit = app.audit();
    let context = format!("{}:{}", manifest.id, profile_name);
    let endpoints = in_scope_endpoints(&guard, &store, &audit, &context)?;
    if endpoints.is_empty() {
        return Err(CliError::Message(format!(
            "{} --from-store found no in-scope HTTP endpoints; run nmap or masscan first",
            manifest.id
        )));
    }
    println!(
        "{} {} endpoint(s) from the store",
        style::info(),
        endpoints.len()
    );
    let limiter = Limiter::new(app.config.max_concurrency, app.config.requests_per_second);
    let execution = Execution {
        config: &app.config,
        scope: Some(&guard),
        store: &store,
        audit: &audit,
        limiter: &limiter,
        wordlist: args.wordlist.clone(),
        pcap: args.pcap.clone(),
        dry_run: args.dry_run,
        confirm: args.confirm,
        lab_safe: args.lab_safe,
    };
    let mut failed = 0usize;
    for endpoint in &endpoints {
        println!("{} {}", style::heading(&manifest.id), endpoint.original());
        let executed = execution.execute_authorized(
            manifest,
            profile_name,
            endpoint,
            &app.runs_dir(),
            &BTreeMap::new(),
            true,
        )?;
        print_execution(app, &executed);
        match executed.run.status {
            RunStatus::Blocked => return Ok(EXIT_SCOPE),
            RunStatus::Failed | RunStatus::TimedOut => failed += 1,
            _ => {}
        }
    }
    Ok(if failed == 0 { EXIT_OK } else { EXIT_RUN })
}

/// Lists the in-scope HTTP endpoints already discovered.
fn targets(app: &App, args: TargetsArgs) -> Result<u8, CliError> {
    let guard = app.scope()?;
    let store = app.store()?;
    sync_scope(app, &store, &guard)?;
    let mut endpoints = Vec::new();
    let mut denied = 0usize;
    for endpoint in store.http_endpoints()? {
        if guard.check(&endpoint).is_allowed() {
            endpoints.push(endpoint);
        } else {
            denied += 1;
        }
    }
    if args.json {
        let encoded = serde_json::to_string_pretty(&endpoints)
            .map_err(|error| CliError::Message(format!("cannot encode targets: {error}")))?;
        println!("{encoded}");
        return Ok(EXIT_OK);
    }
    if endpoints.is_empty() {
        println!(
            "{} no in-scope HTTP endpoints yet — run nmap or masscan first",
            style::warn()
        );
        return Ok(EXIT_OK);
    }
    println!(
        "{} {} endpoint(s), {} out of scope",
        style::heading("targets"),
        endpoints.len(),
        denied
    );
    for endpoint in &endpoints {
        println!("  {endpoint}");
    }
    Ok(EXIT_OK)
}

/// Mirrors the engagement file into the store, so `engagements` and
/// `scope_rules` always describe the file the guard is enforcing.
fn sync_scope(app: &App, store: &Store, guard: &ScopeGuard) -> Result<(), CliError> {
    let platform = app
        .config
        .platform
        .as_deref()
        .and_then(Platform::parse)
        .unwrap_or_default();
    store.sync_scope(guard.scope(), platform, app.lang.code())?;
    Ok(())
}

fn workflow(app: &App, command: WorkflowCommand) -> Result<u8, CliError> {
    match command {
        WorkflowCommand::List => {
            let workflows = app.workflows()?;
            if workflows.is_empty() {
                println!("{}", app.t("tools.none"));
                return Ok(EXIT_OK);
            }
            for (name, flow) in workflows {
                let order = flow.execution_order()?;
                println!(
                    "{} {}",
                    style::heading(&name),
                    style::dim(flow.description.get(app.lang))
                );
                let steps: Vec<String> = order
                    .iter()
                    .map(|index| flow.steps[*index].id.clone())
                    .collect();
                println!("  steps: {}", steps.join(" -> "));
            }
            Ok(EXIT_OK)
        }
        WorkflowCommand::Run {
            name,
            target,
            wordlist,
            from_store,
            parallel,
            dry_run,
            keep_going,
            resume,
            confirm,
            lab_safe,
        } => run_workflow(
            app,
            WorkflowOptions {
                name: &name,
                target: target.as_deref(),
                wordlist,
                from_store,
                parallel,
                dry_run,
                keep_going,
                resume,
                confirm,
                lab_safe,
            },
        ),
        WorkflowCommand::Status { run_id, json } => workflow_status(app, run_id, json),
        WorkflowCommand::Resume {
            run_id,
            wordlist,
            parallel,
            dry_run,
            keep_going,
            confirm,
            lab_safe,
        } => resume_workflow(
            app,
            &run_id,
            WorkflowFlags {
                wordlist,
                parallel,
                dry_run,
                keep_going,
                confirm,
                lab_safe,
            },
        ),
        WorkflowCommand::Retry {
            run_id,
            step,
            wordlist,
            parallel,
            dry_run,
            keep_going,
            confirm,
            lab_safe,
        } => retry_workflow(
            app,
            &run_id,
            step,
            WorkflowFlags {
                wordlist,
                parallel,
                dry_run,
                keep_going,
                confirm,
                lab_safe,
            },
        ),
    }
}

/// One workflow target: a requested string, or an endpoint authorized once
/// when the wave was built.
enum JobTarget {
    Requested(String),
    Authorized(AuthorizedTarget),
    /// Every record a step consumes, handed at once to a profile that reads its
    /// targets from a file.
    Batch(Vec<AuthorizedTarget>),
}

fn execute_job(
    execution: &Execution<'_>,
    manifest: &ToolManifest,
    profile: &str,
    target: &JobTarget,
    base_dir: &Path,
    inputs: &BTreeMap<String, String>,
) -> Result<Executed, CliError> {
    match target {
        JobTarget::Requested(target) => {
            execution.execute(manifest, profile, target, base_dir, inputs)
        }
        JobTarget::Authorized(target) => {
            execution.execute_authorized(manifest, profile, target, base_dir, inputs, true)
        }
        JobTarget::Batch(page) => execution.execute_page(manifest, profile, page, base_dir, inputs),
    }
}

/// Whether a consumed step runs once over its page instead of once per record.
///
/// Two declarations have to meet: the selected profile reads its input from a
/// file (`targets_file` is the only slot that can carry many targets), and a
/// list param says the tool expects a page rather than one target. Without
/// both, the record is all an argument can hold, so the step keeps running per
/// record — which is why a tool with a bulk sibling still scans per record
/// through its single-target profile.
fn batches_consumed_page(manifest: &ToolManifest, profile: &ToolProfile) -> bool {
    manifest.profile_reads_target_page(profile)
        && manifest.params.values().any(|spec| spec.kind.is_list())
}

/// How `aegis workflow` was invoked.
struct WorkflowOptions<'a> {
    name: &'a str,
    target: Option<&'a str>,
    wordlist: Option<PathBuf>,
    from_store: bool,
    parallel: bool,
    dry_run: bool,
    keep_going: bool,
    resume: bool,
    confirm: bool,
    lab_safe: bool,
}

fn run_workflow(app: &App, options: WorkflowOptions<'_>) -> Result<u8, CliError> {
    run_workflow_from(app, options, None)
}

/// Runs or continues a workflow, persisting every transition.
///
/// `resume` carries a stored run: its directory is reused, succeeded steps are
/// skipped and failed steps keep their attempt history. Without it the run
/// starts fresh, or `--resume` picks the newest legacy `workflow.json`.
fn run_workflow_from(
    app: &App,
    options: WorkflowOptions<'_>,
    resume: Option<WorkflowRun>,
) -> Result<u8, CliError> {
    let registry = app.registry()?;
    let workflows = app.workflows()?;
    let flow: &Workflow = workflows
        .get(options.name)
        .ok_or_else(|| CliError::Message(format!("unknown workflow {:?}", options.name)))?;
    flow.validate(&registry)?;
    let order = flow.execution_order()?;
    let scope = app.scope()?;
    let store = app.store()?;
    sync_scope(app, &store, &scope)?;
    let audit = app.audit();
    let resuming = options.resume || resume.is_some();
    let (base, mut state, mut record) = if let Some(record) = resume {
        let base = app.absolute(PathBuf::from(&record.directory));
        let state = state_from_run(&record);
        (base, state, record)
    } else if options.resume {
        let record = find_interrupted_run(&store, options.name)?;
        let base = app.absolute(PathBuf::from(&record.directory));
        let state = state_from_run(&record);
        (base, state, record)
    } else {
        let run_id = WorkflowRun::new_id();
        let base = app.runs_dir().join(&run_id);
        let state = WorkflowState::new(
            options.name,
            options.target.map(str::to_string),
            options.from_store,
        );
        let record = WorkflowRun::new(
            &run_id,
            options.name,
            options.target.map(str::to_string),
            options.from_store,
            options.dry_run,
            base.display().to_string(),
        );
        (base, state, record)
    };
    let state_path = base.join("workflow.json");
    create_dir(&base)?;
    let target = options
        .target
        .map(str::to_string)
        .or_else(|| state.target.clone());
    let from_store = state.from_store || options.from_store;
    state.target = target.clone();
    state.from_store = from_store;
    state.finished_at = None;
    state.save(&state_path)?;
    record.target = target.clone();
    record.from_store = from_store;
    record.dry_run |= options.dry_run;
    record.finished_at = None;
    record.engagement_id = Some(scope.scope().engagement.clone());
    record.workflow_id = options.name.to_string();
    record
        .params
        .insert("from_store".to_string(), from_store.to_string());
    record
        .params
        .insert("dry_run".to_string(), record.dry_run.to_string());
    if let Some(target) = &target {
        record.params.insert("target".to_string(), target.clone());
    }
    if let Some(wordlist) = &options.wordlist {
        record
            .params
            .insert("wordlist".to_string(), wordlist.display().to_string());
    }
    for step in &flow.steps {
        record.steps.entry(step.id.clone()).or_default();
    }
    store.save_workflow_run(&record)?;
    println!(
        "{} workflow run {} in {}",
        style::info(),
        style::heading(&record.id),
        base.display()
    );
    let limiter = Limiter::new(app.config.max_concurrency, app.config.requests_per_second);
    let execution = Execution {
        config: &app.config,
        scope: Some(&scope),
        store: &store,
        audit: &audit,
        limiter: &limiter,
        wordlist: options.wordlist,
        pcap: None,
        dry_run: options.dry_run,
        confirm: options.confirm,
        lab_safe: options.lab_safe,
    };

    struct Job<'a> {
        index: usize,
        manifest: &'a ToolManifest,
        profile: String,
        targets: Vec<JobTarget>,
    }

    let waves = step_waves(flow, &order);

    let mut failed = 0usize;
    // Targets are resolved when the wave starts, not when the plan is drawn,
    // so a step consumes records earlier waves of this same run wrote.
    for wave in waves {
        let mut jobs = Vec::with_capacity(wave.len());
        for index in wave {
            let step = &flow.steps[index];
            if resuming && state.succeeded(&step.id) {
                println!(
                    "{} step {} already succeeded, skipping",
                    style::info(),
                    step.id
                );
                continue;
            }
            let manifest = registry.require(&step.tool)?;
            let (profile_name, profile) = manifest.profile(step.profile.as_deref())?;
            let targets = if !step.consumes.is_empty() {
                let context = format!("{}:{}", manifest.id, profile_name);
                let consumed = consumed_targets(&scope, &store, &audit, step, &context)?;
                if consumed.is_empty() {
                    // A dry run still shows the command it would build, but the
                    // fallback is announced: nothing was actually discovered.
                    match (target.as_deref(), options.dry_run) {
                        (Some(requested), true) => {
                            println!(
                                "{} step {}: no {} in the store yet; planning against {requested}",
                                style::warn(),
                                step.id,
                                step.consumes.join(", ")
                            );
                            vec![JobTarget::Requested(requested.to_string())]
                        }
                        (Some(_), false) => {
                            return Err(CliError::Message(format!(
                                "step {} consumes {} but nothing in scope matched; check what the earlier steps stored",
                                step.id,
                                step.consumes.join(", ")
                            )));
                        }
                        (None, true) => {
                            println!(
                                "{} step {}: no {} in the store yet; leaving it out of this plan",
                                style::warn(),
                                step.id,
                                step.consumes.join(", ")
                            );
                            continue;
                        }
                        (None, false) => {
                            return Err(CliError::Message(format!(
                                "step {} consumes {} but nothing in scope matched; check what the earlier steps stored",
                                step.id,
                                step.consumes.join(", ")
                            )));
                        }
                    }
                } else if batches_consumed_page(manifest, profile) {
                    // The profile reads a file, so the page costs one process
                    // instead of one per record.
                    println!(
                        "{} step {} runs once over {} record(s) from {}",
                        style::info(),
                        step.id,
                        consumed.len(),
                        step.consumes.join(", ")
                    );
                    vec![JobTarget::Batch(consumed)]
                } else {
                    println!(
                        "{} step {} consumes {} record(s) from {}",
                        style::info(),
                        step.id,
                        consumed.len(),
                        step.consumes.join(", ")
                    );
                    consumed.into_iter().map(JobTarget::Authorized).collect()
                }
            } else if from_store {
                let context = format!("{}:{}", manifest.id, profile_name);
                let endpoints = in_scope_endpoints(&scope, &store, &audit, &context)?;
                if endpoints.is_empty() {
                    return Err(CliError::Message(format!(
                        "{} --from-store found no in-scope HTTP endpoints; run nmap or masscan first",
                        manifest.id
                    )));
                }
                endpoints.into_iter().map(JobTarget::Authorized).collect()
            } else {
                let target = target.as_deref().ok_or_else(|| {
                    CliError::Message(
                        "workflow steps need --target unless --from-store is passed".to_string(),
                    )
                })?;
                vec![JobTarget::Requested(target.to_string())]
            };
            jobs.push(Job {
                index,
                manifest,
                profile: profile_name.to_string(),
                targets,
            });
        }
        for job in &jobs {
            record.begin(&flow.steps[job.index].id);
        }
        if !jobs.is_empty() {
            store.save_workflow_run(&record)?;
        }
        let mut outcomes: Vec<(usize, Vec<Result<Executed, CliError>>)> = Vec::new();
        if options.parallel && jobs.len() > 1 {
            let collected = std::thread::scope(|threads| {
                let handles: Vec<_> = jobs
                    .iter()
                    .map(|job| {
                        let base_dir = base.join(&flow.steps[job.index].id);
                        let inputs = &flow.steps[job.index].inputs;
                        let execution = &execution;
                        (
                            job.index,
                            threads.spawn(move || {
                                job.targets
                                    .iter()
                                    .map(|target| {
                                        execute_job(
                                            execution,
                                            job.manifest,
                                            &job.profile,
                                            target,
                                            &base_dir,
                                            inputs,
                                        )
                                    })
                                    .collect::<Vec<_>>()
                            }),
                        )
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|(index, handle)| {
                        let runs = handle.join().unwrap_or_else(|_| {
                            vec![Err(CliError::Message(format!(
                                "workflow step {index} panicked"
                            )))]
                        });
                        (index, runs)
                    })
                    .collect::<Vec<_>>()
            });
            for (index, runs) in collected {
                outcomes.push((index, runs));
            }
        } else {
            for job in &jobs {
                let base_dir = base.join(&flow.steps[job.index].id);
                let runs = job
                    .targets
                    .iter()
                    .map(|target| {
                        execute_job(
                            &execution,
                            job.manifest,
                            &job.profile,
                            target,
                            &base_dir,
                            &flow.steps[job.index].inputs,
                        )
                    })
                    .collect();
                outcomes.push((job.index, runs));
            }
        }

        for (index, runs) in outcomes {
            let step = &flow.steps[index];
            let manifest = registry.require(&step.tool)?;
            let (profile_name, _) = manifest.profile(step.profile.as_deref())?;
            println!(
                "{} {} ({}/{})",
                style::info(),
                style::heading(&step.id),
                manifest.id,
                profile_name
            );
            let mut statuses = Vec::with_capacity(runs.len());
            let mut run_ids = Vec::with_capacity(runs.len());
            let mut error = None;
            for result in runs {
                let executed = result?;
                print_execution(app, &executed);
                if error.is_none() {
                    error = executed.run.error.clone();
                }
                run_ids.push(executed.run.id.clone());
                statuses.push(executed.run.status);
            }
            let step_state = step_state_for(&statuses);
            state.mark(&step.id, step_state);
            state.save(&state_path)?;
            record.finish(&step.id, step_state, error);
            record.record_runs(&step.id, run_ids);
            store.save_workflow_run(&record)?;
            match step_state {
                StepState::Interrupted => return Ok(EXIT_INTERRUPTED),
                StepState::Blocked => return Ok(EXIT_SCOPE),
                StepState::Failed => {
                    failed += 1;
                    if !options.keep_going {
                        return Ok(EXIT_RUN);
                    }
                }
                _ => {}
            }
        }
    }
    state.finished_at = Some(Utc::now());
    state.save(&state_path)?;
    record.mark_finished();
    store.save_workflow_run(&record)?;
    Ok(if failed == 0 { EXIT_OK } else { EXIT_RUN })
}

/// Rebuilds the loop state from the persisted run, so resume reuses one loop
/// instead of two implementations that could disagree.
fn state_from_run(record: &WorkflowRun) -> WorkflowState {
    let mut state = WorkflowState::new(&record.name, record.target.clone(), record.from_store);
    state.started_at = record.started_at;
    state.finished_at = record.finished_at;
    for (id, step) in &record.steps {
        state.mark(id, step.state);
    }
    state
}

/// Prints one persisted run with its step records.
fn print_workflow_run(run: &WorkflowRun, json: bool) -> Result<(), CliError> {
    if json {
        let encoded = serde_json::to_string_pretty(run)
            .map_err(|error| CliError::Message(format!("cannot encode run: {error}")))?;
        println!("{encoded}");
        return Ok(());
    }
    let succeeded = run
        .steps
        .values()
        .filter(|step| step.state == StepState::Succeeded)
        .count();
    println!(
        "{} {} — {} ({}/{} steps succeeded)",
        style::heading(&run.id),
        run.name,
        run.started_at.format("%Y-%m-%d %H:%M:%S"),
        succeeded,
        run.steps.len()
    );
    if let Some(target) = &run.target {
        println!("  target: {target}");
    }
    println!("  directory: {}", run.directory);
    for (id, step) in &run.steps {
        let error = step
            .error
            .as_deref()
            .map(|error| format!(" — {error}"))
            .unwrap_or_default();
        println!(
            "  {:<16} {:<11} attempt(s) {}{error}",
            id,
            step.state.as_str(),
            step.attempts
        );
    }
    Ok(())
}

fn workflow_status(app: &App, run_id: Option<String>, json: bool) -> Result<u8, CliError> {
    let store = app.store()?;
    if let Some(id) = run_id {
        let run = store.load_workflow_run(&id)?.ok_or_else(|| {
            CliError::Message(format!(
                "unknown workflow run {id:?}; see `aegis workflow status`"
            ))
        })?;
        print_workflow_run(&run, json)?;
        return Ok(EXIT_OK);
    }
    let runs = store.list_workflow_runs()?;
    if json {
        let encoded = serde_json::to_string_pretty(&runs)
            .map_err(|error| CliError::Message(format!("cannot encode runs: {error}")))?;
        println!("{encoded}");
        return Ok(EXIT_OK);
    }
    if runs.is_empty() {
        println!("{} no workflow runs recorded yet", style::warn());
        return Ok(EXIT_OK);
    }
    for run in &runs {
        print_workflow_run(run, false)?;
    }
    Ok(EXIT_OK)
}

/// Execution flags shared by `workflow resume` and `workflow retry`.
struct WorkflowFlags {
    wordlist: Option<PathBuf>,
    parallel: bool,
    dry_run: bool,
    keep_going: bool,
    confirm: bool,
    lab_safe: bool,
}

fn resume_workflow(app: &App, run_id: &str, flags: WorkflowFlags) -> Result<u8, CliError> {
    // The store handle is dropped before the run loop reopens it: redb takes
    // an exclusive file lock, so two live handles in one process conflict.
    let run = app.store()?.load_workflow_run(run_id)?.ok_or_else(|| {
        CliError::Message(format!(
            "unknown workflow run {run_id:?}; see `aegis workflow status`"
        ))
    })?;
    let name = run.name.clone();
    let options = WorkflowOptions {
        name: &name,
        target: None,
        wordlist: flags.wordlist,
        from_store: run.from_store,
        parallel: flags.parallel,
        dry_run: flags.dry_run,
        keep_going: flags.keep_going,
        resume: true,
        confirm: flags.confirm,
        lab_safe: flags.lab_safe,
    };
    run_workflow_from(app, options, Some(run))
}

fn retry_workflow(
    app: &App,
    run_id: &str,
    step: Option<String>,
    flags: WorkflowFlags,
) -> Result<u8, CliError> {
    let mut run = app.store()?.load_workflow_run(run_id)?.ok_or_else(|| {
        CliError::Message(format!(
            "unknown workflow run {run_id:?}; see `aegis workflow status`"
        ))
    })?;
    let reset = match step {
        Some(step) => {
            if !run.steps.contains_key(&step) {
                return Err(CliError::Message(format!(
                    "run {run_id:?} has no step {step:?}"
                )));
            }
            run.reset(&step);
            1
        }
        None => run.reset_failed(),
    };
    if reset == 0 {
        println!(
            "{} nothing to retry in {run_id}: no step failed or was blocked",
            style::warn()
        );
        return Ok(EXIT_OK);
    }
    run.finished_at = None;
    app.store()?.save_workflow_run(&run)?;
    println!("{} reset {reset} step(s) of {run_id}", style::info());
    let name = run.name.clone();
    let options = WorkflowOptions {
        name: &name,
        target: None,
        wordlist: flags.wordlist,
        from_store: run.from_store,
        parallel: flags.parallel,
        dry_run: flags.dry_run,
        keep_going: flags.keep_going,
        resume: true,
        confirm: flags.confirm,
        lab_safe: flags.lab_safe,
    };
    run_workflow_from(app, options, Some(run))
}

/// Finds the newest unfinished run of a workflow, for `--resume`.
///
/// The store is authoritative. `workflow.json` next to the evidence is only a
/// readable mirror: a crash can leave it stale, and a sandboxed tool can
/// rewrite it, so resume never trusts it to decide which steps to skip.
fn find_interrupted_run(store: &Store, name: &str) -> Result<WorkflowRun, CliError> {
    let mut latest: Option<WorkflowRun> = None;
    for run in store.list_workflow_runs()? {
        if run.name != name || run.is_finished() {
            continue;
        }
        let newer = latest
            .as_ref()
            .map(|current| run.updated_at > current.updated_at)
            .unwrap_or(true);
        if newer {
            latest = Some(run);
        }
    }
    latest.ok_or_else(|| {
        CliError::Message(format!(
            "no interrupted run of workflow {name:?}; run it without --resume"
        ))
    })
}

/// Collapses the runs of one step into the state resume looks at.
fn step_state_for(statuses: &[RunStatus]) -> StepState {
    if statuses.is_empty() {
        StepState::Pending
    } else if statuses
        .iter()
        .all(|status| *status == RunStatus::Succeeded)
    {
        StepState::Succeeded
    } else if statuses.contains(&RunStatus::Interrupted) {
        StepState::Interrupted
    } else if statuses.contains(&RunStatus::Blocked) {
        StepState::Blocked
    } else if statuses
        .iter()
        .any(|status| matches!(status, RunStatus::Failed | RunStatus::TimedOut))
    {
        StepState::Failed
    } else {
        StepState::Planned
    }
}

/// Splits a validated topological order into waves: every step in a wave
/// depends only on steps from earlier waves, so a wave can run concurrently.
fn step_waves(flow: &Workflow, order: &[usize]) -> Vec<Vec<usize>> {
    let mut finished = BTreeSet::new();
    let mut remaining = order.to_vec();
    let mut waves = Vec::new();
    while !remaining.is_empty() {
        let mut wave = Vec::new();
        let mut rest = Vec::new();
        for index in remaining {
            if flow.steps[index]
                .needs
                .iter()
                .all(|need| finished.contains(need))
            {
                wave.push(index);
            } else {
                rest.push(index);
            }
        }
        if wave.is_empty() {
            break;
        }
        for &index in &wave {
            finished.insert(flow.steps[index].id.clone());
        }
        waves.push(wave);
        remaining = rest;
    }
    waves
}

/// Every in-scope HTTP endpoint discovered so far, authorized exactly once.
///
/// The allow/deny decision for each endpoint is written to the audit log here,
/// because the caller receives only the authorized subset and a denial would
/// otherwise disappear.
fn in_scope_endpoints(
    guard: &ScopeGuard,
    store: &Store,
    audit: &AuditLog,
    context: &str,
) -> Result<Vec<AuthorizedTarget>, CliError> {
    let mut endpoints = Vec::new();
    for endpoint in store.http_endpoints()? {
        let endpoint = sanitize_target(&endpoint);
        let detail = format!("{context} -> {endpoint}");
        match guard.authorize(&endpoint) {
            Ok(authorized) => {
                audit.record(
                    "scope.allow",
                    &detail,
                    &format!(
                        "rule={} pinned={}",
                        authorized.rule(),
                        pinned_summary(&authorized)
                    ),
                )?;
                endpoints.push(authorized);
            }
            Err(denied) => {
                let reason = denied.reason().unwrap_or(DenialReason::Invalid);
                audit.record("scope.deny", &detail, reason.as_str())?;
            }
        }
    }
    Ok(endpoints)
}

/// Resolves the targets a step declared it consumes from the store.
///
/// A `consumes` entry is a source expression such as
/// `services[where=http|https]`, `assets[kind=domain]` or `hosts`. Every
/// candidate is authorized on its own, so a stored row that drifted out of
/// scope is denied and audited instead of being handed to a tool.
fn consumed_targets(
    guard: &ScopeGuard,
    store: &Store,
    audit: &AuditLog,
    step: &WorkflowStep,
    context: &str,
) -> Result<Vec<AuthorizedTarget>, CliError> {
    let mut candidates: BTreeSet<String> = BTreeSet::new();
    for raw in &step.consumes {
        let source = ParamSource::parse(raw).map_err(|message| {
            CliError::Message(format!("step {} consumes: {message}", step.id))
        })?;
        match source {
            ParamSource::Services { names, ports } => {
                for service in store.list_services()? {
                    if !service_matches(&service, &names, &ports) {
                        continue;
                    }
                    candidates.insert(service.http_url());
                }
            }
            ParamSource::Assets { kind } => {
                for asset in store.list_assets()? {
                    if asset.kind == kind {
                        candidates.insert(asset.value);
                    }
                }
            }
            ParamSource::Hosts => {
                for host in store.list_hosts()? {
                    candidates.insert(host.ip_address);
                }
            }
            ParamSource::Findings { .. } => {
                return Err(CliError::Message(format!(
                    "step {}: findings cannot be targets; consume services, assets or hosts",
                    step.id
                )));
            }
            ParamSource::Target => {
                return Err(CliError::Message(format!(
                    "step {}: a step uses the CLI target by leaving consumes empty",
                    step.id
                )));
            }
        }
    }
    authorized_candidates(guard, audit, candidates, context)
}

/// Authorizes every candidate, recording an allow or a refusal per value.
///
/// Shared by `consumes` and by param sources: both read rows from the store,
/// and both must refuse a row that drifted out of scope instead of handing it
/// to a tool.
fn authorized_candidates(
    guard: &ScopeGuard,
    audit: &AuditLog,
    candidates: BTreeSet<String>,
    context: &str,
) -> Result<Vec<AuthorizedTarget>, CliError> {
    let mut targets = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        let candidate = sanitize_target(&candidate);
        let detail = format!("{context} -> {candidate}");
        match guard.authorize(&candidate) {
            Ok(authorized) => {
                audit.record(
                    "scope.allow",
                    &detail,
                    &format!(
                        "rule={} pinned={}",
                        authorized.rule(),
                        pinned_summary(&authorized)
                    ),
                )?;
                targets.push(authorized);
            }
            Err(denied) => {
                let reason = denied.reason().unwrap_or(DenialReason::Invalid);
                audit.record("scope.deny", &detail, reason.as_str())?;
            }
        }
    }
    Ok(targets)
}

/// Values a manifest's params take from the sources they declare.
///
/// Only a param with `source` is resolved: a param without one is filled by
/// the engine (an output path) or by the step's `inputs`. Records come from
/// the store and every candidate passes the scope guard, exactly like a
/// `consumes` entry, so a param cannot widen the engagement by accident.
fn param_values(
    guard: Option<&ScopeGuard>,
    store: &Store,
    audit: &AuditLog,
    manifest: &ToolManifest,
    target: &str,
    context: &str,
) -> Result<BTreeMap<String, Vec<String>>, CliError> {
    let mut resolved = BTreeMap::new();
    for (name, spec) in &manifest.params {
        let Some(raw) = spec.source.as_deref() else {
            continue;
        };
        let source = ParamSource::parse(raw).map_err(|message| {
            CliError::Message(format!("{} param {name}: {message}", manifest.id))
        })?;
        if source == ParamSource::Target {
            resolved.insert(name.clone(), vec![target.to_string()]);
            continue;
        }
        let guard = guard.ok_or_else(|| {
            CliError::Message(format!(
                "{} param {name:?} reads the store, which needs an engagement scope; run `aegis init` first",
                manifest.id
            ))
        })?;
        let mut candidates: BTreeSet<String> = BTreeSet::new();
        match source {
            ParamSource::Services { names, ports } => {
                for service in store.list_services()? {
                    if service_matches(&service, &names, &ports) {
                        candidates.insert(service.http_url());
                    }
                }
            }
            ParamSource::Assets { kind } => {
                for asset in store.list_assets()? {
                    if asset.kind == kind {
                        candidates.insert(asset.value);
                    }
                }
            }
            ParamSource::Hosts => {
                for host in store.list_hosts()? {
                    candidates.insert(host.ip_address);
                }
            }
            ParamSource::Findings { .. } => {
                return Err(CliError::Message(format!(
                    "{} param {name}: findings are not a command-line argument; report them instead",
                    manifest.id
                )));
            }
            ParamSource::Target => unreachable!("handled above"),
        }
        let detail = format!("{context} param {name}");
        let authorized = authorized_candidates(guard, audit, candidates, &detail)?;
        resolved.insert(
            name.clone(),
            authorized
                .iter()
                .map(|item| item.original().to_string())
                .collect(),
        );
    }
    Ok(resolved)
}

/// Fills resolved param values into the placeholders that name them.
///
/// A value list reaches a command line in one of two ways: the whole page goes
/// into a `targets_file` placeholder (the tool reads a file), or exactly one
/// value fills one argument. Anything else is reported with the param name,
/// because silently dropping records would hide a broken manifest. A value the
/// operator supplied as a step input wins over the resolved one.
fn inject_params(
    manifest: &ToolManifest,
    resolved: &BTreeMap<String, Vec<String>>,
    run_dir: &Path,
    values: &mut BTreeMap<String, String>,
) -> Result<(), CliError> {
    for (name, page) in resolved {
        let Some(placeholder) = manifest.placeholders.get(name) else {
            // The param documents the workflow interface; `consumes` decides
            // what the step reads, so it has no argument slot of its own.
            continue;
        };
        // A `scope_target` slot may only be filled by an `AuthorizedTarget`,
        // which carries the verified address the tool must connect to. A store
        // row would carry the name instead, and the tool would resolve it a
        // second time, outside the guard. `apply_overrides` refuses the same
        // slot for workflow inputs.
        if placeholder.kind == PlaceholderKind::ScopeTarget {
            return Err(CliError::Message(format!(
                "{} param {name:?} cannot fill a scope target; only the target the scope guard authorized may do that",
                manifest.id
            )));
        }
        if placeholder.kind == PlaceholderKind::TargetsFile {
            if page.is_empty() {
                continue;
            }
            let path = run_dir.join(format!("{name}.txt"));
            let mut text = String::with_capacity(page.iter().map(|line| line.len() + 1).sum());
            for line in page {
                text.push_str(line);
                text.push('\n');
            }
            write_file(&path, text.as_bytes())?;
            values
                .entry(name.clone())
                .or_insert_with(|| path.to_string_lossy().into_owned());
            continue;
        }
        match page.as_slice() {
            [only] => {
                values.entry(name.clone()).or_insert_with(|| only.clone());
            }
            [] => {}
            page => {
                return Err(CliError::Message(format!(
                    "{} param {name:?} resolved {} values but placeholder {name:?} takes one; declare the placeholder as kind: targets_file to pass the page as a file",
                    manifest.id,
                    page.len()
                )))
            }
        }
    }
    Ok(())
}

/// Fills the argument slots a `--param` or workflow input may override.
///
/// `target` and `output` stay engine-owned: the guard authorized the first and
/// the run directory owns the second, so neither a typo nor a manifest input
/// can point evidence at another path. A `scope_target` slot is engine-owned
/// for the same reason: only the guard's `AuthorizedTarget` may fill it, and a
/// workflow input must not smuggle in a host the guard never saw.
fn apply_overrides(
    manifest: &ToolManifest,
    overrides: &BTreeMap<String, String>,
    values: &mut BTreeMap<String, String>,
) -> Result<(), CliError> {
    for (key, value) in overrides {
        if key == "target" || key == "output" {
            continue;
        }
        if manifest
            .placeholders
            .get(key)
            .is_some_and(|spec| spec.kind == PlaceholderKind::ScopeTarget)
        {
            return Err(CliError::Message(format!(
                "{} input {key:?} cannot supply a scope target; targets come from the scope guard, not from a workflow input",
                manifest.id
            )));
        }
        values.entry(key.clone()).or_insert_with(|| value.clone());
    }
    Ok(())
}

/// Name and port filter shared by `services[...]` consumption.
fn service_matches(service: &Service, names: &[String], ports: &[u16]) -> bool {
    if !ports.is_empty() && !ports.contains(&service.port) {
        return false;
    }
    if names.is_empty() {
        return true;
    }
    let name = service
        .name
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    names
        .iter()
        .any(|wanted| match wanted.to_ascii_lowercase().as_str() {
            "http" => service.is_http() && service.http_scheme() == "http",
            "https" => service.is_http() && service.http_scheme() == "https",
            "http-alt" | "https-alt" => service.is_http(),
            other => name == other,
        })
}

/// One row `aegis seed` writes into the store.
///
/// The surface is deliberately small and fixed: an engagement seeded twice
/// must render the same plan, otherwise a workflow review cannot be repeated.
enum SeedRow {
    /// An asset of a given kind and value.
    Asset(AssetKind, String),
    /// A TCP service on one host.
    Service {
        name: &'static str,
        host: String,
        port: u16,
    },
}

impl SeedRow {
    /// Value the scope guard checks before anything is written.
    fn value(&self) -> &str {
        match self {
            SeedRow::Asset(_, value) => value,
            SeedRow::Service { host, .. } => host,
        }
    }

    /// One line for the operator.
    fn label(&self) -> String {
        match self {
            SeedRow::Asset(kind, value) => format!("asset {} {value}", kind.as_str()),
            SeedRow::Service { name, host, port } => format!("service {name} {host}:{port}"),
        }
    }

    fn write(&self, store: &Store, engagement: &str) -> Result<(), CliError> {
        match self {
            SeedRow::Asset(kind, value) => {
                store.upsert_asset(&Asset::new(*kind, value.clone(), SEED_TOOL))?;
            }
            SeedRow::Service { name, host, port } => {
                let mut service = Service::new(host.clone(), *port, "tcp");
                // A deterministic id keeps a repeated seed from duplicating the
                // row and lets `--clear` name exactly what this command wrote.
                service.id = format!("{SEED_SERVICE_PREFIX}{}-{port}", seed_slug(host));
                service.name = Some((*name).to_string());
                service.product = Some(SEED_TOOL.to_string());
                store.record_service(engagement, &service)?;
            }
        }
        Ok(())
    }
}

/// Rows a fresh lab engagement would have discovered for one target.
///
/// An address gets its three usual ports; a domain gets its `www` and `api`
/// siblings, which is what makes `consumes` (and therefore a bulk page)
/// testable without a scanner. A domain seed writes no services on purpose: a
/// pinned scanner cannot connect to a name in an engagement without DNS, so
/// seeding one would only produce rows the next step has to refuse.
fn lab_surface(target: &str) -> Result<Vec<SeedRow>, CliError> {
    if target.parse::<IpAddr>().is_ok() {
        return Ok(vec![
            SeedRow::Asset(AssetKind::Ip, target.to_string()),
            SeedRow::Service {
                name: "http",
                host: target.to_string(),
                port: 8080,
            },
            SeedRow::Service {
                name: "https",
                host: target.to_string(),
                port: 8443,
            },
            SeedRow::Service {
                name: "ssh",
                host: target.to_string(),
                port: 22,
            },
        ]);
    }
    let domain = normalize_domain(target).map_err(|_| {
        CliError::Message(format!(
            "seed needs an address or a domain, not {target:?}; authorize networks and URLs with `aegis scope add`"
        ))
    })?;
    Ok(vec![
        SeedRow::Asset(AssetKind::Domain, domain.clone()),
        SeedRow::Asset(AssetKind::Domain, format!("www.{domain}")),
        SeedRow::Asset(AssetKind::Domain, format!("api.{domain}")),
    ])
}

/// Turns a host into an id-safe slug: `2001:db8::5` becomes `2001-db8--5`.
fn seed_slug(host: &str) -> String {
    host.chars()
        .map(|character| match character {
            'a'..='z' | '0'..='9' => character,
            'A'..='Z' => character.to_ascii_lowercase(),
            _ => '-',
        })
        .collect()
}

/// Removes every row `aegis seed` wrote, and nothing else.
///
/// The markers are what makes that safe: a seeded asset names `aegis-seed` as
/// its source tool, a seeded service carries the `seed-svc-` id prefix, and a
/// host is only removed when no scan has learned a name or an OS for it. A row
/// a real tool wrote never matches any of the three.
fn clear_seed(app: &App, store: &Store, dry_run: bool) -> Result<u8, CliError> {
    let assets: Vec<Asset> = store
        .list_assets()?
        .into_iter()
        .filter(|asset| asset.source_tool == SEED_TOOL)
        .collect();
    let services: Vec<Service> = store
        .list_services()?
        .into_iter()
        .filter(|service| service.id.starts_with(SEED_SERVICE_PREFIX))
        .collect();
    let seeded_addresses: BTreeSet<&str> = assets
        .iter()
        .filter(|asset| asset.kind == AssetKind::Ip)
        .map(|asset| asset.value.as_str())
        .collect();
    let hosts: Vec<Host> = store
        .list_hosts()?
        .into_iter()
        .filter(|host| {
            seeded_addresses.contains(host.ip_address.as_str())
                && host.hostname.is_none()
                && host.os_family.is_none()
        })
        .collect();
    let (asset_count, service_count, host_count) = (assets.len(), services.len(), hosts.len());
    if asset_count + service_count + host_count == 0 {
        println!(
            "{} nothing to clear; the store holds no seeded rows",
            style::info()
        );
        return Ok(EXIT_OK);
    }
    let summary =
        format!("{asset_count} asset(s), {service_count} service(s), {host_count} host(s)");
    if dry_run {
        println!("{} would clear {summary}", style::info());
        return Ok(EXIT_OK);
    }
    let detail = format!("cleared {summary}");
    for asset in &assets {
        store.remove_asset(asset.kind, &asset.value)?;
    }
    for service in &services {
        store.remove_service(&service.id)?;
    }
    for host in &hosts {
        store.remove_host(&host.engagement_id, &host.ip_address)?;
    }
    app.audit().record("store.seed", &detail, "cleared")?;
    println!("{} {detail}", style::allow());
    Ok(EXIT_OK)
}

/// Writes a small lab surface so a workflow can be reviewed without a scan.
///
/// Every row passes the scope guard first: a seed must not put a record in the
/// store that a later `consumes` step would have to deny and audit.
fn seed(app: &App, args: SeedArgs) -> Result<u8, CliError> {
    let store = app.store()?;
    if args.clear {
        return clear_seed(app, &store, args.dry_run);
    }
    let target = args.target.as_deref().ok_or_else(|| {
        CliError::Message("seed needs --target <address|domain>, or --clear".to_string())
    })?;
    let guard = app.scope()?;
    sync_scope(app, &store, &guard)?;
    let target = sanitize_target(target);
    let mut allowed = Vec::new();
    let mut denied = Vec::new();
    for row in lab_surface(&target)? {
        if guard.check(row.value()).is_allowed() {
            allowed.push(row);
        } else {
            denied.push(row.value().to_string());
        }
    }
    if allowed.is_empty() {
        println!(
            "{} nothing for {target} is in scope; run `aegis scope add {target}` first",
            style::deny()
        );
        return Ok(EXIT_SCOPE);
    }
    let mut assets = 0usize;
    let mut services = 0usize;
    for row in &allowed {
        match row {
            SeedRow::Asset(..) => assets += 1,
            SeedRow::Service { .. } => services += 1,
        }
    }
    let scope_note = if denied.is_empty() {
        String::new()
    } else {
        format!(", {} out of scope", denied.len())
    };
    let detail = format!("{target} -> {assets} asset(s), {services} service(s){scope_note}");
    if args.dry_run {
        println!("{} would seed {detail}", style::info());
    } else {
        let engagement = guard.scope().engagement.clone();
        for row in &allowed {
            row.write(&store, &engagement)?;
        }
        app.audit().record("store.seed", &detail, "seeded")?;
        println!("{} seeded {detail}", style::allow());
    }
    for row in &allowed {
        println!("  {}", row.label());
    }
    for value in &denied {
        println!("{} {value} is out of scope, skipped", style::warn());
    }
    Ok(EXIT_OK)
}

fn pcap(app: &App, args: PcapArgs) -> Result<u8, CliError> {
    match args.command {
        Some(PcapCommand::Inspect {
            file,
            json,
            save,
            use_tshark,
            profile,
        }) => {
            if use_tshark {
                return pcap_through_tshark(app, &file, &profile, json, save);
            }
            summarize_capture(app, &file, json, save)
        }
        None => match args.file {
            Some(file) => summarize_capture(app, &file, args.json, args.save),
            None => Err(CliError::Message(
                "pass a capture file: `aegis pcap <FILE>` or `aegis pcap inspect <FILE>`"
                    .to_string(),
            )),
        },
    }
}

fn summarize_capture(app: &App, file: &Path, json: bool, save: bool) -> Result<u8, CliError> {
    let summary = aegis_parsers::summarize_pcap_file(file)?;
    if json {
        let encoded = serde_json::to_string_pretty(&summary)
            .map_err(|error| CliError::Message(format!("cannot encode summary: {error}")))?;
        println!("{encoded}");
        return Ok(EXIT_OK);
    }
    println!("{} {}", style::heading("capture"), file.display());
    println!(
        "format {} · link type {} · packets {} · bytes {}",
        summary.format, summary.link_type, summary.packets, summary.bytes
    );
    if let (Some(first), Some(last)) = (summary.first_timestamp, summary.last_timestamp) {
        println!(
            "window {} -> {} ({}s)",
            first.to_rfc3339(),
            last.to_rfc3339(),
            (last - first).num_seconds()
        );
    }
    let protocols = summary
        .protocols
        .iter()
        .map(|(name, count)| format!("{name} {count}"))
        .collect::<Vec<_>>()
        .join(" · ");
    if !protocols.is_empty() {
        println!("protocols {protocols}");
    }
    if !summary.dns_queries.is_empty() {
        println!("dns queries");
        for query in summary.dns_queries.iter().take(20) {
            println!(
                "  {:<44} {:<6} x{}",
                query.name, query.record_type, query.count
            );
        }
    }
    if !summary.http_requests.is_empty() {
        println!("http requests");
        for request in summary.http_requests.iter().take(20) {
            println!(
                "  {:<7} {:<28} {}{}",
                request.method,
                request.host.as_deref().unwrap_or("-"),
                request.uri,
                request
                    .user_agent
                    .as_deref()
                    .map(|agent| format!("  [{agent}]"))
                    .unwrap_or_default()
            );
        }
    }
    if !summary.top_talkers.is_empty() {
        println!("top talkers");
        for talker in &summary.top_talkers {
            println!(
                "  {:<40} {:>6} packets {:>10} bytes",
                talker.host, talker.packets, talker.bytes
            );
        }
    }
    if !summary.flows.is_empty() {
        println!("flows");
        for flow in summary.flows.iter().take(20) {
            println!(
                "  {:<16} -> {:<16} {:<5} {:<4} {:>9} bytes",
                flow.source, flow.destination, flow.destination_port, flow.protocol, flow.bytes
            );
        }
    }
    if save {
        let guard = app.scope()?;
        let store = app.store()?;
        sync_scope(app, &store, &guard)?;
        let engagement = guard.scope().engagement.clone();
        let audit = app.audit();
        let pcap_file = file.display().to_string();
        // A capture is attacker-controlled input. The built-in reader is the
        // one path that turns packets into store rows without a parser, so it
        // must apply the same scope review as `keep_reported_in_scope`: an
        // out-of-scope host or flow is evidence the engagement never allowed.
        let mut refused: Vec<String> = Vec::new();
        let mut accepted = Vec::new();
        for flow in &summary.flows {
            if !guard.review(&flow.source).is_allowed()
                || !guard.review(&flow.destination).is_allowed()
            {
                refused.push(format!("flow {} -> {}", flow.source, flow.destination));
                continue;
            }
            accepted.push(PacketFlow::new(
                &engagement,
                &pcap_file,
                flow.source.clone(),
                flow.destination.clone(),
                flow.destination_port,
                &flow.protocol,
                flow.bytes,
            ));
        }
        // One transaction for the whole capture: a million-flow import must
        // not pay a commit per row.
        let flows = store.save_flows(&accepted)?;
        let mut hosts = 0usize;
        for talker in &summary.top_talkers {
            if !guard.review(&talker.host).is_allowed() {
                refused.push(format!("host {}", talker.host));
                continue;
            }
            if store.upsert_host(&Host::new(&engagement, talker.host.clone()))? {
                hosts += 1;
            }
        }
        if !refused.is_empty() {
            audit.record(
                "ingest.out_of_scope",
                &format!("pcap:{pcap_file}"),
                &format!(
                    "{} not recorded: {}",
                    refused.len(),
                    summarize_records(&refused)
                ),
            )?;
            println!(
                "{} {} capture record(s) outside the engagement, not recorded: {}",
                style::warn(),
                refused.len(),
                summarize_records(&refused)
            );
        }
        println!(
            "{} saved {} flow(s) and {} host(s) of engagement {}",
            style::info(),
            flows,
            hosts,
            engagement
        );
    }
    Ok(EXIT_OK)
}

/// `aegis pcap inspect --use-tshark`: normalizes through the tshark manifest.
fn pcap_through_tshark(
    app: &App,
    file: &Path,
    profile: &str,
    json: bool,
    save: bool,
) -> Result<u8, CliError> {
    let registry = app.registry()?;
    let manifest = registry.require("tshark")?;
    // The helper spawns a process outside `aegis run`, so it keeps its own
    // audit trail: a refused allow-list, a spawn error and a finished run all
    // land in the same hash chain as a regular tool run.
    let detail = format!("{}:{} -> {}", manifest.id, profile, file.display());
    let audit = app.audit();
    // This path spawns tshark directly instead of going through `aegis run`,
    // so it must honour the same binary allow-list. Otherwise
    // `pcap inspect --use-tshark` is a way around a reviewed allow-list.
    if !app.config.binary_allowed(&manifest.binary) {
        audit.record("run.blocked", &detail, "binary not allowed")?;
        println!(
            "{} {ALLOW_LIST_REFUSAL} binary {} is not listed in allow_binaries",
            style::deny(),
            manifest.binary
        );
        return Ok(EXIT_SCOPE);
    }
    let (profile_name, tool_profile) = manifest.profile(Some(profile))?;
    let profile_name = profile_name.to_string();
    if runner::find_in_path(&manifest.binary).is_none() {
        return Err(CliError::Message(format!(
            "{} is not installed; install it for --use-tshark or drop the flag to use the built-in reader",
            manifest.binary
        )));
    }
    let absolute = std::path::absolute(file).unwrap_or_else(|_| file.to_path_buf());
    if !absolute.is_file() {
        return Err(CliError::Message(format!(
            "capture file {} does not exist",
            absolute.display()
        )));
    }
    let mut values = BTreeMap::new();
    values.insert(
        "input_pcap".to_string(),
        absolute.to_string_lossy().into_owned(),
    );
    let plan = manifest.render(Some(&profile_name), &values)?;
    let timeout = Duration::from_secs(
        manifest
            .timeout_for(tool_profile)
            .min(app.config.max_runtime_secs),
    );
    // This helper is a second path to the same child process, so it takes the
    // same concurrency slot and the same optional sandbox as `aegis run`.
    let limiter = Limiter::new(app.config.max_concurrency, app.config.requests_per_second);
    let permit = limiter.acquire(&manifest.id, manifest.rate_limit_for(tool_profile));
    audit.record("run.start", &detail, "running")?;
    // This helper only reads the capture, so it needs no writable bind; the
    // fresh `/tmp` from the sandbox covers any temporary file tshark creates.
    let outcome = runner::run_sandboxed(&plan, timeout, app.config.sandbox, &[]);
    drop(permit);
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(error) => {
            audit.record("run.finish", &detail, "spawn_error")?;
            return Err(error.into());
        }
    };
    if !outcome.succeeded() {
        let reason = if outcome.timed_out {
            "timed out".to_string()
        } else {
            format!(
                "exited with {}",
                outcome
                    .exit_code
                    .map(|code| code.to_string())
                    .unwrap_or_else(|| "no exit code".to_string())
            )
        };
        audit.record("run.finish", &detail, outcome.status.as_str())?;
        println!("{} {} {}", style::deny(), manifest.id, reason);
        return Ok(exit_for(outcome.status));
    }
    // A capture can carry credentials in cleartext HTTP headers; redact before
    // the normalizer turns the text into records that reach the store.
    let redactor = Redactor::from_env();
    let text = redactor.text(&outcome.stdout_text());
    let parsed = parse_output(
        OutputFormat::TsharkJson,
        &text,
        &ParseContext::new(manifest.id.clone(), absolute.display().to_string()),
    )?;
    audit.record("run.finish", &detail, "succeeded")?;
    let (assets, services, findings) = parsed.counts();

    if json {
        let encoded = serde_json::to_string_pretty(&serde_json::json!({
            "tool": manifest.id.clone(),
            "profile": profile_name,
            "assets": assets,
            "services": services,
            "findings": findings,
        }))
        .map_err(|error| CliError::Message(format!("cannot encode summary: {error}")))?;
        println!("{encoded}");
    } else {
        println!(
            "{} {} via {}",
            style::heading("capture"),
            absolute.display(),
            manifest.id
        );
        println!(
            "profile {profile_name} · assets {assets} · services {services} · findings {findings}"
        );
        for asset in parsed.assets.iter().take(20) {
            println!("  {:<8} {}", asset.kind.as_str(), asset.value);
        }
    }

    if save {
        let scope = app.scope().ok();
        let engagement = scope
            .as_ref()
            .map(|guard| guard.scope().engagement.clone())
            .unwrap_or_else(|| "local".to_string());
        let store = app.store()?;
        let audit = app.audit();
        if let Some(guard) = &scope {
            sync_scope(app, &store, guard)?;
        }
        // The normalizer output comes from attacker-controlled packets; review
        // it before it becomes evidence, exactly like a scanner's output.
        let (parsed, refused) = keep_reported_in_scope(parsed, scope.as_ref());
        if !refused.is_empty() {
            audit.record(
                "ingest.out_of_scope",
                &format!("pcap:{}", absolute.display()),
                &format!(
                    "{} not recorded: {}",
                    refused.len(),
                    summarize_records(&refused)
                ),
            )?;
            println!(
                "{} {} reported record(s) outside the engagement, not recorded: {}",
                style::warn(),
                refused.len(),
                summarize_records(&refused)
            );
        }
        for asset in &parsed.assets {
            store.upsert_asset(asset)?;
        }
        for service in &parsed.services {
            store.record_service(&engagement, service)?;
        }
        for finding in &parsed.findings {
            store.save_finding(finding)?;
        }
        let (saved_assets, saved_services, _) = parsed.counts();
        println!(
            "{} saved {saved_assets} asset(s) and {saved_services} service(s) of engagement {engagement}",
            style::info()
        );
    }
    Ok(EXIT_OK)
}

fn report(app: &App, args: ReportArgs) -> Result<u8, CliError> {
    let store = app.store()?;
    let engagement = app.scope().ok().map(|guard| guard.scope().clone());
    let data = ReportData {
        generated_at: Utc::now(),
        engagement,
        stats: store.stats()?,
        findings: store.list_findings()?,
        assets: store.list_assets()?,
        services: store.list_services()?,
        runs: store.list_runs()?,
        artifacts: store.list_artifacts()?,
    };
    let (body, extension) = match args.format {
        ReportFormat::Markdown => (render_markdown(&data, app.lang), "md"),
        ReportFormat::Html => (render_html(&data, app.lang), "html"),
        ReportFormat::Json => (render_findings_json(&data), "json"),
        ReportFormat::Csv => (render_findings_csv(&data), "csv"),
        ReportFormat::Sarif => (render_findings_sarif(&data), "sarif"),
    };
    let out = match args.out {
        // Operator-supplied paths are relative to the invocation directory.
        Some(path) => path,
        None => app.reports_dir().join(format!(
            "engagement-{}.{extension}",
            Utc::now().format("%Y%m%d-%H%M%S")
        )),
    };
    if let Some(parent) = out.parent() {
        create_dir(parent)?;
    }
    write_file(&out, body.as_bytes())?;
    println!(
        "{} {} ({} bytes)",
        style::allow(),
        out.display(),
        body.len()
    );
    Ok(EXIT_OK)
}

fn results(app: &App, command: ResultsCommand) -> Result<u8, CliError> {
    match command {
        ResultsCommand::Summary => stats(app),
    }
}

fn stats(app: &App) -> Result<u8, CliError> {
    let store = app.store()?;
    let stats = store.stats()?;
    println!("{}", style::heading("Engagement counters"));
    println!(
        "  runs {} · assets {} · services {} · findings {} · artifacts {} · hosts {} · flows {}",
        stats.runs,
        stats.assets,
        stats.services,
        stats.findings,
        stats.artifacts,
        stats.hosts,
        stats.flows
    );
    println!("  high + critical {}", stats.high_or_critical());
    for severity in Severity::ALL.iter().rev() {
        println!(
            "    {:<10} {}",
            severity.as_str(),
            stats
                .by_severity
                .get(severity.as_str())
                .copied()
                .unwrap_or(0)
        );
    }
    Ok(EXIT_OK)
}

fn print_execution(app: &App, executed: &Executed) {
    match executed.run.status {
        RunStatus::Blocked => {
            let key = match executed.run.error.as_deref() {
                Some(error) if error.starts_with(ALLOW_LIST_REFUSAL) => "run.not_allowed",
                Some(error) if error.starts_with(RISK_GATE_REFUSAL) => "run.risk_blocked",
                Some(error) if error.starts_with(LAB_SAFE_REFUSAL) => "run.lab_safe_blocked",
                _ => "run.blocked",
            };
            println!(
                "  {} {} — {}",
                style::deny(),
                executed.run.tool_id,
                app.t(key)
            );
            if let Some(error) = &executed.run.error {
                println!("  {} {error}", style::warn());
            }
        }
        RunStatus::Planned => {
            println!("  {} {}", style::info(), app.t("run.planned"));
            println!("  {}", executed.run.command);
        }
        status => {
            println!(
                "  {} {}",
                style::status(status),
                style::dim(&executed.run.tool_id)
            );
            if let Some(error) = &executed.run.error {
                println!("  {} {error}", style::warn());
            }
            let (assets, services, findings) = executed.parsed.counts();
            println!("  assets {assets} · services {services} · findings {findings}");
            if let Some(key) = executed.notice {
                println!("  {} {}", style::warn(), app.t(key));
            }
        }
    }
    if let Some(path) = &executed.output_path {
        println!("  output {}", path.display());
    }
}

fn exit_for(status: RunStatus) -> u8 {
    match status {
        RunStatus::Blocked => EXIT_SCOPE,
        RunStatus::Failed | RunStatus::TimedOut => EXIT_RUN,
        RunStatus::Interrupted => EXIT_INTERRUPTED,
        _ => EXIT_OK,
    }
}

/// Short profile summary for the listing table; `*` marks the default.
fn profile_label(manifest: &ToolManifest) -> String {
    let default = match &manifest.default_profile {
        Some(name) => name.clone(),
        None => manifest.profiles.keys().next().cloned().unwrap_or_default(),
    };
    match manifest.profiles.len() {
        0 => String::new(),
        1 => default,
        count => format!("{default}* +{}", count - 1),
    }
}

fn output_filename(manifest: &ToolManifest) -> String {
    match manifest.output.as_ref().map(|spec| spec.format) {
        Some(OutputFormat::NmapXml) => "scan.xml".to_string(),
        Some(OutputFormat::HttpxJsonl) => "httpx.jsonl".to_string(),
        Some(OutputFormat::NucleiJsonl) => "nuclei.jsonl".to_string(),
        Some(OutputFormat::FfufJson) => "ffuf.json".to_string(),
        Some(OutputFormat::TsharkJson) => "tshark.jsonl".to_string(),
        _ => "output.txt".to_string(),
    }
}

fn create_dir(path: &Path) -> Result<(), CliError> {
    std::fs::create_dir_all(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn write_file(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    std::fs::write(path, bytes).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// Comma-separated verified addresses, for the audit trail and scope output.
fn pinned_summary(target: &AuthorizedTarget) -> String {
    target
        .ips()
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// Drops the records a tool reported for a surface the engagement never
/// authorized.
///
/// Findings stay: their target is the authorized input, and a redirect to an
/// outside host can be exactly the observation worth keeping. Assets and
/// services do not — they would become a page the next step consumes and a row
/// every report repeats.
fn keep_reported_in_scope(
    parsed: ParseOutput,
    guard: Option<&ScopeGuard>,
) -> (ParseOutput, Vec<String>) {
    let Some(guard) = guard else {
        return (parsed, Vec::new());
    };
    let mut kept = ParseOutput::default();
    let mut refused = Vec::new();
    for asset in parsed.assets {
        if guard.review(&asset.value).is_allowed() {
            kept.assets.push(asset);
        } else {
            refused.push(format!("{} {}", asset.kind.as_str(), asset.value));
        }
    }
    for service in parsed.services {
        if guard.review(&service.asset).is_allowed() {
            kept.services.push(service);
        } else {
            refused.push(format!("service {}:{}", service.asset, service.port));
        }
    }
    kept.findings = parsed.findings;
    (kept, refused)
}

/// Shows the first few refused records and counts the rest.
fn summarize_records(records: &[String]) -> String {
    let shown: Vec<&str> = records.iter().take(3).map(String::as_str).collect();
    match records.len().checked_sub(shown.len()) {
        Some(rest) if rest > 0 => format!("{}, +{} more", shown.join(", "), rest),
        _ => shown.join(", "),
    }
}

#[cfg(test)]
mod tests {
    use aegis_core::model::Severity;

    use super::*;

    #[test]
    fn a_tier_c_normalizer_runs_under_the_sandbox_and_limiter() {
        let limiter = Limiter::new(1, 0);
        let normalizer = SandboxedNormalizer {
            sandbox: Sandbox::Off,
            writable: Vec::new(),
            limiter: &limiter,
            tool: "demo",
            limit: Some(RateLimit {
                max_concurrency: Some(1),
                requests_per_second: None,
            }),
        };
        let plan = if cfg!(windows) {
            CommandPlan::new("cmd", vec!["/C".to_string(), "more".to_string()])
        } else {
            CommandPlan::new("/bin/sh", vec!["-c".to_string(), "cat".to_string()])
        };
        let outcome = ExternalRunner::run(&normalizer, &plan, b"aegis", Duration::from_secs(30))
            .expect("normalizer");
        assert_eq!(outcome.status, RunStatus::Succeeded);
        assert!(outcome.stdout_text().contains("aegis"));
        // The slot is released after the process exits, so a second normalizer
        // with `max_concurrency = 1` still starts instead of waiting on itself.
        let second = ExternalRunner::run(&normalizer, &plan, b"again", Duration::from_secs(30))
            .expect("second normalizer");
        assert!(second.stdout_text().contains("again"));
    }

    #[test]
    fn a_reported_host_outside_the_engagement_is_not_recorded() {
        use aegis_core::model::{Asset, AssetKind, Service};

        let mut scope = aegis_core::TargetScope::new("ENG-2026-048", "client");
        scope.allow_cidr("192.0.2.0/24").expect("cidr");
        scope.allow_domain("lab.example").expect("domain");
        let guard = ScopeGuard::new(scope).expect("guard");

        let mut parsed = ParseOutput::default();
        for (kind, value) in [
            (AssetKind::Url, "http://192.0.2.10:8080/admin"),
            (AssetKind::Url, "http://cdn.example.net/beacon.js"),
            (AssetKind::Domain, "lab.example"),
            (AssetKind::Domain, "cdn.example.net"),
        ] {
            parsed.assets.push(Asset::new(kind, value, "httpx"));
        }
        parsed
            .services
            .push(Service::new("192.0.2.10", 8080, "tcp"));
        parsed
            .services
            .push(Service::new("cdn.example.net", 443, "tcp"));

        let (kept, refused) = keep_reported_in_scope(parsed, Some(&guard));
        assert_eq!(kept.assets.len(), 2, "{:?}", kept.assets);
        assert_eq!(kept.services.len(), 1);
        assert_eq!(refused.len(), 3);
        assert!(refused.iter().any(|row| row.contains("cdn.example.net")));
        assert!(refused
            .iter()
            .any(|row| row == "service cdn.example.net:443"));

        // Without a guard an offline engagement ingests what it reported.
        let mut local = ParseOutput::default();
        local
            .assets
            .push(Asset::new(AssetKind::Ip, "203.0.113.9", "nmap"));
        let (kept, refused) = keep_reported_in_scope(local, None);
        assert_eq!(kept.assets.len(), 1);
        assert!(refused.is_empty());
    }

    #[test]
    fn authorized_urls_keep_their_port_for_the_tool_and_lose_their_password() {
        let mut scope = aegis_core::TargetScope::new("ENG-2026-042", "client");
        scope.allow_ip("192.0.2.10").expect("ip");
        let guard = ScopeGuard::new(scope).expect("guard");
        let target = guard
            .authorize("https://user:secret@192.0.2.10:8443/login?x=1")
            .expect("authorized");
        assert_eq!(target.original(), "https://192.0.2.10:8443/login?x=1");
        assert_eq!(pinned_summary(&target), "192.0.2.10");
    }

    #[test]
    fn exit_codes_follow_the_documented_contract() {
        assert_eq!(exit_for(RunStatus::Succeeded), 0);
        assert_eq!(exit_for(RunStatus::Planned), 0);
        assert_eq!(exit_for(RunStatus::Blocked), 3);
        assert_eq!(exit_for(RunStatus::Failed), 4);
        assert_eq!(exit_for(RunStatus::TimedOut), 4);
        assert_eq!(exit_for(RunStatus::Interrupted), 130);
    }

    #[test]
    fn step_states_collapse_to_the_first_reason_to_stop() {
        assert_eq!(step_state_for(&[]), StepState::Pending);
        assert_eq!(
            step_state_for(&[RunStatus::Succeeded, RunStatus::Succeeded]),
            StepState::Succeeded
        );
        assert_eq!(
            step_state_for(&[RunStatus::Succeeded, RunStatus::Interrupted]),
            StepState::Interrupted
        );
        assert_eq!(
            step_state_for(&[RunStatus::Interrupted, RunStatus::Blocked]),
            StepState::Interrupted
        );
        assert_eq!(
            step_state_for(&[RunStatus::Blocked, RunStatus::Failed]),
            StepState::Blocked
        );
        assert_eq!(
            step_state_for(&[RunStatus::Failed, RunStatus::TimedOut]),
            StepState::Failed
        );
        assert_eq!(
            step_state_for(&[RunStatus::Planned, RunStatus::Planned]),
            StepState::Planned
        );
    }

    #[test]
    fn output_file_names_follow_the_parser_dialect() {
        let yaml = DEMO_MANIFEST;
        let manifest: ToolManifest = serde_yaml::from_str(yaml).expect("manifest");
        assert_eq!(output_filename(&manifest), "scan.xml");
    }

    #[test]
    fn capture_manifests_read_a_file_instead_of_a_network_target() {
        let manifest: ToolManifest = serde_yaml::from_str(include_str!(
            "../../../manifests/tools/04_traffic_wireshark/tshark.yaml"
        ))
        .expect("manifest");
        manifest.validate().expect("valid");
        assert!(!manifest.requires_scope);
        assert!(manifest.placeholders.contains_key("input_pcap"));
        assert_eq!(output_filename(&manifest), "tshark.jsonl");
    }

    #[test]
    fn scope_rules_classify_networks_addresses_and_domains() {
        let label = |raw: &str| match ScopeRule::parse(raw) {
            Ok(rule) => rule.label(),
            Err(error) => panic!("{raw}: {error}"),
        };
        assert_eq!(label("10.10.11.24/32"), "cidr:10.10.11.24/32");
        assert_eq!(label("10.10.0.1"), "ip:10.10.0.1");
        assert_eq!(label("*.lab.example"), "domain:*.lab.example");
        assert!(ScopeRule::parse("not a host").is_err());
        assert!(ScopeRule::parse("").is_err());
    }

    #[test]
    fn doctor_rows_keep_the_colon_in_one_column() {
        let ok = doctor_row("[OK]", "[OK]".to_string(), "nmap", "/usr/bin/nmap");
        let miss = doctor_row("[MISS]", "[MISS]".to_string(), "zeek", "install");
        assert_eq!(ok.find(" : "), miss.find(" : "));
        assert!(ok.starts_with("[OK]   nmap "));
        assert!(miss.starts_with("[MISS] zeek "));
    }

    #[test]
    fn tool_labels_add_the_manifest_count_only_when_needed() {
        assert_eq!(tool_label("nmap", 1), "nmap");
        assert_eq!(tool_label("httpx", 3), "httpx (3 tools)");
    }

    #[test]
    fn consumed_targets_come_from_the_store_and_stay_in_scope() {
        use aegis_core::model::{new_id, Asset, AssetKind};

        let path = std::env::temp_dir().join(format!("{}.redb", new_id("aegis-consumes")));
        let audit_path = path.with_extension("jsonl");
        let store = Store::open(&path).expect("store");
        for (host, port, name) in [
            ("192.0.2.10", 8080u16, "http"),
            ("192.0.2.10", 22, "ssh"),
            ("198.51.100.9", 80, "http"),
            ("2001:db8::5", 8443, "https"),
        ] {
            let mut service = Service::new(host, port, "tcp");
            service.name = Some(name.to_string());
            store.save_service(&service).expect("service");
        }
        store
            .save_asset(&Asset::new(AssetKind::Ip, "192.0.2.11", "nmap"))
            .expect("asset");

        let mut scope = TargetScope::new("ENG-2026-051", "local lab");
        scope.allow_cidr("192.0.2.0/24").expect("cidr");
        scope.allow_cidr("2001:db8::/32").expect("ipv6 cidr");
        let guard = ScopeGuard::new(scope).expect("guard");
        let audit = AuditLog::new(audit_path.clone());
        let mut step = WorkflowStep {
            id: "probe".to_string(),
            tool: "httpx".to_string(),
            profile: None,
            inputs: BTreeMap::new(),
            needs: Vec::new(),
            consumes: vec!["services[where=http|https]".to_string()],
            produces: Vec::new(),
        };

        let targets =
            consumed_targets(&guard, &store, &audit, &step, "httpx:probe").expect("resolve");
        let urls: Vec<&str> = targets.iter().map(AuthorizedTarget::original).collect();
        assert_eq!(
            urls,
            ["http://192.0.2.10:8080", "https://[2001:db8::5]:8443"],
            "ssh and the out-of-scope service are skipped"
        );

        step.consumes = vec!["assets[kind=ip]".to_string()];
        let targets = consumed_targets(&guard, &store, &audit, &step, "nmap:udp").expect("resolve");
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].original(), "192.0.2.11");

        step.consumes = vec!["services[where=https]".to_string()];
        let targets =
            consumed_targets(&guard, &store, &audit, &step, "testssl:tls").expect("resolve");
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].original(), "https://[2001:db8::5]:8443");

        drop(store);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&audit_path);
    }

    const BULK_PARAMS: &str = r#"
schema_version: 2
id: bulk-probe
binary: bulk-probe
category: web-assessment
phase: 3
name: { en: Bulk probe, pl: Masowa sonda }
description: { en: Probes a page., pl: Sonduje stronę. }
requires_scope: true
params:
  targets:
    type: url_list
    source: "services[where=http|https]"
profiles:
  list:
    description: { en: Read the page from a file., pl: Czyta stronę z pliku. }
    args: ["-l", "{targets}"]
placeholders:
  targets: { kind: targets_file, required: true }
"#;

    const ONE_URL_PARAMS: &str = r#"
schema_version: 2
id: one-url
binary: one-url
category: web-assessment
phase: 3
name: { en: One URL, pl: Jeden URL }
description: { en: Probes one endpoint., pl: Sonduje jeden endpoint. }
requires_scope: false
params:
  targets:
    type: url_list
    source: "services[where=http;port=8080]"
profiles:
  single:
    description: { en: One endpoint., pl: Jeden endpoint. }
    args: ["-u", "{targets}"]
placeholders:
  targets: { kind: url, required: true }
"#;

    #[test]
    fn param_sources_fill_the_arguments_they_name() {
        use aegis_core::model::new_id;

        let path = std::env::temp_dir().join(format!("{}.redb", new_id("aegis-params")));
        let audit_path = path.with_extension("jsonl");
        let run_dir = path.with_extension("run");
        std::fs::create_dir_all(&run_dir).expect("run dir");
        let store = Store::open(&path).expect("store");
        for (host, port, name) in [
            ("192.0.2.10", 8080u16, "http"),
            ("192.0.2.10", 22, "ssh"),
            ("2001:db8::5", 8443, "https"),
        ] {
            let mut service = Service::new(host, port, "tcp");
            service.name = Some(name.to_string());
            store.save_service(&service).expect("service");
        }

        let mut scope = TargetScope::new("ENG-2026-052", "local lab");
        scope.allow_cidr("192.0.2.0/24").expect("cidr");
        scope.allow_cidr("2001:db8::/32").expect("ipv6 cidr");
        let guard = ScopeGuard::new(scope).expect("guard");
        let audit = AuditLog::new(audit_path.clone());

        let bulk: ToolManifest = serde_yaml::from_str(BULK_PARAMS).expect("manifest");
        bulk.validate().expect("valid");
        let resolved = param_values(
            Some(&guard),
            &store,
            &audit,
            &bulk,
            "192.0.2.10",
            "bulk-probe:list",
        )
        .expect("resolve");
        assert_eq!(
            resolved["targets"],
            ["http://192.0.2.10:8080", "https://[2001:db8::5]:8443"],
            "ssh yields no URL and the page keeps its order"
        );
        let mut values = BTreeMap::new();
        inject_params(&bulk, &resolved, &run_dir, &mut values).expect("inject");
        let page = PathBuf::from(values.get("targets").expect("file value"));
        assert_eq!(
            std::fs::read_to_string(&page).expect("page"),
            "http://192.0.2.10:8080\nhttps://[2001:db8::5]:8443\n"
        );
        let plan = bulk.render(None, &values).expect("render");
        assert_eq!(
            plan.args,
            ["-l".to_string(), page.to_string_lossy().into_owned()]
        );

        let one: ToolManifest = serde_yaml::from_str(ONE_URL_PARAMS).expect("manifest");
        one.validate().expect("valid");
        let resolved = param_values(Some(&guard), &store, &audit, &one, "192.0.2.10", "one-url")
            .expect("resolve");
        let mut values = BTreeMap::new();
        inject_params(&one, &resolved, &run_dir, &mut values)
            .expect("one value fills one argument");
        assert_eq!(values["targets"], "http://192.0.2.10:8080");

        let mut wide = resolved.clone();
        wide.insert(
            "targets".to_string(),
            vec![
                "http://192.0.2.10:8080".to_string(),
                "http://192.0.2.11".to_string(),
            ],
        );
        let error = inject_params(&one, &wide, &run_dir, &mut BTreeMap::new())
            .expect_err("a page cannot fill one argument");
        assert!(
            error.to_string().contains("takes one"),
            "the refusal names the slot: {error}"
        );

        drop(store);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&audit_path);
        let _ = std::fs::remove_dir_all(&run_dir);
    }

    #[test]
    fn a_param_override_cannot_move_evidence_or_reassign_the_target() {
        let manifest: ToolManifest = serde_yaml::from_str(
            r#"
schema_version: 2
id: overrides
binary: overrides
category: web-assessment
phase: 3
name: { en: Overrides, pl: Nadpisania }
description: { en: Exercises overrides., pl: Sprawdza nadpisania. }
requires_scope: false
profiles:
  one:
    description: { en: One profile., pl: Jeden profil. }
    args: ["-o", "{output}", "-w", "{wordlist}"]
placeholders:
  output: { kind: output_path, required: true }
  wordlist: { kind: wordlist, required: true }
"#,
        )
        .expect("manifest");
        manifest.validate().expect("valid");

        let mut values = BTreeMap::new();
        values.insert("output".to_string(), "/runs/run-1/output.txt".to_string());
        let mut overrides = BTreeMap::new();
        overrides.insert("output".to_string(), "../../etc/passwd".to_string());
        overrides.insert("target".to_string(), "192.0.2.9".to_string());
        overrides.insert("wordlist".to_string(), "/lists/common.txt".to_string());
        apply_overrides(&manifest, &overrides, &mut values).expect("overrides");

        assert_eq!(
            values["output"], "/runs/run-1/output.txt",
            "the run directory owns the artifact path"
        );
        assert_eq!(values["wordlist"], "/lists/common.txt");
        assert!(
            !values.contains_key("target"),
            "the guard authorizes the target, not --param"
        );
    }

    #[test]
    fn a_consumed_step_batches_only_when_the_profile_reads_a_file() {
        let bulk: ToolManifest = serde_yaml::from_str(BULK_PARAMS).expect("manifest");
        bulk.validate().expect("valid");
        let (_, list) = bulk.profile(None).expect("profile");
        assert!(bulk.reads_target_page());
        assert!(
            batches_consumed_page(&bulk, list),
            "a file slot plus a list param batches the page"
        );

        let one: ToolManifest = serde_yaml::from_str(ONE_URL_PARAMS).expect("manifest");
        one.validate().expect("valid");
        let (_, single) = one.profile(None).expect("profile");
        assert!(!one.reads_target_page());
        assert!(
            !batches_consumed_page(&one, single),
            "a single URL slot keeps running per record"
        );

        // nuclei declares both shapes, so the same tool batches or not
        // depending on which profile the step selects.
        let nuclei: ToolManifest = serde_yaml::from_str(include_str!(
            "../../../manifests/tools/03_web_assessment/nuclei.yaml"
        ))
        .expect("manifest");
        nuclei.validate().expect("valid");
        let (_, scan) = nuclei.profile(Some("scan")).expect("scan");
        let (_, page) = nuclei.profile(Some("scan_list")).expect("scan_list");
        assert!(!batches_consumed_page(&nuclei, scan));
        assert!(batches_consumed_page(&nuclei, page));
    }

    #[test]
    fn a_page_run_writes_every_record_to_one_file() {
        use aegis_core::model::new_id;

        let path = std::env::temp_dir().join(format!("{}.redb", new_id("aegis-page")));
        let audit_path = path.with_extension("jsonl");
        let base = path.with_extension("run");
        std::fs::create_dir_all(&base).expect("base dir");
        let store = Store::open(&path).expect("store");
        let mut scope = TargetScope::new("ENG-2026-053", "local lab");
        scope.allow_cidr("192.0.2.0/24").expect("cidr");
        scope.allow_cidr("2001:db8::/32").expect("ipv6 cidr");
        let guard = ScopeGuard::new(scope).expect("guard");
        let audit = AuditLog::new(audit_path.clone());
        let config = Config::default();
        let limiter = Limiter::new(4, 0);
        let execution = Execution {
            config: &config,
            scope: Some(&guard),
            store: &store,
            audit: &audit,
            limiter: &limiter,
            wordlist: None,
            pcap: None,
            dry_run: true,
            confirm: false,
            lab_safe: false,
        };
        let manifest: ToolManifest = serde_yaml::from_str(BULK_PARAMS).expect("manifest");
        let page = [
            guard.authorize("http://192.0.2.10:8080").expect("first"),
            guard
                .authorize("https://[2001:db8::5]:8443")
                .expect("second"),
        ];
        let executed = execution
            .execute_page(&manifest, "list", &page, &base, &BTreeMap::new())
            .expect("page run");
        assert_eq!(executed.run.target, "page of 2 targets");
        assert!(
            executed.run.command.contains("-l"),
            "one command line for the whole page: {}",
            executed.run.command
        );
        let file = base.join(&executed.run.id).join("targets.txt");
        assert_eq!(
            std::fs::read_to_string(&file).expect("targets file"),
            "http://192.0.2.10:8080\nhttps://[2001:db8::5]:8443\n",
            "every record is one line of the same file"
        );

        drop(store);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&audit_path);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_page_is_written_with_the_addresses_the_guard_pinned() {
        use aegis_core::model::new_id;

        let path = std::env::temp_dir().join(format!("{}.redb", new_id("aegis-pinned")));
        let audit_path = path.with_extension("jsonl");
        let base = path.with_extension("run");
        std::fs::create_dir_all(&base).expect("base dir");
        let store = Store::open(&path).expect("store");
        let mut scope = TargetScope::new("ENG-2026-054", "local lab");
        scope.allow_cidr("10.20.0.0/24").expect("cidr");
        scope.allow_domain("app.example.com").expect("domain");
        let guard = ScopeGuard::with_resolver(scope, |_| {
            Some(vec!["10.20.0.77".parse().expect("pinned ip")])
        })
        .expect("guard");
        let audit = AuditLog::new(audit_path.clone());
        let config = Config::default();
        let limiter = Limiter::new(4, 0);
        let execution = Execution {
            config: &config,
            scope: Some(&guard),
            store: &store,
            audit: &audit,
            limiter: &limiter,
            wordlist: None,
            pcap: None,
            dry_run: true,
            confirm: false,
            lab_safe: false,
        };
        let manifest: ToolManifest = serde_yaml::from_str(BULK_PARAMS).expect("manifest");
        let page = [guard
            .authorize("https://app.example.com:8443/login")
            .expect("authorized")];
        let executed = execution
            .execute_page(&manifest, "list", &page, &base, &BTreeMap::new())
            .expect("page run");
        let file = base.join(&executed.run.id).join("targets.txt");
        assert_eq!(
            std::fs::read_to_string(&file).expect("targets file"),
            "https://10.20.0.77:8443/login\n",
            "the page carries the pinned address, not a name the tool would resolve again"
        );

        drop(store);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&audit_path);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_workflow_input_cannot_fill_a_scope_target_slot() {
        let yaml = r#"
id: endpoint-demo
binary: nmap
category: web
phase: 1
name:
  en: Endpoint demo
  pl: Endpoint demo
description:
  en: A manifest with a second scope-target slot.
  pl: Manifest z drugim slotem celu.
risk_level: low
default_profile: run
profiles:
  run:
    description:
      en: Probe the endpoint.
      pl: Sondowanie endpointu.
    args: ["{endpoint}"]
placeholders:
  target: { kind: scope_target, required: false }
  endpoint: { kind: scope_target, required: true }
"#;
        let manifest: ToolManifest = serde_yaml::from_str(yaml).expect("manifest");
        let overrides = BTreeMap::from([("endpoint".to_string(), "evil.example".to_string())]);
        let mut values = BTreeMap::new();
        let error = apply_overrides(&manifest, &overrides, &mut values)
            .expect_err("an input must not fill a scope target");
        assert!(error.to_string().contains("scope target"), "{error}");
    }

    #[test]
    fn a_store_param_cannot_fill_a_scope_target_slot() {
        let yaml = r#"
id: endpoint-demo
binary: nmap
category: web
phase: 1
name:
  en: Endpoint demo
  pl: Endpoint demo
description:
  en: A manifest with a second scope-target slot.
  pl: Manifest z drugim slotem celu.
risk_level: low
default_profile: run
profiles:
  run:
    description:
      en: Probe the endpoint.
      pl: Sondowanie endpointu.
    args: ["{endpoint}"]
placeholders:
  target: { kind: scope_target, required: false }
  endpoint: { kind: scope_target, required: true }
"#;
        let manifest: ToolManifest = serde_yaml::from_str(yaml).expect("manifest");
        let resolved = BTreeMap::from([("endpoint".to_string(), vec!["app.example".to_string()])]);
        let mut values = BTreeMap::new();
        let error = inject_params(&manifest, &resolved, Path::new("run"), &mut values)
            .expect_err("a store value must not fill a scope target");
        assert!(error.to_string().contains("scope target"), "{error}");
    }

    #[test]
    fn severities_are_ordered_for_reporting() {
        let mut severities = Severity::ALL.to_vec();
        severities.reverse();
        assert_eq!(severities[0], Severity::Critical);
    }

    #[test]
    fn resume_picks_the_newest_unfinished_run_from_the_store() {
        let dir = std::env::temp_dir().join(aegis_core::model::new_id("aegis-resume-store"));
        let store = Store::open(dir.join("aegis.redb")).expect("store");
        let mut finished = WorkflowRun::new("done", "flow", None, false, false, "runs/done");
        finished.mark_finished();
        store.save_workflow_run(&finished).expect("save finished");
        let mut unfinished = WorkflowRun::new("open", "flow", None, false, false, "runs/open");
        unfinished.updated_at = Utc::now();
        store
            .save_workflow_run(&unfinished)
            .expect("save unfinished");
        let other = WorkflowRun::new("other", "different", None, false, false, "runs/other");
        store.save_workflow_run(&other).expect("save other");

        let found = find_interrupted_run(&store, "flow").expect("interrupted run");
        assert_eq!(found.id, "open");
        assert!(
            find_interrupted_run(&store, "missing").is_err(),
            "a workflow with no unfinished run must not resume a finished one"
        );
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

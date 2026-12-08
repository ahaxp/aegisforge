//! Command line surface.

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

/// AegisForge — a scope-guarded security workbench.
#[derive(Debug, Parser)]
#[command(
    name = "aegis",
    version,
    about = "AegisForge — scope-guarded security workbench",
    long_about = "Run authorized reconnaissance and assessment tools from declarative YAML manifests. \
                  Every target is checked against the engagement scope before a process is spawned.",
    disable_help_subcommand = true
)]
pub struct Cli {
    /// Path to aegis.toml.
    #[arg(long, global = true, value_name = "PATH", default_value = "aegis.toml")]
    pub config: PathBuf,
    /// Interface and report language: pl, en or pl-en (overrides aegis.toml).
    #[arg(long, global = true, value_name = "LANG")]
    pub lang: Option<String>,
    /// Omitted entirely, `aegis` opens the terminal dashboard (`aegis tui`).
    #[command(subcommand)]
    pub command: Option<Command>,
}

/// Top-level commands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Creates aegis.toml, an example scope file and the data directories.
    Init(InitArgs),
    /// Creates and inspects an engagement (the handbook's `engagement create`).
    Engagement {
        #[command(subcommand)]
        command: EngagementCommand,
    },
    /// Checks manifests, tools on PATH, the scope file and the store.
    Doctor,
    /// Inspects the append-only audit trail.
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
    /// Inspects the engagement scope.
    Scope {
        #[command(subcommand)]
        command: ScopeCommand,
    },
    /// Inspects and validates tool manifests.
    Tools {
        #[command(subcommand)]
        command: ToolsCommand,
    },
    /// Runs one tool against one target.
    Run(RunArgs),
    /// Lists the in-scope HTTP endpoints already discovered in the store.
    Targets(TargetsArgs),
    /// Seeds the store with a small lab surface so a workflow can run without a scan.
    Seed(SeedArgs),
    /// Lists and runs multi-step workflows.
    Workflow {
        #[command(subcommand)]
        command: WorkflowCommand,
    },
    /// Summarizes a capture: traffic, DNS questions and cleartext HTTP.
    Pcap(PcapArgs),
    /// Renders engagement evidence as Markdown or HTML.
    Report(ReportArgs),
    /// Prints engagement counters from the store.
    Stats,
    /// Prints engagement counters (the handbook's `results summary`).
    Results {
        #[command(subcommand)]
        command: ResultsCommand,
    },
    /// Opens the interactive terminal dashboard; also the default when no
    /// command is given.
    Tui,
}

/// Subcommands of `aegis engagement`.
#[derive(Debug, Subcommand)]
pub enum EngagementCommand {
    /// Creates aegis.toml, the scope file and the data directories.
    Create(EngagementArgs),
}

/// Options for `aegis engagement create`.
#[derive(Debug, clap::Args)]
pub struct EngagementArgs {
    /// Engagement name written into the example scope file.
    #[arg(long, value_name = "NAME", default_value = "LAB-2026-001")]
    pub name: String,
    /// Lab platform recorded in aegis.toml: local, thm or htb.
    #[arg(long, value_name = "PLATFORM", default_value = "local")]
    pub platform: String,
    /// Overwrite an existing aegis.toml.
    #[arg(long)]
    pub force: bool,
}

/// Subcommands of `aegis audit`.
#[derive(Debug, Subcommand)]
pub enum AuditCommand {
    /// Recomputes the hash chain and reports the first broken record.
    Verify,
}

/// Subcommands of `aegis results`.
#[derive(Debug, Subcommand)]
pub enum ResultsCommand {
    /// Prints engagement counters from the store.
    Summary,
}

/// Options for `aegis init`.
#[derive(Debug, clap::Args)]
pub struct InitArgs {
    /// Overwrite an existing aegis.toml.
    #[arg(long)]
    pub force: bool,
    /// Engagement name written into the example scope file.
    #[arg(long, value_name = "NAME", default_value = "LAB-2026-001")]
    pub engagement: String,
}

/// Subcommands of `aegis scope`.
#[derive(Debug, Subcommand)]
pub enum ScopeCommand {
    /// Prints the engagement, its rules and its expiry.
    Show,
    /// Checks one target and exits 3 when it is out of scope.
    Check {
        /// Address, network, domain or URL to check.
        target: String,
    },
    /// Adds an authorized address, network or domain to the scope file.
    Add {
        /// Address, network or domain to authorize.
        target: String,
    },
    /// Adds an explicit deny rule for an address, network or domain.
    Deny {
        /// Address, network or domain to refuse.
        target: String,
    },
}

/// Subcommands of `aegis tools`.
#[derive(Debug, Subcommand)]
pub enum ToolsCommand {
    /// Lists manifests ordered by phase.
    List {
        /// Only show tools in this engagement phase (1-5).
        #[arg(long)]
        phase: Option<u8>,
        /// Only show tools in this category.
        #[arg(long)]
        category: Option<String>,
        /// Only show tools whose binary is installed.
        #[arg(long)]
        installed: bool,
        /// Print machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Prints one manifest as YAML.
    Show {
        /// Manifest id.
        id: String,
    },
    /// Validates every manifest in the configured directory.
    Validate,
    /// Prints the JSON Schema generated from the manifest types, so editors
    /// and assistants can autocomplete manifest YAML.
    Schema {
        /// Write the schema to a file instead of stdout.
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
}

/// Options for `aegis run`.
#[derive(Debug, clap::Args)]
pub struct RunArgs {
    /// Manifest id to execute.
    pub tool: String,
    /// Profile to execute; defaults to the manifest's default_profile.
    #[arg(long)]
    pub profile: Option<String>,
    /// Authorized target (address, network, domain or URL).
    #[arg(long, required_unless_present_any = ["pcap", "from_store"])]
    pub target: Option<String>,
    /// Take every target from the store: in-scope HTTP endpoints discovered
    /// by an earlier step. The profile runs once per endpoint.
    #[arg(long)]
    pub from_store: bool,
    /// Wordlist for tools that declare a {wordlist} placeholder.
    #[arg(long)]
    pub wordlist: Option<PathBuf>,
    /// Capture file for tools that declare an {input_pcap} placeholder.
    #[arg(long, value_name = "PATH")]
    pub pcap: Option<PathBuf>,
    /// Render and record the plan without spawning the tool.
    #[arg(long)]
    pub dry_run: bool,
    /// Confirm that a medium- or high-risk profile may run.
    #[arg(long)]
    pub confirm: bool,
    /// Refuse intrusive high-risk profiles even with --confirm.
    #[arg(long)]
    pub lab_safe: bool,
}

/// Options for `aegis targets`.
#[derive(Debug, clap::Args)]
pub struct TargetsArgs {
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

/// Options for `aegis seed`.
#[derive(Debug, clap::Args)]
pub struct SeedArgs {
    /// Target the seeded surface belongs to: an address or a domain.
    #[arg(
        long,
        value_name = "TARGET",
        conflicts_with = "clear",
        required_unless_present = "clear"
    )]
    pub target: Option<String>,
    /// Remove every row a previous seed wrote, before a real engagement.
    #[arg(long)]
    pub clear: bool,
    /// Print what would be written or removed and touch nothing.
    #[arg(long)]
    pub dry_run: bool,
}

/// Subcommands of `aegis workflow`.
#[derive(Debug, Subcommand)]
pub enum WorkflowCommand {
    /// Lists available workflows and their steps.
    List,
    /// Runs a workflow in dependency order.
    Run {
        /// Workflow name from manifests/workflows.
        name: String,
        /// Authorized target passed to every step.
        #[arg(long, required_unless_present_any = ["from_store", "resume"])]
        target: Option<String>,
        /// Wordlist passed to steps that declare {wordlist}.
        #[arg(long)]
        wordlist: Option<PathBuf>,
        /// Run every step once per in-scope HTTP endpoint already in the store.
        #[arg(long)]
        from_store: bool,
        /// Run independent steps of the same wave concurrently.
        #[arg(long)]
        parallel: bool,
        /// Render every step without executing anything.
        #[arg(long)]
        dry_run: bool,
        /// Continue with independent steps after a failure.
        #[arg(long)]
        keep_going: bool,
        /// Resume the newest unfinished run of this workflow, skipping the
        /// steps already recorded as succeeded.
        #[arg(long)]
        resume: bool,
        /// Confirm that medium- or high-risk profiles may run.
        #[arg(long)]
        confirm: bool,
        /// Refuse intrusive high-risk profiles even with --confirm.
        #[arg(long)]
        lab_safe: bool,
    },
    /// Shows persisted runs and the state of every step.
    Status {
        /// Show one run instead of every recorded run.
        run_id: Option<String>,
        /// Print machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Resumes a specific persisted run, skipping succeeded steps.
    Resume {
        /// Run id printed by `aegis workflow status`.
        run_id: String,
        /// Wordlist passed to steps that declare {wordlist}.
        #[arg(long)]
        wordlist: Option<PathBuf>,
        /// Run independent steps of the same wave concurrently.
        #[arg(long)]
        parallel: bool,
        /// Render every step without executing anything.
        #[arg(long)]
        dry_run: bool,
        /// Continue with independent steps after a failure.
        #[arg(long)]
        keep_going: bool,
        /// Confirm that medium- or high-risk profiles may run.
        #[arg(long)]
        confirm: bool,
        /// Refuse intrusive high-risk profiles even with --confirm.
        #[arg(long)]
        lab_safe: bool,
    },
    /// Resets failed, blocked or interrupted steps of a run and resumes it.
    Retry {
        /// Run id printed by `aegis workflow status`.
        run_id: String,
        /// Retry only this step instead of every failed step.
        #[arg(long)]
        step: Option<String>,
        /// Wordlist passed to steps that declare {wordlist}.
        #[arg(long)]
        wordlist: Option<PathBuf>,
        /// Run independent steps of the same wave concurrently.
        #[arg(long)]
        parallel: bool,
        /// Render every step without executing anything.
        #[arg(long)]
        dry_run: bool,
        /// Continue with independent steps after a failure.
        #[arg(long)]
        keep_going: bool,
        /// Confirm that medium- or high-risk profiles may run.
        #[arg(long)]
        confirm: bool,
        /// Refuse intrusive high-risk profiles even with --confirm.
        #[arg(long)]
        lab_safe: bool,
    },
}

/// Options for `aegis pcap`.
#[derive(Debug, clap::Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct PcapArgs {
    /// Subcommand form: `aegis pcap inspect <FILE>`.
    #[command(subcommand)]
    pub command: Option<PcapCommand>,
    /// Capture file to summarize (traffic, DNS and cleartext HTTP).
    pub file: Option<PathBuf>,
    /// Print the summary as JSON.
    #[arg(long)]
    pub json: bool,
    /// Persist the flows and hosts into the store of the engagement.
    #[arg(long)]
    pub save: bool,
}

/// Subcommands of `aegis pcap`.
#[derive(Debug, Subcommand)]
pub enum PcapCommand {
    /// Inspects a capture, optionally through the tshark manifest.
    Inspect {
        /// Capture file to inspect.
        file: PathBuf,
        /// Print the summary as JSON.
        #[arg(long)]
        json: bool,
        /// Persist the flows and hosts into the store of the engagement.
        #[arg(long)]
        save: bool,
        /// Normalize through the tshark manifest instead of the built-in
        /// reader; requires tshark on PATH.
        #[arg(long)]
        use_tshark: bool,
        /// tshark manifest profile used with --use-tshark.
        #[arg(long, default_value = "dns_summary")]
        profile: String,
    },
}

/// Available report and export renderers.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ReportFormat {
    /// Markdown suited for a repository or wiki.
    #[value(name = "markdown", alias = "md")]
    Markdown,
    /// Standalone HTML with inline styling.
    #[value(name = "html", alias = "htm")]
    Html,
    /// Findings as a machine-readable JSON document.
    #[value(name = "json")]
    Json,
    /// Findings as a CSV table.
    #[value(name = "csv")]
    Csv,
    /// Findings as SARIF 2.1.0 for code scanning and IDE integrations.
    #[value(name = "sarif")]
    Sarif,
}

/// Options for `aegis report`.
#[derive(Debug, clap::Args)]
pub struct ReportArgs {
    /// Compatibility word for the handbook's `aegis report generate`.
    #[arg(value_name = "ACTION", hide = true, value_parser = ["generate"])]
    pub action: Option<String>,
    /// Output format: a Markdown/HTML report, or a JSON/CSV/SARIF export of
    /// the findings.
    #[arg(long, value_enum, default_value_t = ReportFormat::Markdown)]
    pub format: ReportFormat,
    /// Output path; defaults to reports/engagement-<timestamp>.<ext>.
    #[arg(long)]
    pub out: Option<PathBuf>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_aegis_parses_without_a_command() {
        let cli = Cli::try_parse_from(["aegis"]).expect("bare aegis parses");
        assert!(cli.command.is_none());
    }

    #[test]
    fn explicit_tui_still_parses() {
        let cli = Cli::try_parse_from(["aegis", "tui"]).expect("subcommand parses");
        assert!(matches!(cli.command, Some(Command::Tui)));
    }

    #[test]
    fn global_flags_work_without_a_command() {
        let cli = Cli::try_parse_from(["aegis", "--lang", "pl"]).expect("flags parse");
        assert!(cli.command.is_none());
        assert_eq!(cli.lang.as_deref(), Some("pl"));
    }
}

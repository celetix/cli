use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

const NETWORK_HELP: &str = if cfg!(feature = "development") {
    "Set CELETIX_ENDPOINT for network operations. Compute uses HTTPS by default. To allow HTTP for Compute only, set CELETIX_ALLOW_HTTP=true."
} else {
    "Set CELETIX_ENDPOINT to an HTTPS origin for network operations."
};

// Arguments may contain a one-time code. Never derive Debug or log argv.
#[derive(Parser)]
#[command(name = "cx", version = crate::config::VERSION, about = "Celetix CLI", after_help = NETWORK_HELP)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Register, inspect and manage compute machines.
    #[command(after_help = NETWORK_HELP)]
    Compute {
        #[command(subcommand)]
        command: ComputeCommand,
    },
    // Existing installations and console commands keep working. These share the
    // exact Args definitions and dispatcher with the public compute group.
    #[command(hide = true, after_help = NETWORK_HELP)]
    Enroll(EnrollArgs),
    #[command(hide = true, after_help = NETWORK_HELP)]
    Unenroll(UnenrollArgs),
    #[command(hide = true, after_help = NETWORK_HELP)]
    Daemon(DaemonArgs),
    #[command(hide = true)]
    Status(StatusArgs),
    #[command(hide = true)]
    Inspect(InspectArgs),
    // Compatibility for commands persisted in already-installed service definitions.
    #[command(hide = true)]
    SupervisorRun {
        #[arg(long)]
        generation: uuid::Uuid,
    },
    #[command(hide = true)]
    ServiceFinalize {
        #[arg(long)]
        generation: uuid::Uuid,
    },
}

#[derive(Subcommand)]
pub enum InternalCommand {
    SpeedtestDownload,
    NetworkTest {
        #[arg(long)]
        check_version: bool,
    },
    Collect {
        collector: crate::compute::profile::Source,
    },
}

#[derive(Subcommand)]
pub enum ComputeCommand {
    /// Prepare Ookla Speedtest on Linux, register this machine and start its service.
    #[command(after_help = NETWORK_HELP)]
    Enroll(EnrollArgs),
    /// Unenroll this machine and remove its managed service.
    #[command(after_help = NETWORK_HELP)]
    Unenroll(UnenrollArgs),
    /// Run the registered agent in the foreground.
    #[command(after_help = NETWORK_HELP)]
    Daemon(DaemonArgs),
    /// Show registration, service and connection status.
    Status(StatusArgs),
    /// Show machine details without registering.
    Inspect(InspectArgs),
    #[command(hide = true)]
    Internal {
        #[command(subcommand)]
        command: InternalCommand,
    },
}

#[derive(Args)]
pub struct EnrollArgs {
    /// Registration code; omit for a private prompt.
    pub code: Option<String>,
    /// Read the registration code from standard input instead of a prompt.
    #[arg(long, conflicts_with = "code")]
    pub code_stdin: bool,
    /// Register without installing a system service.
    #[arg(long, requires = "state_dir")]
    pub no_service: bool,
    /// Supervisor configuration file (auto-detected by default).
    #[arg(long, conflicts_with = "no_service")]
    pub supervisor_config: Option<PathBuf>,
    /// Private state directory (required in manual mode).
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
}

#[derive(Args)]
pub struct UnenrollArgs {
    /// Private state directory for a manually registered agent.
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
}

#[derive(Args)]
pub struct DaemonArgs {
    #[arg(long, conflicts_with = "managed")]
    pub state_dir: Option<PathBuf>,
    #[arg(long, hide = true)]
    pub managed: bool,
    // Accepted only for existing systemd units using the old ExecStopPost hook.
    #[arg(long, hide = true, requires = "managed")]
    pub generation: Option<uuid::Uuid>,
}

#[derive(Args)]
pub struct StatusArgs {
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Args)]
pub struct InspectArgs {
    #[arg(long)]
    pub json: bool,
}

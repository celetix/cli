use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

const NETWORK_HELP: &str = if cfg!(feature = "development") {
    "Set CELETIX_ENDPOINT for network operations. Compute uses HTTPS by default. To allow HTTP for Compute only, set CELETIX_ALLOW_HTTP=true."
} else {
    "Set CELETIX_ENDPOINT to an HTTPS origin for network operations."
};

const INFERENCE_HELP: &str =
    "Set CELETIX_ENDPOINT to an HTTPS origin and CELETIX_API_KEY to your Celetix project API key.";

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
    /// Use confidential inference services.
    #[command(after_help = INFERENCE_HELP)]
    Inference {
        #[command(subcommand)]
        command: InferenceCommand,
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

#[derive(Subcommand)]
pub enum InferenceCommand {
    /// Attest CA and forward encrypted generation inputs from a loopback SDK listener.
    #[command(after_help = INFERENCE_HELP)]
    Proxy,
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

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory as _;

    #[test]
    fn definitions_are_valid() {
        assert_eq!(Cli::command().get_name(), "cx");
        Cli::command().debug_assert();
    }

    #[test]
    fn compute_helpers_are_scoped_and_reject_parent_arguments() {
        for args in [
            vec!["internal", "speedtest-download"],
            vec!["internal", "network-test"],
            vec!["internal", "network-test", "--check-version"],
            vec!["internal", "collect", "platform"],
        ] {
            let mut command = vec!["cx", "compute"];
            command.extend(args);
            assert!(Cli::try_parse_from(&command).is_ok());
            command.extend(["--parent", "123"]);
            assert!(Cli::try_parse_from(&command).is_err());
        }
        for name in [
            "enrollment-network",
            "supervisor-daemon",
            "speedtest-download",
            "network-test-worker",
            "telemetry-worker",
        ] {
            assert!(Cli::try_parse_from(["cx", name, "--parent", "123"]).is_err());
        }
    }

    #[test]
    fn network_help_matches_build_and_command() {
        for flag in ["-h", "--help"] {
            for path in [
                &[][..],
                &["compute"],
                &["compute", "enroll"],
                &["compute", "unenroll"],
                &["compute", "daemon"],
                &["enroll"],
                &["unenroll"],
                &["daemon"],
                &["inference"],
                &["inference", "proxy"],
            ] {
                let args = std::iter::once("cx")
                    .chain(path.iter().copied())
                    .chain([flag]);
                let error = Cli::try_parse_from(args).err().unwrap();
                assert_eq!(error.kind(), clap::error::ErrorKind::DisplayHelp);
                let help = error.to_string();
                let inference = path.first() == Some(&"inference");
                assert!(
                    !help.contains("--parent")
                        && !help.contains("--generation")
                        && !help.contains("internal")
                );
                assert!(help.contains("CELETIX_ENDPOINT"), "{path:?}");
                assert!(help.contains("HTTPS"), "{path:?}");
                assert_eq!(help.contains("CELETIX_API_KEY"), inference, "{path:?}");
                assert_eq!(
                    help.contains("CELETIX_ALLOW_HTTP"),
                    cfg!(feature = "development") && !inference,
                    "{path:?}"
                );
            }
        }
    }

    #[test]
    fn code_is_optional_and_manual_mode_needs_a_directory() {
        for prefix in [vec!["cx"], vec!["cx", "compute"]] {
            for (args, valid) in [
                (vec!["enroll"], true),
                (vec!["enroll", "--no-service"], false),
                (vec!["enroll", "--code-stdin"], true),
                (vec!["enroll", "ABCDEFGH", "--code-stdin"], false),
                (vec!["unenroll"], true),
                (vec!["unenroll", "--state-dir", "/tmp/agent"], true),
                (vec!["unenroll", "--force"], false),
                (
                    vec!["unenroll", "--endpoint", "https://example.invalid"],
                    false,
                ),
                (vec!["daemon", "--managed"], true),
                (
                    vec![
                        "daemon",
                        "--managed",
                        "--generation",
                        "00000000-0000-0000-0000-000000000000",
                    ],
                    true,
                ),
                (vec!["enroll", "--parent", "123"], false),
                (vec!["unenroll", "--parent", "123"], false),
                (vec!["daemon", "--generation", "fixture"], false),
                (
                    vec!["daemon", "--managed", "--state-dir", "/tmp/agent"],
                    false,
                ),
                (vec!["status", "--json"], true),
                (vec!["inspect", "--json"], true),
            ] {
                assert_eq!(
                    Cli::try_parse_from(prefix.iter().chain(args.iter())).is_ok(),
                    valid
                );
            }
        }
        for args in [
            vec!["cx", "enrollment-install"],
            vec!["cx", "unregister"],
            vec!["cx", "compute"],
            vec!["cx", "inference"],
            vec!["cx", "inference", "proxy", "--state-dir", "/tmp/agent"],
        ] {
            assert!(Cli::try_parse_from(args).is_err());
        }
        assert!(matches!(
            Cli::try_parse_from(["cx", "inference", "proxy"])
                .unwrap()
                .command,
            Command::Inference {
                command: InferenceCommand::Proxy
            }
        ));
    }
}

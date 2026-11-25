use crate::cli::{ComputeCommand, InternalCommand};
use crate::compute::{collector, network_test, telemetry};
use anyhow::Result;

pub mod daemon;
mod delivery;
pub mod enroll;
pub mod enroll_privilege;
pub mod status;
pub mod unenroll;

pub async fn run(command: ComputeCommand) -> Result<u8> {
    match command {
        ComputeCommand::Enroll(args) => {
            let code = if args.code_stdin {
                enroll_privilege::protect()?;
                Some(enroll_privilege::read_code(std::io::stdin().lock())?)
            } else {
                args.code
            };
            enroll::run(
                code,
                args.no_service,
                args.state_dir,
                args.supervisor_config,
            )
            .await
        }
        ComputeCommand::Unenroll(args) => unenroll::run(args.state_dir).await,
        ComputeCommand::Daemon(args) => daemon::run(args).await,
        ComputeCommand::Internal { command } => match command {
            InternalCommand::SpeedtestDownload => network_test::install::download_worker().await,
            InternalCommand::NetworkTest { check_version } => {
                network_test::process::worker(check_version)
            }
            InternalCommand::Collect { collector } => {
                collector::run(collector)?;
                Ok(0)
            }
        },
        ComputeCommand::Status(args) => status::run(args.state_dir, args.json).await,
        ComputeCommand::Inspect(args) => {
            let snapshot = telemetry::inspect().await;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&snapshot)?);
            } else {
                for (source, section) in &snapshot.profile.sections {
                    println!(
                        "{source}: {:?} ({} issue(s))",
                        section.quality,
                        section.issues.len()
                    );
                    for issue in &section.issues {
                        println!("  {}: {}", issue.field, issue.code);
                    }
                }
            }
            Ok(0)
        }
    }
}

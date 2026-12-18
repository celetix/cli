use crate::cli::{Command, ComputeCommand};
use crate::compute::service;
use anyhow::Result;

pub mod compute;
pub mod inference;

pub async fn run(command: Command) -> Result<u8> {
    match command {
        Command::Compute { command } => compute::run(command).await,
        Command::Inference { command } => inference::run(command).await,
        Command::Enroll(args) => compute::run(ComputeCommand::Enroll(args)).await,
        Command::Unenroll(args) => compute::run(ComputeCommand::Unenroll(args)).await,
        Command::Daemon(args) => compute::run(ComputeCommand::Daemon(args)).await,
        Command::Status(args) => compute::run(ComputeCommand::Status(args)).await,
        Command::Inspect(args) => compute::run(ComputeCommand::Inspect(args)).await,
        Command::SupervisorRun { generation } => service::supervisor::legacy_start(generation),
        Command::ServiceFinalize { generation } => {
            // A handled cleanup failure remains visible in the durable journal;
            // do not turn it into an automatic network-daemon restart.
            match service::finalize_managed(generation) {
                Ok(()) => Ok(0),
                Err(error) => {
                    eprintln!(
                        "Service removal incomplete: {}",
                        crate::diagnostics::message(&error)
                    );
                    Ok(0)
                }
            }
        }
    }
}

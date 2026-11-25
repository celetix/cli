mod cli;
mod command;
mod compute;
mod config;
mod diagnostics;

use clap::Parser as _;
use std::process::ExitCode;

fn main() -> ExitCode {
    let cli = match cli::Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                let _ = error.print();
                return ExitCode::SUCCESS;
            }
            // clap errors can echo unrecognized argument values, including codes.
            let reason = match error.kind() {
                clap::error::ErrorKind::MissingRequiredArgument => "Missing required arguments.",
                clap::error::ErrorKind::UnknownArgument => "Unrecognized option or argument.",
                clap::error::ErrorKind::InvalidSubcommand => "Unknown command.",
                clap::error::ErrorKind::ArgumentConflict => "Conflicting command options.",
                clap::error::ErrorKind::InvalidValue | clap::error::ErrorKind::ValueValidation => {
                    "Invalid argument value."
                }
                _ => "Invalid arguments.",
            };
            eprintln!("{reason} Run cx --help for usage.");
            return ExitCode::from(2);
        }
    };

    #[cfg(target_os = "linux")]
    if let cli::Command::Compute {
        command: cli::ComputeCommand::Internal { .. },
    } = &cli.command
        && compute::service::bind_parent().is_err()
    {
        eprintln!("Missing or disconnected worker parent.");
        return ExitCode::FAILURE;
    }

    let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        eprintln!("Could not initialize the command runtime.");
        return ExitCode::FAILURE;
    };
    match runtime.block_on(command::run(cli.command)) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("error: {}", diagnostics::message(&error));
            ExitCode::FAILURE
        }
    }
}

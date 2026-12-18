use crate::cli::InferenceCommand;
use anyhow::Result;

#[cfg(test)]
mod fixtures;
mod image;
mod listener;
mod proxy;

pub async fn run(command: InferenceCommand) -> Result<u8> {
    match command {
        InferenceCommand::Proxy => Box::pin(proxy::run()).await,
    }
}

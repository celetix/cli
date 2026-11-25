use crate::compute::{
    client,
    identity::{Identity, normalize_code},
    network_test, service,
    state::{Phase, State, Store},
};
use crate::config;
use anyhow::{Context as _, Result, bail};
use std::{io::IsTerminal as _, path::PathBuf};
use uuid::Uuid;
use zeroize::{Zeroize as _, Zeroizing};

#[allow(
    clippy::too_many_lines,
    reason = "Keep enrollment validation, confirmation and service activation ordered together"
)]
pub async fn run(
    mut code: Option<String>,
    manual: bool,
    directory: Option<PathBuf>,
    supervisor_config: Option<PathBuf>,
) -> Result<u8> {
    super::enroll_privilege::protect()?;
    if !manual && !rustix::process::geteuid().is_root() {
        if directory.is_some() {
            bail!("--state-dir requires --no-service.");
        }
        return super::enroll_privilege::elevate(super::enroll_privilege::Options {
            code: code.take(),
            supervisor_config,
        })
        .await;
    }
    let mut code = code.take().map(Zeroizing::new);
    if !manual && directory.is_some() {
        bail!("--state-dir requires --no-service.");
    }
    let directory = directory.unwrap_or_else(|| PathBuf::from(config::SYSTEM_STATE));
    let store = Store::open(&directory, true)?;
    let _operation = store.enrollment_lock()?;
    {
        let lock = store.lock()?;
        if let Some(prior) = lock.load()? {
            match prior.phase {
                Phase::Enrolled => {
                    if let Some(code) = &mut code {
                        code.zeroize();
                    }
                    bail!(
                        "Machine already registered. Run cx compute unenroll before registering again."
                    );
                }
                Phase::Retiring => {
                    bail!("Finish removing this registration before registering again.")
                }
                // Older builds persisted attempts. They are no longer recovered or
                // reused; only confirmed registrations retain their identity.
                Phase::Prepared => lock.discard_attempt(prior.generation)?,
            }
        }
    }
    let network = config::Network::from_env()?;
    let generation = Uuid::new_v4();
    let service = if manual {
        None
    } else {
        let selected = service::detect(supervisor_config)?;
        service::manager_for(&selected, generation)?.preflight()?;
        Some(selected)
    };
    if network.endpoint.scheme() == "http" {
        eprintln!("Warning: HTTP traffic is not encrypted.");
    }
    let input = match code.take() {
        Some(value) => value,
        None if std::io::stdin().is_terminal() && std::io::stderr().is_terminal() => {
            Zeroizing::new(
                rpassword::prompt_password("Registration code: ")
                    .context("Could not read the registration code from the terminal")?,
            )
        }
        None => bail!("Registration code is required in noninteractive mode."),
    };
    let code = Zeroizing::new(normalize_code(&input)?);
    // Preparation cannot consume the code or persist an unconfirmed identity.
    tokio::select! {
        result = network_test::install::prepare() => result?,
        _ = tokio::signal::ctrl_c() => bail!("Registration interrupted."),
    }

    let identity = Identity::generate()?;
    let id = tokio::select! {
        result = client::register(&network, &identity, &code) => result?,
        _ = tokio::signal::ctrl_c() => bail!("Registration interrupted."),
    };

    // Create persistent state only after Core confirms this key.
    let state = State {
        version: 1,
        generation,
        phase: Phase::Enrolled,
        endpoint: String::new(),
        allow_insecure_loopback: false,
        allow_insecure_http: false,
        managed: !manual,
        service,
        identity: Some(identity),
        machine_id: Some(id),
    };
    {
        let lock = store.lock()?;
        if lock.load()?.is_some() {
            bail!("Registration changed during this operation. Run cx compute status.");
        }
        lock.save(&state)?;
    }
    println!(
        "Registered machine {}.",
        state.machine_id.as_deref().unwrap_or_default()
    );
    if state.managed {
        let manager = service::manager(&state)?;
        if let Err(error) = service::activate(manager.as_ref()) {
            return Err(crate::diagnostics::context(
                error,
                "Registered, but the service could not start",
            ));
        }
        println!("Service started. Run cx compute status to check the connection.");
    } else {
        println!("Run cx compute daemon with the same --state-dir to connect.");
    }
    Ok(0)
}

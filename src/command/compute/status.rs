use crate::compute::{
    ipc, service,
    state::{Phase, Store},
};
use crate::config;
use anyhow::Result;
use serde_json::json;
use std::path::PathBuf;

pub async fn run(directory: Option<PathBuf>, as_json: bool) -> Result<u8> {
    let path = directory.unwrap_or_else(|| PathBuf::from(config::SYSTEM_STATE));
    if !path.try_exists()? {
        println!(
            "{}",
            if as_json {
                "{\"registration\":\"unenrolled\"}"
            } else {
                "Not registered."
            }
        );
        return Ok(0);
    }
    let store = Store::open(&path, false)?;
    let Some(state) = store.load()? else {
        println!(
            "{}",
            if as_json {
                "{\"registration\":\"unenrolled\"}"
            } else {
                "Not registered."
            }
        );
        return Ok(0);
    };
    let registration = match state.phase {
        Phase::Prepared => "pending",
        Phase::Enrolled => "enrolled",
        Phase::Retiring => "cleanupPending",
    };
    let runtime = if state.managed {
        service::runtime(&state).to_path_buf()
    } else {
        path
    };
    let live = ipc::query(&runtime, state.generation).await;
    let service = if state.managed {
        Some(service::manager(&state).and_then(|manager| manager.status()))
    } else {
        None
    };
    if as_json {
        println!(
            "{}",
            json!({ "registration": registration, "machineId": state.machine_id, "daemon": live.as_ref().ok(), "daemonStatusAvailable": live.is_ok(), "service": service.as_ref().and_then(|value| value.as_ref().ok()), "daemonStatusError": live.as_ref().err().map(crate::diagnostics::message), "serviceStatusError": service.as_ref().and_then(|value| value.as_ref().err()).map(crate::diagnostics::message) })
        );
    } else {
        let label = match state.phase {
            Phase::Prepared => "Not confirmed",
            Phase::Enrolled => "Registered",
            Phase::Retiring => "Removal incomplete",
        };
        println!("Registration: {label}");
        if let Some(id) = state.machine_id {
            println!("Machine: {id}");
        }
        match live {
            Ok(value) => {
                println!("Agent PID: {}", value.pid);
                println!("Connected: {}", if value.connected { "yes" } else { "no" });
                println!(
                    "Machine details: {}",
                    if value.profile_available {
                        "available"
                    } else {
                        "unavailable"
                    }
                );
            }
            Err(error) => {
                println!(
                    "Agent status unavailable: {}",
                    crate::diagnostics::message(&error)
                );
            }
        }
        if let Some(service) = service {
            print_service(service);
        }
    }
    Ok(0)
}

fn print_service(service: Result<service::ServiceStatus>) {
    match service {
        Ok(value) => {
            let status = if !value.installed {
                "not installed"
            } else if value.running {
                "running"
            } else {
                "not running"
            };
            println!("Service ({}): {status}", value.manager);
            if value.installed {
                println!(
                    "Automatic startup: {}",
                    if value.enabled { "enabled" } else { "disabled" }
                );
            }
        }
        Err(error) => println!(
            "Service status unavailable: {}",
            crate::diagnostics::message(&error)
        ),
    }
}

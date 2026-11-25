//! Trusted sudo re-execution and private registration code input.
use anyhow::{Result, bail};
use std::{
    io::{IsTerminal, Read as _},
    path::{Path, PathBuf},
    process::Stdio,
};
use tokio::{io::AsyncWriteExt as _, process::Command};
use zeroize::{Zeroize as _, Zeroizing};

pub struct Options {
    pub code: Option<String>,
    pub supervisor_config: Option<PathBuf>,
}

impl Drop for Options {
    fn drop(&mut self) {
        if let Some(code) = &mut self.code {
            code.zeroize();
        }
    }
}

pub fn protect() -> Result<()> {
    rustix::process::setrlimit(
        rustix::process::Resource::Core,
        rustix::process::Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )?;
    #[cfg(target_os = "linux")]
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)?;
    Ok(())
}

fn trusted(path: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::MetadataExt as _;
    let path = path.canonicalize()?;
    for item in path.ancestors() {
        let metadata = std::fs::symlink_metadata(item)?;
        if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 || metadata.mode() & 0o111 == 0 {
            bail!("Install celetix in an administrator-owned executable directory first.");
        }
    }
    if !path.is_file() {
        bail!("Required executable is unavailable.");
    }
    Ok(path)
}

pub async fn elevate(options: Options) -> Result<u8> {
    if !cfg!(target_os = "linux") {
        bail!("Service installation requires Linux.");
    }
    protect()?;
    let network = crate::config::Network::from_env()?;
    let executable = trusted(&std::env::current_exe()?)?;
    let sudo = trusted(Path::new("/usr/bin/sudo"))?;
    let interactive = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    if options.code.is_none() && !interactive {
        bail!("Administrator access and a registration code are required in noninteractive mode.");
    }
    let payload = Zeroizing::new(match &options.code {
        Some(code) => crate::compute::identity::normalize_code(code)?,
        None => String::new(),
    });
    let mut child =
        elevation_command(&sudo, &executable, &options, &network, interactive).spawn()?;
    let mut input = child
        .stdin
        .take()
        .ok_or_else(|| anyhow::anyhow!("Could not request administrator access."))?;
    let sent = input.write_all(payload.as_bytes()).await;
    drop(input);
    let status = child.wait().await?;
    if !status.success() {
        // sudo or the coordinator already printed the actual failure on inherited
        // stderr. Do not replace it with an ambiguous privilege/service error.
        return Ok(1);
    }
    sent?;
    Ok(0)
}

fn elevation_command(
    sudo: &Path,
    executable: &Path,
    options: &Options,
    network: &crate::config::Network,
    interactive: bool,
) -> Command {
    let mut command = Command::new(sudo);
    if !interactive {
        command.arg("-n");
    }
    command
        .args([
            "-u",
            "root",
            "--preserve-env=CELETIX_ENDPOINT,CELETIX_ALLOW_HTTP",
            "--",
        ])
        .arg(executable)
        .args(["compute", "enroll"]);
    if options.code.is_some() {
        command.arg("--code-stdin");
    }
    if let Some(config) = &options.supervisor_config {
        command.arg("--supervisor-config").arg(config);
    }
    command
        .env_clear()
        .envs(network.environment())
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    command
}

pub async fn elevate_unenroll() -> Result<u8> {
    if !cfg!(target_os = "linux") {
        bail!("Managed services require Linux.");
    }
    protect()?;
    let executable = trusted(&std::env::current_exe()?)?;
    let sudo = trusted(Path::new("/usr/bin/sudo"))?;
    let interactive = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    let network = std::env::var_os(crate::config::ENDPOINT_ENV)
        .map(|_| crate::config::Network::from_env())
        .transpose()?;
    let status = unenroll_elevation_command(&sudo, &executable, network.as_ref(), interactive)
        .status()
        .await?;
    Ok(u8::from(!status.success()))
}

fn unenroll_elevation_command(
    sudo: &Path,
    executable: &Path,
    network: Option<&crate::config::Network>,
    interactive: bool,
) -> Command {
    let mut command = Command::new(sudo);
    if !interactive {
        command.arg("-n");
    }
    if network.is_some() {
        command.arg("--preserve-env=CELETIX_ENDPOINT,CELETIX_ALLOW_HTTP");
    }
    command
        .args(["-u", "root", "--"])
        .arg(executable)
        .args(["compute", "unenroll"])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    if let Some(network) = network {
        command.envs(network.environment());
    }
    command
}

pub fn read_code(input: impl std::io::Read) -> Result<String> {
    let mut code = Zeroizing::new(String::new());
    input.take(129).read_to_string(&mut code)?;
    if code.len() > 128 {
        bail!("Invalid registration code.");
    }
    crate::compute::identity::normalize_code(&code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sudo_reexecutes_enroll_without_putting_the_code_in_arguments() {
        let mut options = Options {
            code: Some("ABCDEFGH".into()),
            supervisor_config: Some("/etc/supervisor/supervisord.conf".into()),
        };
        let sudo = Path::new("/usr/bin/sudo");
        let executable = Path::new("/usr/local/bin/celetix");
        let network = crate::config::Network::parse("https://example.invalid", false).unwrap();
        let command = elevation_command(sudo, executable, &options, &network, false);
        let args: Vec<_> = command
            .as_std()
            .get_args()
            .map(|arg| arg.to_str().unwrap())
            .collect();
        assert_eq!(
            args,
            [
                "-n",
                "-u",
                "root",
                "--preserve-env=CELETIX_ENDPOINT,CELETIX_ALLOW_HTTP",
                "--",
                "/usr/local/bin/celetix",
                "compute",
                "enroll",
                "--code-stdin",
                "--supervisor-config",
                "/etc/supervisor/supervisord.conf"
            ]
        );
        options.code = None;
        let command = elevation_command(sudo, executable, &options, &network, true);
        let args: Vec<_> = command
            .as_std()
            .get_args()
            .map(|arg| arg.to_str().unwrap())
            .collect();
        assert!(!args.contains(&"-n"));
        assert!(!args.contains(&"--code-stdin"));
        assert!(args.contains(&"enroll"));
    }

    #[test]
    fn unenroll_elevation_is_bounded_to_the_trusted_command() {
        for interactive in [false, true] {
            let command = unenroll_elevation_command(
                Path::new("/usr/bin/sudo"),
                Path::new("/usr/local/bin/celetix"),
                None,
                interactive,
            );
            let args: Vec<_> = command
                .as_std()
                .get_args()
                .map(|arg| arg.to_str().unwrap())
                .collect();
            let expected = [
                "-u",
                "root",
                "--",
                "/usr/local/bin/celetix",
                "compute",
                "unenroll",
            ];
            if interactive {
                assert_eq!(args, expected);
            } else {
                assert_eq!(args, [vec!["-n"], expected.to_vec()].concat());
            }
        }
    }

    #[test]
    fn stdin_codes_are_bounded_normalized_and_never_echoed() {
        assert_eq!(read_code(&b"abcd-efgh\n"[..]).unwrap(), "ABCDEFGH");
        for input in [b"".as_slice(), b"fixture-not-a-code", &[b'A'; 129], &[0xff]] {
            let error = read_code(input).unwrap_err().to_string();
            assert!(!error.contains("fixture-not-a-code"));
        }
    }
}

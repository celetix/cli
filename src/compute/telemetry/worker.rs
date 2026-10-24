use crate::compute::{
    collector::protocol::{MAX_RESPONSE, Request, Response},
    profile::{self, Source},
};
use anyhow::{Result, bail};
use std::{os::unix::process::CommandExt as _, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader},
    net::UnixStream,
    process::{Child, ChildStdin, Command},
    time::timeout,
};

pub struct Worker {
    child: Child,
    input: ChildStdin,
    output: BufReader<UnixStream>,
    source: Source,
    stopping: bool,
}

impl Worker {
    pub fn spawn(source: Source) -> Result<Self> {
        let mut command = Command::new(std::env::current_exe()?);
        command
            .args(["compute", "internal", "collect", source.name()])
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin");
        // Only the unprivileged NVIDIA worker needs container SDK paths.
        // Native storage dependencies resolve exclusively through system paths.
        if source == Source::Nvidia
            && !rustix::process::geteuid().is_root()
            && let Some(path) = std::env::var_os("LD_LIBRARY_PATH")
        {
            command.env("LD_LIBRARY_PATH", path);
        }
        Self::launch(command, source)
    }

    fn launch(mut command: Command, source: Source) -> Result<Self> {
        command.stdin(Stdio::piped()).stderr(Stdio::null());
        command.as_std_mut().process_group(0);
        let (mut child, output) = crate::compute::service::spawn_worker(command)?;
        let input = child
            .stdin
            .take()
            .ok_or_else(|| anyhow::anyhow!("worker input unavailable"))?;
        Ok(Self {
            child,
            input,
            output: BufReader::new(output),
            source,
            stopping: false,
        })
    }

    pub fn exited(&mut self) -> bool {
        self.child.try_wait().ok().flatten().is_some()
    }

    pub async fn request(&mut self, request: Request) -> Result<Response> {
        if self.stopping {
            bail!("worker is stopping");
        }
        match timeout(Duration::from_secs(5), self.exchange(request)).await {
            Ok(Ok(response)) => Ok(response),
            result => {
                self.kill();
                match result {
                    Ok(Err(error)) => Err(error),
                    _ => bail!("collector timeout"),
                }
            }
        }
    }

    async fn exchange(&mut self, request: Request) -> Result<Response> {
        let mut bytes = serde_json::to_vec(&request)?;
        bytes.push(b'\n');
        self.input.write_all(&bytes).await?;
        self.input.flush().await?;
        let mut bytes = Vec::new();
        loop {
            let chunk = self.output.fill_buf().await?;
            if chunk.is_empty() {
                bail!("collector closed output");
            }
            let take = chunk
                .iter()
                .position(|b| *b == b'\n')
                .map_or(chunk.len(), |i| i + 1);
            if bytes.len() + take > MAX_RESPONSE {
                bail!("collector response exceeds limit");
            }
            let done = chunk[take - 1] == b'\n';
            bytes.extend_from_slice(&chunk[..take]);
            self.output.consume(take);
            if done {
                break;
            }
        }
        // Only a complete typed result crosses the worker boundary. No task
        // plan, intermediate progress frame or timer-derived success exists.
        let response: Response = serde_json::from_slice(&bytes)?;
        self.validate_result(request, &response)?;
        Ok(response)
    }

    fn validate_result(&self, request: Request, response: &Response) -> Result<()> {
        if !profile::bounded(&serde_json::to_value(response)?, 0) {
            bail!("collector response structure exceeds limits");
        }
        match (&request, response) {
            (Request::Profile { id }, Response::Profile { id: reply, result })
                if id == reply
                    && result.valid()
                    && result
                        .data
                        .as_ref()
                        .is_none_or(|data| data.accepts(self.source)) => {}
            (Request::Observe { id }, Response::Observation { id: reply, result })
                if id == reply
                    && result.valid()
                    && result
                        .data
                        .as_ref()
                        .is_none_or(|data| data.len() <= profile::MAX_NODES) => {}
            _ => bail!("collector response scope or request mismatch"),
        }
        if let Response::Profile { result, .. } = response
            && let Some(devices) = result.data.as_ref().and_then(profile::ProfileData::devices)
        {
            let mut ids = std::collections::HashSet::new();
            if devices.iter().any(|device| {
                device.id.is_empty()
                    || !ids.insert(&device.id)
                    || Some(device.vendor.as_str()) != self.source.device_vendor()
            }) {
                bail!("collector returned invalid device identities");
            }
        }
        if let Response::Profile { result, .. } = response {
            let mut section = profile::Section {
                scope: None,
                benchmark: None,
                _received_at: None,
                retained: false,
                last_good: result.data.clone(),
                last_success_at: None,
                observed_at: profile::Quantity(0),
                quality: result.quality,
                issues: result.issues.clone(),
            };
            profile::compatibility::normalize(self.source, &mut section);
            let profile = profile::MachineProfile {
                version: profile::PROFILE_VERSION,
                boot_id: None,
                sections: std::collections::BTreeMap::from([(self.source, section)]),
            };
            profile
                .validate_topology_section()
                .map_err(anyhow::Error::msg)?;
        }
        Ok(())
    }

    fn kill(&mut self) {
        self.stopping = true;
        if let Some(pid) = self
            .child
            .id()
            .and_then(|id| rustix::process::Pid::from_raw(i32::try_from(id).ok()?))
        {
            // This process group was created exclusively for this worker.
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
        let _ = self.child.start_kill();
    }

    pub async fn stop(&mut self) {
        self.kill();
        let _ = timeout(Duration::from_secs(2), self.child.wait()).await;
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.kill();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::Instant;

    fn shell(script: &str) -> Worker {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]);
        Worker::launch(command, Source::Cpu).unwrap()
    }

    #[tokio::test]
    async fn response_id_type_quality_and_size_are_checked() {
        for reply in [
            r#"{"type":"profile","id":2,"result":{"quality":"unavailable","data":null,"issues":[]}}"#,
            r#"{"type":"observation","id":1,"result":{"quality":"unavailable","data":null,"issues":[]}}"#,
            r#"{"type":"profile","id":1,"result":{"quality":"complete","data":null,"issues":[]}}"#,
            r#"{"type":"progress","id":1,"task":"system.cpu","quality":null,"issues":[]}"#,
        ] {
            let mut worker = shell(&format!(
                "read -r request; printf '%s\\n' '{reply}'; sleep 30"
            ));
            assert!(worker.request(Request::Profile { id: 1 }).await.is_err());
            assert!(worker.stopping);
            worker.stop().await;
            assert!(worker.exited());
        }
        let mut worker = shell("read -r request; head -c 1048577 /dev/zero; sleep 30");
        assert!(
            worker
                .request(Request::Profile { id: 1 })
                .await
                .unwrap_err()
                .to_string()
                .contains("exceeds limit")
        );
        worker.stop().await;
        assert!(worker.exited());
    }

    #[tokio::test]
    async fn valid_unavailable_result_is_reported_not_silently_dropped() {
        let reply = r#"{"type":"profile","id":1,"result":{"quality":"unavailable","data":null,"issues":[]}}"#;
        let mut worker = shell(&format!("read -r request; printf '%s\\n' '{reply}'"));
        assert!(matches!(
            worker.request(Request::Profile { id: 1 }).await.unwrap(),
            Response::Profile { .. }
        ));
        worker.stop().await;
    }

    #[tokio::test]
    async fn timeout_kills_the_worker_group_and_reaps_before_reuse() {
        let mut worker = shell("read -r request; sleep 30 & wait");
        let began = Instant::now();
        assert!(worker.request(Request::Profile { id: 1 }).await.is_err());
        assert!(began.elapsed() >= Duration::from_secs(5));
        assert!(began.elapsed() < Duration::from_secs(10));
        assert!(worker.request(Request::Observe { id: 2 }).await.is_err());
        worker.stop().await;
        assert!(worker.exited());
    }
}

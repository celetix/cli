use anyhow::{Context as _, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{UnixListener, UnixStream},
    sync::watch,
    task::JoinHandle,
    time::timeout,
};
use uuid::Uuid;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Snapshot {
    pub generation: Uuid,
    pub machine_id: String,
    pub pid: u32,
    pub connected: bool,
    pub last_ack_unix_seconds: Option<u64>,
    #[serde(alias = "inventoryAvailable")]
    pub profile_available: bool,
}

pub struct Server {
    task: JoinHandle<()>,
    path: PathBuf,
    inode: u64,
    device: u64,
}

impl Server {
    pub async fn start(dir: &Path, state: watch::Receiver<Snapshot>) -> Result<Self> {
        let path = dir.join("status.sock");
        if let Ok(meta) = std::fs::symlink_metadata(&path) {
            if !meta.file_type().is_socket() || meta.uid() != rustix::process::geteuid().as_raw() {
                bail!("Local status socket has unsafe permissions or ownership.");
            }
            match timeout(Duration::from_secs(1), UnixStream::connect(&path)).await {
                Ok(Err(error)) if error.kind() == std::io::ErrorKind::ConnectionRefused => {}
                Ok(Ok(peer)) => {
                    drop(peer);
                    // Called only after Core admitted this connection. An older
                    // listener for the same registration is not an execution lock.
                    let generation = state.borrow().generation;
                    query(dir, generation).await?;
                }
                Ok(Err(error)) => {
                    return Err(anyhow::Error::new(error)
                        .context("Could not connect to the local status socket"));
                }
                Err(_) => bail!("Local agent status connection timed out."),
            }
            std::fs::remove_file(&path)?;
        }
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let meta = std::fs::symlink_metadata(&path)?;
        let task = tokio::spawn(async move {
            while let Ok((mut peer, _)) = listener.accept().await {
                let value = state.borrow().clone();
                let _ = timeout(Duration::from_secs(1), async {
                    let mut request = [0; 7];
                    peer.read_exact(&mut request).await?;
                    if request != *b"status\n" {
                        return Ok::<_, std::io::Error>(());
                    }
                    let bytes = serde_json::to_vec(&value).map_err(std::io::Error::other)?;
                    peer.write_all(&bytes).await?;
                    peer.shutdown().await
                })
                .await;
            }
        });
        Ok(Self {
            task,
            path,
            inode: meta.ino(),
            device: meta.dev(),
        })
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
        if std::fs::symlink_metadata(&self.path)
            .is_ok_and(|m| m.ino() == self.inode && m.dev() == self.device)
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

pub async fn query(dir: &Path, generation: Uuid) -> Result<Snapshot> {
    timeout(Duration::from_secs(2), async {
        let mut stream = UnixStream::connect(dir.join("status.sock"))
            .await
            .context("Could not connect to the local agent status socket")?;
        stream.write_all(b"status\n").await?;
        let mut bytes = Vec::new();
        stream.take(4097).read_to_end(&mut bytes).await?;
        if bytes.len() > 4096 {
            bail!("Agent status response is too large.");
        }
        let status: Snapshot = serde_json::from_slice(&bytes)
            .map_err(|_| anyhow::anyhow!("Invalid agent status response."))?;
        if status.generation != generation {
            bail!("Agent status does not match this registration.");
        }
        Ok(status)
    })
    .await
    .map_err(|_| anyhow::anyhow!("Local agent status request timed out."))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn admitted_successor_replaces_status_without_an_execution_lock() {
        let directory = tempfile::tempdir().unwrap();
        let generation = Uuid::new_v4();
        let (sender, receiver) = watch::channel(Snapshot {
            generation,
            machine_id: "abcdefgh".into(),
            pid: 1,
            connected: false,
            last_ack_unix_seconds: None,
            profile_available: false,
        });
        let old = Server::start(directory.path(), receiver.clone())
            .await
            .unwrap();
        sender.send_modify(|value| value.pid = 2);
        let current = Server::start(directory.path(), receiver).await.unwrap();
        drop(old);
        assert_eq!(query(directory.path(), generation).await.unwrap().pid, 2);
        assert!(query(directory.path(), Uuid::new_v4()).await.is_err());
        drop(current);
        assert!(!directory.path().join("status.sock").exists());
    }
}

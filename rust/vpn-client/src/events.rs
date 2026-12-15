//! Local session notifications with bounded admission and serialized delivery.
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn script(body: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "vpn-hooks-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("hook");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        (path, dir)
    }

    #[tokio::test]
    async fn notifications_are_ordered_once_and_do_not_inherit_credentials() {
        let (path, dir) = script(
            "printf '%s %s %s %s\\n' \"$VPN_EVENT\" \"$VPN_SESSION_ID\" \"$VPN_DISCONNECT_REASON\" \"${HOME-unset}\" >> \"$VPN_INTERFACE\"",
        );
        let output = dir.join("events");
        let dispatcher = Dispatcher::default();
        let cfg = serde_json::from_value(serde_json::json!({"address":"127.0.0.1:443","server_name":"vpn.test","token":"secret","on_connect":path,"on_disconnect":path})).unwrap();
        let mut session = dispatcher
            .connect(
                "edge",
                &cfg,
                Metadata {
                    session_id: "first".into(),
                    interface: output.to_string_lossy().into_owned(),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .unwrap();
        session.disconnect("peer_close");
        session.disconnect("unknown");
        drop(session);
        let session = dispatcher
            .connect(
                "edge",
                &cfg,
                Metadata {
                    session_id: "second".into(),
                    interface: output.to_string_lossy().into_owned(),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .unwrap();
        drop(session);
        dispatcher.shutdown().await;
        assert_eq!(
            std::fs::read_to_string(output).unwrap(),
            "connect first  unset\ndisconnect first peer_close unset\nconnect second  unset\ndisconnect second unknown unset\n"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn timeout_reason_is_once_per_session_and_shutdown_takes_precedence() {
        let (path, dir) = script(
            "printf '%s %s\\n' \"$VPN_SESSION_ID\" \"$VPN_DISCONNECT_REASON\" >> \"$VPN_INTERFACE\"",
        );
        let output = dir.join("events");
        let dispatcher = Dispatcher::default();
        let cfg=serde_json::from_value(serde_json::json!({"address":"127.0.0.1:443","server_name":"vpn.test","token":"secret","on_disconnect":path})).unwrap();
        let metadata = |session: &str| Metadata {
            session_id: session.into(),
            interface: output.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let mut first = dispatcher
            .connect("edge", &cfg, metadata("timed-out"))
            .await
            .unwrap()
            .unwrap();
        first.disconnect(crate::transport::quic_disconnect_reason(Some(
            &quinn::ConnectionError::TimedOut,
        )));
        first.disconnect("unknown");
        drop(first);
        let mut second = dispatcher
            .connect("edge", &cfg, metadata("stopping"))
            .await
            .unwrap()
            .unwrap();
        dispatcher.begin_shutdown();
        second.disconnect("timeout");
        drop(second);
        dispatcher.shutdown().await;
        assert_eq!(
            std::fs::read_to_string(output).unwrap(),
            "timed-out timeout\nstopping shutdown\n"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn timeout_kills_descendants_and_allows_disconnect() {
        let sleep = std::env::split_paths(&std::env::var_os("PATH").expect("PATH is set"))
            .map(|directory| directory.join("sleep"))
            .find(|path| path.is_file())
            .expect("sleep executable is available");
        let (path, dir) = script(&format!(
            "if [ \"$VPN_EVENT\" = connect ]; then '{}' 30 & wait; fi",
            sleep.display()
        ));
        let dispatcher = Dispatcher::with_timeout(std::time::Duration::from_millis(30));
        let cfg = serde_json::from_value(serde_json::json!({"address":"127.0.0.1:443","server_name":"vpn.test","token":"secret","on_connect":path,"on_disconnect":path})).unwrap();
        let session = dispatcher
            .connect(
                "edge",
                &cfg,
                Metadata {
                    session_id: "first".into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        drop(session);
        tokio::time::timeout(std::time::Duration::from_secs(2), dispatcher.shutdown())
            .await
            .unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }
}

use crate::config::Outbound;
use anyhow::{Context, Result};
use std::{
    collections::HashMap,
    process::Stdio,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

#[derive(Clone, Default)]
pub struct Metadata {
    pub session_id: String,
    pub interface: String,
    pub client_ip: String,
    pub remote_addr: String,
    pub protocol: String,
}
struct Job {
    path: String,
    event: &'static str,
    reason: String,
    outbound: String,
    metadata: Metadata,
    _permit: Option<OwnedSemaphorePermit>,
}
struct Worker {
    send: mpsc::Sender<Job>,
    task: tokio::task::JoinHandle<()>,
}
pub struct Dispatcher {
    workers: Mutex<HashMap<String, Worker>>,
    admission: Arc<Semaphore>,
    concurrency: Arc<Semaphore>,
    timeout: Duration,
    stopping: Arc<AtomicBool>,
}
impl Default for Dispatcher {
    fn default() -> Self {
        Self::with_timeout(Duration::from_secs(5))
    }
}
impl Dispatcher {
    fn with_timeout(timeout: Duration) -> Self {
        Self {
            workers: Mutex::new(HashMap::new()),
            admission: Arc::new(Semaphore::new(64)),
            concurrency: Arc::new(Semaphore::new(8)),
            timeout,
            stopping: Arc::new(AtomicBool::new(false)),
        }
    }
    pub async fn connect(
        &self,
        name: &str,
        config: &Outbound,
        metadata: Metadata,
    ) -> Result<Option<Session>> {
        if config.on_connect.is_empty() && config.on_disconnect.is_empty() {
            return Ok(None);
        }
        let permit = self
            .admission
            .clone()
            .try_acquire_owned()
            .context("session event admission saturated or closed")?;
        let sender = {
            let mut workers = self.workers.lock().unwrap();
            if self.stopping.load(Ordering::Acquire) {
                anyhow::bail!("session events are stopping");
            }
            workers
                .entry(name.to_owned())
                .or_insert_with(|| {
                    let (send, mut receive) = mpsc::channel::<Job>(128);
                    let concurrency = self.concurrency.clone();
                    let timeout = self.timeout;
                    let task = tokio::spawn(async move {
                        while let Some(job) = receive.recv().await {
                            let Ok(_slot) = concurrency.acquire().await else {
                                break;
                            };
                            if !job.path.is_empty() {
                                execute(&job, timeout).await;
                            }
                        }
                    });
                    Worker { send, task }
                })
                .send
                .clone()
        };
        sender
            .try_send(Job {
                path: config.on_connect.clone(),
                event: "connect",
                reason: String::new(),
                outbound: name.into(),
                metadata: metadata.clone(),
                _permit: None,
            })
            .context("session event queue saturated")?;
        Ok(Some(Session {
            sender,
            path: config.on_disconnect.clone(),
            metadata,
            name: name.into(),
            permit: Some(permit),
            stopping: self.stopping.clone(),
        }))
    }
    pub fn begin_shutdown(&self) {
        self.stopping.store(true, Ordering::Release);
        self.admission.close();
    }
    pub async fn shutdown(&self) {
        self.begin_shutdown();
        let workers: Vec<_> = self
            .workers
            .lock()
            .unwrap()
            .drain()
            .map(|(_, worker)| worker)
            .collect();
        let mut tasks: Vec<_> = workers
            .into_iter()
            .map(|worker| {
                drop(worker.send);
                worker.task
            })
            .collect();
        let drain = async {
            for task in &mut tasks {
                let _ = task.await;
            }
        };
        if tokio::time::timeout(Duration::from_secs(15), drain)
            .await
            .is_err()
        {
            tracing::warn!("session event shutdown deadline exceeded");
            for task in &tasks {
                task.abort();
            }
            for task in tasks {
                let _ = task.await;
            }
        }
    }
}
pub struct Session {
    sender: mpsc::Sender<Job>,
    path: String,
    name: String,
    metadata: Metadata,
    permit: Option<OwnedSemaphorePermit>,
    stopping: Arc<AtomicBool>,
}
impl Session {
    pub fn disconnect(&mut self, reason: &str) {
        let Some(permit) = self.permit.take() else {
            return;
        };
        let job = Job {
            path: self.path.clone(),
            event: "disconnect",
            reason: if self.stopping.load(Ordering::Acquire) {
                "shutdown"
            } else {
                reason
            }
            .into(),
            outbound: self.name.clone(),
            metadata: self.metadata.clone(),
            _permit: Some(permit),
        };
        if self.sender.try_send(job).is_err() {
            tracing::error!(outbound=%self.name, "reserved disconnect notification queue unavailable");
        }
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        self.disconnect(if self.stopping.load(Ordering::Acquire) {
            "shutdown"
        } else {
            "unknown"
        });
    }
}
async fn execute(job: &Job, timeout: Duration) {
    let mut command = tokio::process::Command::new(&job.path);
    command
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .env("VPN_EVENT", job.event)
        .env("VPN_ROLE", "client")
        .env("VPN_SESSION_ID", &job.metadata.session_id)
        .env("VPN_INTERFACE", &job.metadata.interface)
        .env("VPN_OUTBOUND", &job.outbound)
        .env("VPN_CLIENT_IP", &job.metadata.client_ip)
        .env("VPN_REMOTE_ADDR", &job.metadata.remote_addr)
        .env("VPN_PROTOCOL", &job.metadata.protocol)
        .env("VPN_DISCONNECT_REASON", &job.reason);
    #[cfg(unix)]
    command.process_group(0);
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            tracing::warn!(outbound=%job.outbound,event=job.event,%error,"session hook failed to start");
            return;
        }
    };
    let pid = child.id();
    struct ProcessGroup(Option<u32>);
    impl Drop for ProcessGroup {
        fn drop(&mut self) {
            #[cfg(unix)]
            if let Some(pid) = self.0 {
                unsafe {
                    libc::kill(-(pid as i32), libc::SIGKILL);
                }
            }
        }
    }
    let _group = ProcessGroup(pid);
    match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) if status.success() => {}
        Ok(result) => {
            tracing::warn!(outbound=%job.outbound,event=job.event,?result,"session hook failed")
        }
        Err(_) => {
            #[cfg(unix)]
            if let Some(pid) = pid {
                unsafe {
                    libc::kill(-(pid as i32), libc::SIGKILL);
                }
            }
            let _ = child.kill().await;
            let _ = child.wait().await;
            tracing::warn!(outbound=%job.outbound,event=job.event,"session hook timed out");
        }
    }
}

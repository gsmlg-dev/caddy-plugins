#![cfg(target_os = "linux")]

use anyhow::{Context, Result};
use std::{
    os::unix::fs::PermissionsExt,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Directory(std::path::PathBuf);
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn failed_endpoint_route_setup_rolls_back_only_owned_routes() -> Result<()> {
    let directory = Directory(std::env::temp_dir().join(format!(
        "vpn-routes-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )));
    std::fs::create_dir(&directory.0)?;
    let executable = directory.0.join("ip");
    std::fs::write(
        &executable,
        r##"#!/bin/sh
printf '%s\n' "$*" >> "$VPN_TEST_ROUTE_LOG"
case "$*" in
  '-j -4 route get '*) printf '%s\n' '[{"dev":"eth-test","gateway":"192.0.2.1"}]' ;;
  '-j -4 route show exact '*) printf '%s\n' '[]' ;;
  '-4 route add 198.51.100.4/32 '*) printf '%s\n' 'controlled second route failure' >&2; exit 1 ;;
  '-4 route add 192.0.2.4/32 '*) exit 0 ;;
  '-4 route del 192.0.2.4/32 '*) exit 0 ;;
  *) printf '%s\n' 'unexpected route command' >&2; exit 1 ;;
esac
"##,
    )?;
    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700))?;
    let config = directory.0.join("client.json");
    std::fs::write(
        &config,
        serde_json::to_vec(&serde_json::json!({
            "outbounds": {
                "first":{"address":"192.0.2.4:443", "server_name":"vpn.test", "token":"test", "dial_timeout_ms":20},
                "second":{"address":"198.51.100.4:443", "server_name":"vpn.test", "token":"test", "dial_timeout_ms":20}
            },
            "default_outbound":"first", "tun":{"name":"vpn-test", "configure":true}
        }))?,
    )?;
    let log = directory.0.join("routes.log");
    let output = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_gsmlg-vpn"))
            .args(["--config", config.to_str().unwrap(), "run"])
            .env("PATH", &directory.0)
            .env("VPN_TEST_ROUTE_LOG", &log)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .context("client failed to exit after route setup failure")??;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("controlled second route failure"));
    let commands = std::fs::read_to_string(log)?;
    let commands: Vec<_> = commands.lines().collect();
    assert_eq!(
        commands,
        [
            "-j -4 route get 192.0.2.4",
            "-j -4 route show exact 192.0.2.4/32",
            "-4 route add 192.0.2.4/32 via 192.0.2.1 dev eth-test",
            "-j -4 route get 198.51.100.4 oif eth-test",
            "-j -4 route show exact 198.51.100.4/32",
            "-4 route add 198.51.100.4/32 via 192.0.2.1 dev eth-test",
            "-4 route del 192.0.2.4/32 via 192.0.2.1 dev eth-test"
        ]
    );
    Ok(())
}

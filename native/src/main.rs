mod activation;
mod fido;
mod format;
mod tpm;

use anyhow::{Result, anyhow, ensure};
use clap::Parser;
use std::{
    path::{Path, PathBuf},
    process::ExitCode,
    time::{Duration, Instant},
};

#[derive(Parser)]
#[command(about = "Guarded TPM and FIDO2 key provider")]
struct ProviderArgs {
    // Match the systemd module's existing interface. Only the signed policy
    // selects a bundle for the guarded backend.
    _bundle: PathBuf,
    #[arg(long, required = true)]
    socket_activated: bool,
    #[arg(long, default_value = "auto")]
    device: String,
    #[arg(long)]
    identity_policy: PathBuf,
    #[arg(long, required = true)]
    socket_path: Vec<PathBuf>,
    #[arg(long, default_value_t = 40, value_parser = clap::value_parser!(u64).range(1..=600))]
    client_timeout: u64,
    #[cfg(feature = "vm-test")]
    #[arg(long)]
    test_tcti: Option<String>,
}

#[derive(Parser)]
#[command(about = "Close the guarded TPM boot phase")]
struct CloseArgs {
    #[arg(long, default_value = "15", value_parser = ["15"])]
    pcr: String,
    #[cfg(feature = "vm-test")]
    #[arg(long)]
    test_tcti: Option<String>,
}

fn open_tpm(#[cfg(feature = "vm-test")] test_tcti: Option<&str>) -> Result<tpm::Tpm> {
    #[cfg(feature = "vm-test")]
    if let Some(config) = test_tcti {
        ensure!(
            config.starts_with("swtpm:path=/"),
            "expected a private software TPM"
        );
        return tpm::Tpm::connect(&std::ffi::CString::new(config)?);
    }
    tpm::Tpm::open()
}

fn run(args: ProviderArgs) -> Result<()> {
    let listeners = activation::activated(&args.socket_path)?;
    let deadline = Instant::now() + Duration::from_secs(args.client_timeout);
    let mut epoch = None;
    activation::serve(&listeners, deadline, || {
        let _lock = activation::lock_until(deadline)?;
        let policy: format::Policy = format::read_json(&args.identity_policy, 262_144)?;
        policy.validate()?;
        let mut token = fido::Token::open(&args.device)?;
        // Do not open the TPM or read a bundle until an enrolled identity
        // has proved possession on this very same token connection.
        let (entry, proof) = policy
            .keys
            .iter()
            .find_map(|entry| {
                token
                    .prove(&entry.identity)
                    .ok()
                    .map(|proof| (entry, proof))
            })
            .ok_or_else(|| anyhow!("no approved identity"))?;
        let mut tpm = open_tpm(
            #[cfg(feature = "vm-test")]
            args.test_tcti.as_deref(),
        )?;
        let bundle = tpm.select(format::read_json(Path::new(&entry.bundle), 65_536)?)?;
        let params = tpm.recover(&bundle)?;
        let key = token.unlock(&params, &proof)?;
        epoch = Some(bundle.epoch);
        Ok(key)
    })?;
    eprintln!(
        "combined-unlock: success epoch={}",
        epoch.ok_or_else(|| anyhow!("no key requested"))?
    );
    Ok(())
}

fn main() -> ExitCode {
    // The provider never creates files with permissions broader than 0600.
    unsafe {
        libc::umask(0o077);
    }
    let close = std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "close-phase");
    let result = if close {
        let _args = CloseArgs::parse_from(
            std::iter::once("combined-unlock-close-phase".into())
                .chain(std::env::args_os().skip(2)),
        );
        ensure_root().and_then(|_| {
            open_tpm(
                #[cfg(feature = "vm-test")]
                _args.test_tcti.as_deref(),
            )?
            .close_phase()
        })
    } else {
        let args = ProviderArgs::parse();
        ensure_root().and_then(|_| run(args))
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            // Diagnostics must not reveal credential material.
            if close {
                eprintln!("combined-unlock: could not close the boot phase");
            } else {
                eprintln!("combined-unlock: unavailable; recovery required");
            }
            ExitCode::FAILURE
        }
    }
}

fn ensure_root() -> Result<()> {
    ensure!(unsafe { libc::geteuid() } == 0, "requires root");
    Ok(())
}

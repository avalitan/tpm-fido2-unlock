use anyhow::{Result, anyhow, ensure};
use std::{
    collections::HashSet,
    fs::{DirBuilder, File, OpenOptions},
    io::{self, Write},
    mem::size_of,
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::{
            fs::{DirBuilderExt, OpenOptionsExt},
            net::UnixListener,
        },
    },
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub fn activated(paths: &[PathBuf]) -> Result<Vec<UnixListener>> {
    let count: usize = std::env::var("LISTEN_FDS")?.parse()?;
    ensure!(
        std::env::var("LISTEN_PID")?.parse::<u32>()? == std::process::id()
            && (1..=16).contains(&count)
            && count == paths.len(),
        "invalid socket activation"
    );
    let expected: HashSet<_> = paths.iter().cloned().collect();
    ensure!(expected.len() == count, "duplicate listener paths");
    let mut listeners = Vec::new();
    let mut actual = HashSet::new();
    for fd in 3..3 + count as RawFd {
        // systemd transfers ownership of these inherited descriptors to the service.
        unsafe {
            ensure!(
                libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) >= 0,
                "missing socket"
            );
            ensure!(
                socket_option(fd, libc::SO_DOMAIN)? == libc::AF_UNIX
                    && socket_option(fd, libc::SO_TYPE)? == libc::SOCK_STREAM
                    && socket_option(fd, libc::SO_ACCEPTCONN)? == 1,
                "unexpected listener type"
            );
            let listener = UnixListener::from_raw_fd(fd);
            let name = listener.local_addr()?;
            actual.insert(
                name.as_pathname()
                    .ok_or_else(|| anyhow!("nameless listener"))?
                    .to_path_buf(),
            );
            listeners.push(listener);
        }
    }
    ensure!(
        actual == expected,
        "socket paths do not match configured volumes"
    );
    Ok(listeners)
}

unsafe fn socket_option(fd: RawFd, name: libc::c_int) -> Result<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut length = size_of::<libc::c_int>() as libc::socklen_t;
    let status = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            name,
            (&mut value as *mut libc::c_int).cast(),
            &mut length,
        )
    };
    ensure!(
        status == 0 && length as usize == size_of::<libc::c_int>(),
        "invalid socket option"
    );
    Ok(value)
}

pub fn lock_until(deadline: Instant) -> Result<File> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create("/run/combined-unlock")?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open("/run/combined-unlock/token.lock")?;
    loop {
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(lock);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::WouldBlock && error.kind() != io::ErrorKind::Interrupted {
            return Err(error.into());
        }
        ensure!(Instant::now() < deadline, "token lock deadline");
        thread::sleep(Duration::from_millis(50));
    }
}

pub fn serve(
    listeners: &[UnixListener],
    deadline: Instant,
    produce: impl FnOnce() -> Result<Zeroizing<String>>,
) -> Result<()> {
    let mut pending = listeners
        .iter()
        .map(|listener| libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        })
        .collect::<Vec<_>>();
    let mut count = pending.len();
    let mut produce = Some(produce);
    let mut key = None;
    while count > 0 {
        let remaining = deadline.saturating_duration_since(Instant::now());
        ensure!(!remaining.is_zero(), "socket deadline");
        let millis = remaining.as_millis().clamp(1, libc::c_int::MAX as u128) as libc::c_int;
        let ready =
            unsafe { libc::poll(pending.as_mut_ptr(), pending.len() as libc::nfds_t, millis) };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error.into());
        }
        for (index, descriptor) in pending.iter_mut().enumerate() {
            if descriptor.revents == 0 {
                continue;
            }
            ensure!(descriptor.revents & libc::POLLIN != 0, "listener error");
            let (mut connection, _) = listeners[index].accept()?;
            descriptor.fd = -1;
            count -= 1;
            if let Some(make_key) = produce.take() {
                key = Some(make_key()?);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            ensure!(!remaining.is_zero(), "key delivery deadline");
            connection.set_write_timeout(Some(remaining.min(Duration::from_secs(5))))?;
            connection.write_all(
                key.as_ref()
                    .ok_or_else(|| anyhow!("key unavailable"))?
                    .as_bytes(),
            )?;
        }
    }
    Ok(())
}

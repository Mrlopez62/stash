//! Runs a command in a terminal of its own, so tests can answer the prompts
//! a person sees.

use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::Duration;

/// A prompt to answer.
pub struct Step<'a> {
    pub prompt: &'a str,
    /// It has to stop showing what's typed first, as for a password.
    pub hidden: bool,
    /// Called once the prompt shows.
    pub answer: Box<dyn FnMut() -> String + 'a>,
}

/// Run `cmd`, and at each step type the answer and Return once its prompt
/// shows. Returns everything the terminal showed.
pub fn run(mut cmd: Command, steps: &mut [Step]) -> (String, ExitStatus) {
    let (mut ours, theirs) = open();
    cmd.stdin(Stdio::from(theirs.try_clone().unwrap()))
        .stdout(Stdio::from(theirs.try_clone().unwrap()))
        .stderr(Stdio::from(theirs));
    // SAFETY: both calls are async-signal-safe. They make the new terminal
    // the command's own, since hidden prompts read from /dev/tty.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().unwrap();
    // Drop our copies of the command's side, so reading ends when it exits.
    drop(cmd);

    let (send, receive) = mpsc::channel();
    let mut reader = ours.try_clone().unwrap();
    std::thread::spawn(move || {
        let mut chunk = [0; 4096];
        loop {
            match reader.read(&mut chunk) {
                // Linux reports a closed terminal as an error.
                Ok(0) => break,
                Ok(n) if send.send(chunk[..n].to_vec()).is_err() => break,
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
    });

    let mut shown = Vec::new();
    let mut seen = 0;
    let mut steps = steps.iter_mut().peekable();
    loop {
        let text = String::from_utf8_lossy(&shown[seen..]).into_owned();
        if let Some(step) = steps.next_if(|step| text.contains(step.prompt)) {
            seen = shown.len();
            if step.hidden {
                wait_until_hidden(&ours, step.prompt);
            }
            writeln!(ours, "{}", (step.answer)()).unwrap();
            continue;
        }
        match receive.recv_timeout(Duration::from_secs(20)) {
            Ok(chunk) => shown.extend(chunk),
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = child.kill();
                panic!("stuck after: {}", String::from_utf8_lossy(&shown));
            }
        }
    }
    let shown = String::from_utf8_lossy(&shown).into_owned();
    if let Some(step) = steps.next() {
        panic!("never asked `{}`: {shown}", step.prompt);
    }
    (shown, child.wait().unwrap())
}

fn wait_until_hidden(terminal: &File, prompt: &str) {
    for _ in 0..500 {
        // SAFETY: tcgetattr only fills in the settings it's given.
        let shows = unsafe {
            let mut settings: libc::termios = std::mem::zeroed();
            let read = libc::tcgetattr(terminal.as_raw_fd(), &mut settings);
            assert_eq!(read, 0, "{}", std::io::Error::last_os_error());
            settings.c_lflag & libc::ECHO != 0
        };
        if !shows {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("`{prompt}` shows what's typed");
}

/// A new terminal: our side, and the command's.
fn open() -> (File, OwnedFd) {
    let (mut ours, mut theirs) = (0, 0);
    // SAFETY: openpty fills in two descriptors that nothing else owns.
    unsafe {
        let null = std::ptr::null_mut();
        let made = libc::openpty(&mut ours, &mut theirs, null, null.cast(), null.cast());
        assert_eq!(made, 0, "{}", std::io::Error::last_os_error());
        // Not for commands other tests start meanwhile: they'd hold it open.
        for fd in [ours, theirs] {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        (File::from_raw_fd(ours), OwnedFd::from_raw_fd(theirs))
    }
}

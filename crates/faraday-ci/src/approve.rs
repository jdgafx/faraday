use faraday_core::{FaradayError, Result};
#[cfg(unix)]
use std::fs::OpenOptions;
#[cfg(unix)]
use std::io::{BufRead, BufReader, Write};

/// Human-TTY approval gate (`faraday approve`).
/// Opens `/dev/tty` directly and verifies `isatty(fd) == 1` so a backgrounded or piped
/// coding agent can NEVER approve its own blocked command or domain request via stdin.
pub fn request_tty_approval(action: &str, risk: &str) -> Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let tty_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map_err(|e| {
                FaradayError::fail_closed(format!(
                    "human TTY approval unavailable (cannot open /dev/tty: {e}); failing closed so piped/background agents cannot self-approve"
                ))
            })?;
        let is_tty = unsafe { libc::isatty(tty_file.as_raw_fd()) == 1 };
        if !is_tty {
            return Err(FaradayError::fail_closed(
                "/dev/tty is not an interactive terminal; failing closed",
            ));
        }

        let mut writer = tty_file.try_clone()?;
        writeln!(writer, "\n=== FARADAY HUMAN APPROVAL REQUIRED ===")?;
        writeln!(writer, "Risk   : {risk}")?;
        writeln!(writer, "Action : {action}")?;
        write!(writer, "Type APPROVE to allow once (anything else denies): ")?;
        writer.flush()?;

        let mut reader = BufReader::new(tty_file);
        let mut line = String::new();
        reader.read_line(&mut line)?;
        Ok(line.trim() == "APPROVE")
    }
    #[cfg(not(unix))]
    {
        let _ = (action, risk);
        Err(FaradayError::fail_closed(
            "interactive /dev/tty approval gate unsupported on this platform; failing closed",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_interactive_environment_fails_closed_103() {
        #[cfg(unix)]
        {
            // Under automated tests (no controlling TTY attached), `/dev/tty` open fails closed.
            // If a developer runs cargo test from an interactive shell with a real /dev/tty, skip check.
            if std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/tty")
                .is_err()
            {
                let err = request_tty_approval("rm -rf foo", "HIGH").unwrap_err();
                assert_eq!(err.exit_code(), 103);
            }
        }
        #[cfg(not(unix))]
        {
            let err = request_tty_approval("rm -rf foo", "HIGH").unwrap_err();
            assert_eq!(err.exit_code(), 103);
        }
    }
}

//! User-facing diagnostics without dumping error chains or subprocess output.
use anyhow::Error;
use std::io;

pub fn io_reason(error: &io::Error) -> &'static str {
    if error.raw_os_error() == Some(rustix::io::Errno::MFILE.raw_os_error()) {
        return "too many open files";
    }
    if error.raw_os_error() == Some(rustix::io::Errno::NFILE.raw_os_error()) {
        return "system open-file limit reached";
    }
    if error.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) {
        return "symbolic link loop or disallowed symbolic link";
    }
    match error.kind() {
        io::ErrorKind::PermissionDenied => "permission denied",
        io::ErrorKind::NotFound => "file or directory not found",
        io::ErrorKind::AlreadyExists => "file already exists",
        io::ErrorKind::WouldBlock => "another operation is in progress",
        io::ErrorKind::TimedOut => "operation timed out",
        io::ErrorKind::ConnectionRefused => "connection refused",
        io::ErrorKind::ConnectionReset => "connection reset",
        io::ErrorKind::ConnectionAborted => "connection aborted",
        io::ErrorKind::NotConnected => "not connected",
        io::ErrorKind::BrokenPipe => "communication pipe closed",
        io::ErrorKind::UnexpectedEof => "connection or file ended unexpectedly",
        io::ErrorKind::StorageFull => "no space left on device",
        io::ErrorKind::ReadOnlyFilesystem => "read-only filesystem",
        io::ErrorKind::OutOfMemory => "not enough memory",
        io::ErrorKind::InvalidData => "invalid data",
        io::ErrorKind::InvalidInput => "invalid input",
        io::ErrorKind::NotADirectory => "expected a directory",
        io::ErrorKind::IsADirectory => "expected a file",
        io::ErrorKind::AddrInUse => "address already in use",
        io::ErrorKind::AddrNotAvailable => "address not available",
        io::ErrorKind::NetworkUnreachable => "network unreachable",
        io::ErrorKind::HostUnreachable => "host unreachable",
        io::ErrorKind::QuotaExceeded => "storage quota exceeded",
        io::ErrorKind::FileTooLarge => "file too large",
        io::ErrorKind::ResourceBusy => "resource is busy",
        io::ErrorKind::ExecutableFileBusy => "executable is in use",
        io::ErrorKind::DirectoryNotEmpty => "directory is not empty",
        io::ErrorKind::Unsupported => "operation is not supported",
        _ => "local I/O operation failed",
    }
}

pub fn message(error: &Error) -> String {
    // Never render arbitrary payloads carried inside an I/O or JSON error.
    if let Some(first) = error.chain().next() {
        if let Some(io) = first.downcast_ref::<io::Error>() {
            return format!("{}.", io_reason(io));
        }
        if first.is::<serde_json::Error>() {
            return "Invalid JSON data.".into();
        }
    }
    let text = error.to_string();
    if let Some(io) = error.downcast_ref::<io::Error>() {
        let reason = io_reason(io);
        if !text.trim_end_matches('.').ends_with(reason) {
            return format!("{}: {reason}.", text.trim_end_matches('.'));
        }
    }
    text
}

pub fn context(error: Error, operation: &str) -> Error {
    let text = format!("{operation}: {}", message(&error));
    error.context(text)
}

/// Only fixed categories may escape service-manager output. In particular,
/// Python exceptions, configuration contents and command lines stay private.
pub fn control_reason(output: &str) -> &'static str {
    let text = output.to_ascii_lowercase();
    if text.contains("permission denied") || text.contains("access denied") {
        "permission denied"
    } else if text.contains("connection refused") {
        "control connection refused"
    } else if text.contains("no such file") || text.contains("not found") {
        "required file or service not found"
    } else if text.contains("spawn error") {
        "agent process could not start; check the service log"
    } else if text.contains("no such process")
        || text.contains("no_such_process")
        || text.contains("bad_name")
    {
        "service process or group not found"
    } else if text.contains("timed out") || text.contains("timeout") {
        "service manager timed out"
    } else if text.contains("still running") || text.contains("still_running") {
        "service is still running"
    } else if text.contains("failed to connect to bus") {
        "could not connect to the systemd control bus"
    } else {
        "service manager rejected the operation; check its log"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_context_is_preserved_without_raw_payloads_or_duplicate_reasons() {
        let error = Error::new(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "secret-payload",
        ))
        .context("Could not save registration.");
        assert_eq!(
            message(&error),
            "Could not save registration: permission denied."
        );
        let error = context(error, "Cleanup incomplete");
        assert_eq!(
            message(&error),
            "Cleanup incomplete: Could not save registration: permission denied."
        );
        assert_eq!(
            error.downcast_ref::<io::Error>().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(
            !message(&Error::new(io::Error::other("secret-payload"))).contains("secret-payload")
        );
    }

    #[test]
    fn service_output_is_allowlisted_not_echoed() {
        for (output, reason) in [
            (
                "secret: ERROR (spawn error)",
                "agent process could not start; check the service log",
            ),
            ("secret: permission denied", "permission denied"),
            ("secret: Connection refused", "control connection refused"),
            (
                "secret: NO_SUCH_PROCESS",
                "service process or group not found",
            ),
        ] {
            assert_eq!(control_reason(output), reason);
            assert!(!control_reason(output).contains("secret"));
        }
    }
}

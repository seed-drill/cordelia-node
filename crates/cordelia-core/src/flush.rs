//! Flushing a file, and the names in a folder, to the disk: one rule for
//! a memory file, a record of local history and the device's key file.

use std::path::Path;

/// Flush a file's contents to the disk. A volume that has no flush (some
/// network volumes and some removable ones) is written as it was before a
/// flush was asked for.
pub fn flush(file: &std::fs::File) -> std::io::Result<()> {
    match file.sync_all() {
        Err(e) if has_no_flush(&e) => Ok(()),
        done => done,
    }
}

/// Flush the names in the folder `dir` to the disk. A file is already in
/// place by then, so a caller that is told this failed has nothing more
/// to do.
pub fn flush_names(dir: &Path) -> std::io::Result<()> {
    std::fs::File::open(dir)?.sync_all()
}

/// Whether a flush failed because the volume has none, as against a flush
/// that was tried and failed (a full disk, a fault of the disk).
fn has_no_flush(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::{InvalidInput, Unsupported};
    // On a Mac a flush is a request of its own, which a volume without it
    // answers with one of two codes that have no kind of their own there:
    // ENOTSUP (45) and ENOTTY (25).
    let on_a_mac = cfg!(target_vendor = "apple") && matches!(e.raw_os_error(), Some(45 | 25));
    on_a_mac || matches!(e.kind(), InvalidInput | Unsupported)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A flush that fails because the volume has none is no failure, and
    /// one that was tried and failed is.
    #[test]
    fn test_a_volume_with_no_flush_is_told_from_a_flush_that_failed() {
        let failed = std::io::Error::from_raw_os_error;
        // EINVAL, and whatever the system calls unsupported: no flush
        // here.
        assert!(has_no_flush(&failed(22)));
        assert!(has_no_flush(&std::io::Error::from(
            std::io::ErrorKind::Unsupported
        )));
        if cfg!(target_os = "linux") {
            // ENOSYS and EOPNOTSUPP.
            assert!(has_no_flush(&failed(38)));
            assert!(has_no_flush(&failed(95)));
        }
        // EIO, ENOSPC and EACCES: a flush that failed.
        assert!(!has_no_flush(&failed(5)));
        assert!(!has_no_flush(&failed(28)));
        assert!(!has_no_flush(&failed(13)));
        // ENOTSUP and ENOTTY as a Mac numbers them.
        if cfg!(target_vendor = "apple") {
            assert!(has_no_flush(&failed(45)));
            assert!(has_no_flush(&failed(25)));
        }
    }
}

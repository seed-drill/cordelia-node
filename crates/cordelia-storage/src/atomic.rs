//! Writing a memory file so that a reader sees the old text or the new
//! one, whole (decision 2026-09-30-agent-memory-sync §4.5). The sync
//! adapter writes every file through this, and so does a restore from
//! local history.

use std::path::Path;

use cordelia_core::flush::{self, flush};

/// Write `text` to `dir/name` atomically: temporary file, then rename. The
/// rename replaces a symlink at `name` rather than writing through it.
/// Returns `false`, with nothing written under `name`, if `unchanged` says
/// that what is there is no longer what the caller saw.
///
/// The text is flushed to the disk before the file gets its name. A copy
/// of this device's version is written just before a file is replaced:
/// if the power went between the two, the copy must not be the one that
/// is empty. A flush takes long enough for an agent to write to the file
/// meanwhile, so `unchanged` is asked after it, as the last thing before
/// the rename. The name is flushed after the rename, as far as the volume
/// can: the record of a write is on the disk as soon as it is made, and a
/// name that was not would leave the old text under a record of the new.
///
/// `flushed` is run between the flush and that last look. Nothing is done
/// there but by a test, which does what an agent may do while a text is
/// flushed.
///
/// **The file keeps the mode of the one it replaces** (decision 2026-12-23
/// (forgetting), rule 5): one that a person closed to others stays closed.
/// One that is new here is its owner's alone, and so is the temporary file
/// until it takes its name.
///
/// The folder is never made here. A sync cycle makes it once, before any
/// file, where it was not there when it was listed and a file is to
/// arrive. A folder that is not there for a write has gone since: made
/// again by the write, it would hold only what is written from then on,
/// and the next cycle would read that as every other file deleted.
pub fn write_atomic(
    dir: &Path,
    name: &str,
    text: &str,
    flushed: &dyn Fn(),
    unchanged: &dyn Fn() -> bool,
) -> std::io::Result<bool> {
    let tmp = dir.join(temporary_name(name));
    // Made anew each time, so that it is never written through a link
    // that something has left under its name.
    let _ = std::fs::remove_file(&tmp);
    let mut made = std::fs::OpenOptions::new();
    made.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut made, 0o600);
    let written = made
        .open(&tmp)
        .and_then(|mut file| {
            std::io::Write::write_all(&mut file, text.as_bytes())?;
            #[cfg(unix)]
            if let Some(mode) = mode_of(&dir.join(name)) {
                file.set_permissions(mode)?;
            }
            flush(&file)
        })
        .and_then(|()| {
            flushed();
            match unchanged() {
                true => std::fs::rename(&tmp, dir.join(name)).map(|()| true),
                false => Ok(false),
            }
        });
    match written {
        Ok(true) => flush_names(dir),
        // Not left behind where it could not be written whole, or did not
        // take the file's place.
        _ => {
            let _ = std::fs::remove_file(&tmp);
        }
    }
    written
}

/// The mode of the file at `path`, where there is one: of who may read and
/// write it, and nothing else. A link has none of its own.
#[cfg(unix)]
fn mode_of(path: &Path) -> Option<std::fs::Permissions> {
    use std::os::unix::fs::PermissionsExt;
    let is = std::fs::symlink_metadata(path).ok()?;
    is.is_file()
        .then(|| PermissionsExt::from_mode(is.permissions().mode() & 0o777))
}

/// Flush the names in a folder to the disk. The file is already in place,
/// so where this cannot be done there is nothing more to do.
fn flush_names(dir: &Path) {
    if let Err(error) = flush::flush_names(dir) {
        tracing::debug!(folder = %dir.display(), %error, "could not flush a folder's names");
    }
}

/// The name of the temporary file that `name` is written through: hidden,
/// so that it is never read as a memory file, and short whatever the
/// length of `name`. A name may be as long as a file name can be, and a
/// temporary name made by adding to it would then be too long to create.
pub fn temporary_name(name: &str) -> String {
    let hash = cordelia_crypto::sha256(name.as_bytes());
    format!(".cordelia-tmp-{}", hex::encode(&hash[..8]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A write keeps the mode of the file it replaces, and makes a new one
    /// for its owner alone (decision 2026-12-23 (forgetting), rule 5).
    #[cfg(unix)]
    #[test]
    fn a_write_keeps_the_mode_of_the_file_it_replaces() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let write = |text: &str| {
            assert!(write_atomic(dir.path(), "notes.md", text, &|| {}, &|| true).unwrap());
            let is = std::fs::metadata(dir.path().join("notes.md")).unwrap();
            is.permissions().mode() & 0o777
        };
        assert_eq!(write("new"), 0o600);
        for mode in [0o600, 0o644, 0o640] {
            let set: std::fs::Permissions = PermissionsExt::from_mode(mode);
            std::fs::set_permissions(dir.path().join("notes.md"), set).unwrap();
            assert_eq!(write("again"), mode, "{mode:o}");
        }
        // A link is replaced by a file, which takes no mode from where the
        // link led.
        let outside = dir.path().join("outside");
        std::fs::write(&outside, "outside").unwrap();
        std::fs::remove_file(dir.path().join("notes.md")).unwrap();
        std::os::unix::fs::symlink(&outside, dir.path().join("notes.md")).unwrap();
        assert_eq!(write("over a link"), 0o600);
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "outside");
    }
}

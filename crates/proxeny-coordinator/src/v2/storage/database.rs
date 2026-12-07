use super::*;

#[derive(Clone, Copy)]
pub(in crate::v2) enum OpenMode {
    Create,
    Existing,
}

pub(in crate::v2) fn database(path: &Path, mode: OpenMode) -> Result<(File, Connection)> {
    let dir = path
        .parent()
        .ok_or(ServiceError::Inconsistent("Missing data directory"))?;
    if matches!(mode, OpenMode::Create) {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    let metadata = match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(proxeny_core::Rejection::new(404, "Unknown deployment").into());
        }
        result => result?,
    };
    if metadata.file_type().is_symlink() {
        return Err(ServiceError::Inconsistent("Symlink data directory"));
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    match path.symlink_metadata() {
        Ok(m) if !m.is_file() => {
            return Err(ServiceError::Inconsistent("Expected regular database file"));
        }
        Ok(_) => (),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && matches!(mode, OpenMode::Create) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(proxeny_core::Rejection::new(404, "Unknown deployment").into());
        }
        Err(e) => return Err(e.into()),
    }
    // Keep the ownership lock on a separate inode. A flock on the database itself
    // conflicts with SQLite's byte-range locks on macOS.
    let lock_path = path.with_extension("db.lock");
    if lock_path.symlink_metadata().is_ok_and(|m| !m.is_file()) {
        return Err(ServiceError::Inconsistent(
            "Expected regular ownership lock file",
        ));
    }
    let owner = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(lock_path)?;
    owner
        .try_lock()
        .map_err(|_| ServiceError::Inconsistent("Database already owned or unavailable"))?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(matches!(mode, OpenMode::Create))
        .mode(0o600)
        .open(path)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    drop(file);
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; PRAGMA secure_delete=ON;")?;
    let journal: String = db.pragma_query_value(None, "journal_mode", |r| r.get(0))?;
    if journal != "wal" {
        return Err(ServiceError::Inconsistent("WAL unavailable for deployment"));
    }
    Ok((owner, db))
}

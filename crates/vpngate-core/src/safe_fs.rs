//! Filesystem operations for application-owned cache and profile files.
//!
//! Unix uses directory file descriptors so a symlink in any parent component cannot redirect
//! a write or ownership change. Windows does not expose an equivalent stable dirfd API in
//! `std`; its fallback rejects existing reparse points before each operation and uses
//! `FILE_FLAG_OPEN_REPARSE_POINT` for file opens. Windows parent-directory replacement races and
//! runtime behavior still require target-specific validation.

use std::io;
use std::path::Path;

#[cfg(unix)]
mod imp {
    use std::ffi::{CString, OsStr};
    use std::fs::File;
    use std::io::{self, Write};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::{FromRawFd, RawFd};
    use std::path::{Component, Path, PathBuf};

    const DIR_FLAGS: i32 = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

    struct DirFd(RawFd);

    impl DirFd {
        fn open_path(path: &Path) -> io::Result<Self> {
            let name = c_string(path.as_os_str())?;
            // SAFETY: `name` is NUL-terminated and the flags are valid for `openat`.
            let fd = unsafe { libc::openat(libc::AT_FDCWD, name.as_ptr(), DIR_FLAGS) };
            if fd < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(Self(fd))
            }
        }

        fn open_child(&self, name: &OsStr, create: bool) -> io::Result<Self> {
            let name = c_string(name)?;
            // SAFETY: the parent fd remains open for this call and `name` is NUL-terminated.
            let fd = unsafe { libc::openat(self.0, name.as_ptr(), DIR_FLAGS) };
            if fd >= 0 {
                return Ok(Self(fd));
            }
            let error = io::Error::last_os_error();
            if !create || error.kind() != io::ErrorKind::NotFound {
                return Err(error);
            }
            // SAFETY: the parent fd and name remain valid; creation is relative to that fd.
            if unsafe { libc::mkdirat(self.0, name.as_ptr(), 0o700) } != 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::AlreadyExists {
                    return Err(error);
                }
                // Another process won the creation race. Re-open through O_NOFOLLOW below;
                // if it installed a symlink instead, the open will fail closed.
            }
            // SAFETY: same as above; the directory exists at this fd-relative path.
            let fd = unsafe { libc::openat(self.0, name.as_ptr(), DIR_FLAGS) };
            if fd < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(Self(fd))
            }
        }
    }

    impl Drop for DirFd {
        fn drop(&mut self) {
            // SAFETY: this object uniquely owns the descriptor returned by openat.
            unsafe {
                libc::close(self.0);
            }
        }
    }

    fn c_string(value: &OsStr) -> io::Result<CString> {
        CString::new(value.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))
    }

    fn split_file(path: &Path) -> io::Result<(PathBuf, &std::ffi::OsStr)> {
        let name = path.file_name().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a file path, not a directory",
            )
        })?;
        Ok((
            path.parent().unwrap_or_else(|| Path::new("")).to_path_buf(),
            name,
        ))
    }

    fn open_dir(path: &Path, create: bool) -> io::Result<DirFd> {
        let mut current = DirFd::open_path(if path.is_absolute() {
            Path::new("/")
        } else {
            Path::new(".")
        })?;
        for component in path.components() {
            current = match component {
                Component::Prefix(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "unsupported path prefix",
                    ));
                }
                Component::RootDir => DirFd::open_path(Path::new("/"))?,
                Component::CurDir => current,
                Component::ParentDir => current.open_child(OsStr::new(".."), false)?,
                Component::Normal(name) => current.open_child(name, create)?,
            };
        }
        Ok(current)
    }

    pub fn ensure_dir(path: &Path) -> io::Result<()> {
        open_dir(path, true).map(|_| ())
    }

    pub fn write_file(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
        let (parent, name) = split_file(path)?;
        let parent = open_dir(&parent, true)?;
        let name = c_string(name)?;
        let flags =
            libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: the parent fd and name are valid; O_NOFOLLOW rejects a final symlink.
        let fd = unsafe { libc::openat(parent.0, name.as_ptr(), flags, mode as libc::c_uint) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a newly opened, owned file descriptor.
        let mut file = unsafe { File::from_raw_fd(fd) };
        file.write_all(data)?;
        file.flush()?;
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        Ok(())
    }

    pub fn read_file(path: &Path) -> io::Result<Vec<u8>> {
        let (parent, name) = split_file(path)?;
        let parent = open_dir(&parent, false)?;
        let name = c_string(name)?;
        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: the parent fd and name are valid; O_NOFOLLOW rejects a final symlink.
        let fd = unsafe { libc::openat(parent.0, name.as_ptr(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a newly opened, owned file descriptor.
        let mut file = unsafe { File::from_raw_fd(fd) };
        let mut data = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut data)?;
        Ok(data)
    }

    pub fn open_file(path: &Path, mode: u32) -> io::Result<File> {
        let (parent, name) = split_file(path)?;
        let parent = open_dir(&parent, true)?;
        let name = c_string(name)?;
        let flags = libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: the parent fd and name are valid; O_NOFOLLOW rejects a final symlink.
        let fd = unsafe { libc::openat(parent.0, name.as_ptr(), flags, mode as libc::c_uint) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a newly opened, owned file descriptor.
        let file = unsafe { File::from_raw_fd(fd) };
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        Ok(file)
    }

    pub fn append_file(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
        let (parent, name) = split_file(path)?;
        let parent = open_dir(&parent, true)?;
        let name = c_string(name)?;
        let flags =
            libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: the parent fd and name are valid; O_NOFOLLOW rejects a final symlink.
        let fd = unsafe { libc::openat(parent.0, name.as_ptr(), flags, mode as libc::c_uint) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a newly opened, owned file descriptor.
        let mut file = unsafe { File::from_raw_fd(fd) };
        file.write_all(data)?;
        file.flush()?;
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        Ok(())
    }

    pub fn create_new_file(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
        let (parent, name) = split_file(path)?;
        let parent = open_dir(&parent, true)?;
        let name = c_string(name)?;
        let flags =
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: the parent fd and name are valid; O_EXCL|O_NOFOLLOW rejects existing links.
        let fd = unsafe { libc::openat(parent.0, name.as_ptr(), flags, mode as libc::c_uint) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a newly opened, owned file descriptor.
        let mut file = unsafe { File::from_raw_fd(fd) };
        file.write_all(data)?;
        file.sync_all()
    }

    pub fn rename(old: &Path, new: &Path) -> io::Result<()> {
        let (old_parent, old_name) = split_file(old)?;
        let (new_parent, new_name) = split_file(new)?;
        let old_parent = open_dir(&old_parent, false)?;
        let new_parent = open_dir(&new_parent, true)?;
        let old_name = c_string(old_name)?;
        let new_name = c_string(new_name)?;
        // SAFETY: both parent fds and both names remain valid for the duration of the call.
        if unsafe {
            libc::renameat(
                old_parent.0,
                old_name.as_ptr(),
                new_parent.0,
                new_name.as_ptr(),
            )
        } == 0
        {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn chown(path: &Path, uid: libc::uid_t, gid: libc::gid_t) {
        // A directory is changed through its own handle. For a file, use its safe parent and
        // ask fchownat not to dereference the final component.
        if let Ok(directory) = open_dir(path, false) {
            // SAFETY: `directory` owns a valid directory descriptor.
            unsafe {
                libc::fchown(directory.0, uid, gid);
            }
            return;
        }
        let Ok((parent, name)) = split_file(path) else {
            return;
        };
        let Ok(parent) = open_dir(&parent, false) else {
            return;
        };
        let Ok(name) = c_string(name) else {
            return;
        };
        // SAFETY: the parent fd and name are valid; AT_SYMLINK_NOFOLLOW protects the final link.
        unsafe {
            libc::fchownat(parent.0, name.as_ptr(), uid, gid, libc::AT_SYMLINK_NOFOLLOW);
        }
    }
}

#[cfg(windows)]
mod imp {
    use std::fs::{self, OpenOptions};
    use std::io::{self, Write};
    use std::os::windows::fs::MetadataExt;
    use std::path::Path;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

    fn reject_reparse_points(path: &Path) -> io::Result<()> {
        let mut ancestors: Vec<_> = path.ancestors().collect();
        ancestors.reverse();
        for ancestor in ancestors {
            if ancestor.as_os_str().is_empty() {
                continue;
            }
            match fs::symlink_metadata(ancestor) {
                Ok(metadata)
                    if metadata.file_type().is_symlink()
                        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 =>
                {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "refusing to write through a symbolic link or reparse point",
                    ));
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    pub fn ensure_dir(path: &Path) -> io::Result<()> {
        reject_reparse_points(path)?;
        fs::create_dir_all(path)?;
        reject_reparse_points(path)
    }

    pub fn write_file(path: &Path, data: &[u8], _mode: u32) -> io::Result<()> {
        reject_reparse_points(path)?;
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
        }
        let mut file = options.open(path)?;
        file.write_all(data)?;
        file.flush()
    }

    pub fn read_file(path: &Path) -> io::Result<Vec<u8>> {
        reject_reparse_points(path)?;
        let mut options = OpenOptions::new();
        options.read(true);
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
        }
        let mut file = options.open(path)?;
        let mut data = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut data)?;
        Ok(data)
    }

    pub fn open_file(path: &Path, _mode: u32) -> io::Result<fs::File> {
        reject_reparse_points(path)?;
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
        }
        options.open(path)
    }

    pub fn append_file(path: &Path, data: &[u8], _mode: u32) -> io::Result<()> {
        reject_reparse_points(path)?;
        let mut options = OpenOptions::new();
        options.write(true).create(true).append(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
        }
        let mut file = options.open(path)?;
        file.write_all(data)?;
        file.flush()
    }

    pub fn create_new_file(path: &Path, data: &[u8], _mode: u32) -> io::Result<()> {
        reject_reparse_points(path)?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
        }
        let mut file = options.open(path)?;
        file.write_all(data)?;
        file.sync_all()
    }

    pub fn rename(old: &Path, new: &Path) -> io::Result<()> {
        reject_reparse_points(old)?;
        reject_reparse_points(new)?;
        fs::rename(old, new)
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    use std::fs::{self, OpenOptions};
    use std::io::{self, Write};
    use std::path::Path;

    pub fn ensure_dir(path: &Path) -> io::Result<()> {
        fs::create_dir_all(path)
    }

    pub fn write_file(path: &Path, data: &[u8], _mode: u32) -> io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        let mut file = options.open(path)?;
        file.write_all(data)?;
        file.flush()
    }

    pub fn read_file(path: &Path) -> io::Result<Vec<u8>> {
        let mut options = OpenOptions::new();
        options.read(true);
        let mut file = options.open(path)?;
        let mut data = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut data)?;
        Ok(data)
    }

    pub fn open_file(path: &Path, _mode: u32) -> io::Result<fs::File> {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        options.open(path)
    }

    pub fn append_file(path: &Path, data: &[u8], _mode: u32) -> io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create(true).append(true);
        let mut file = options.open(path)?;
        file.write_all(data)?;
        file.flush()
    }

    pub fn create_new_file(path: &Path, data: &[u8], _mode: u32) -> io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        let mut file = options.open(path)?;
        file.write_all(data)?;
        file.sync_all()
    }

    pub fn rename(old: &Path, new: &Path) -> io::Result<()> {
        fs::rename(old, new)
    }
}

pub fn ensure_dir(path: &Path) -> io::Result<()> {
    imp::ensure_dir(path)
}

pub fn write_file(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    imp::write_file(path, data, mode)
}

pub fn read_file(path: &Path) -> io::Result<Vec<u8>> {
    imp::read_file(path)
}

pub fn open_file(path: &Path, mode: u32) -> io::Result<std::fs::File> {
    imp::open_file(path, mode)
}

pub fn append_file(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    imp::append_file(path, data, mode)
}

pub fn create_new_file(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    imp::create_new_file(path, data, mode)
}

pub fn rename(old: &Path, new: &Path) -> io::Result<()> {
    imp::rename(old, new)
}

#[cfg(unix)]
pub fn chown(path: &Path, uid: u32, gid: u32) {
    imp::chown(path, uid, gid)
}

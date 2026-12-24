// SPDX-License-Identifier: Apache-2.0

//! In-process SFTP v3 server confined to the sandbox `workdir`, matching
//! upstream `openshell-sandbox/src/sftp.rs` so `openshell sandbox upload` /
//! `download` / `sftp` never depend on a host `sftp-server` binary.

use std::collections::HashMap;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Status, StatusCode, Version,
};
use tokio::fs::{self, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

const MAX_HANDLES: usize = 256;
const MAX_PACKET_SIZE: u32 = 256 * 1024;
const MAX_READ_SIZE: usize = MAX_PACKET_SIZE as usize;
const MAX_DIR_ENTRIES: usize = 128;

struct DirHandle {
    entries: Vec<File>,
    offset: usize,
}

struct WorkdirSftpHandler {
    root: PathBuf,
    next_id: u64,
    files: HashMap<String, fs::File>,
    dirs: HashMap<String, DirHandle>,
}

impl WorkdirSftpHandler {
    fn new(root: PathBuf) -> Self {
        let root = root.canonicalize().unwrap_or(root);
        Self {
            root,
            next_id: 1,
            files: HashMap::new(),
            dirs: HashMap::new(),
        }
    }

    fn alloc_handle(&mut self) -> Result<String, StatusCode> {
        if self.files.len() + self.dirs.len() >= MAX_HANDLES {
            return Err(StatusCode::Failure);
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        Ok(id.to_string())
    }

    /// Resolve a client path strictly inside `self.root`, rejecting `..` and
    /// any symlink whose target escapes `self.root`.
    fn resolve(&self, raw: &str, allow_missing_leaf: bool) -> Result<PathBuf, StatusCode> {
        let supplied = Path::new(raw);
        let stripped = if supplied.is_absolute() && supplied.starts_with(&self.root) {
            supplied
                .strip_prefix(&self.root)
                .map_err(|_| StatusCode::PermissionDenied)?
        } else {
            supplied
        };

        let mut rel = PathBuf::new();
        for comp in stripped.components() {
            match comp {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(seg) => rel.push(seg),
                Component::ParentDir | Component::Prefix(_) => {
                    return Err(StatusCode::PermissionDenied);
                }
            }
        }

        let candidate = if rel.as_os_str().is_empty() {
            self.root.clone()
        } else {
            self.root.join(&rel)
        };

        if let Ok(canon) = candidate.canonicalize() {
            if !canon.starts_with(&self.root) {
                return Err(StatusCode::PermissionDenied);
            }
            return Ok(canon);
        }

        if !allow_missing_leaf {
            return Err(StatusCode::NoSuchFile);
        }

        let parent = candidate.parent().ok_or(StatusCode::PermissionDenied)?;
        let leaf = candidate.file_name().ok_or(StatusCode::PermissionDenied)?;
        let canon_parent = parent.canonicalize().map_err(|e| map_io_err(&e))?;
        if !canon_parent.starts_with(&self.root) {
            return Err(StatusCode::PermissionDenied);
        }
        Ok(canon_parent.join(leaf))
    }

    fn virtual_path(&self, resolved: &Path) -> String {
        match resolved.strip_prefix(&self.root) {
            Ok(rel) if rel.as_os_str().is_empty() => "/".to_string(),
            Ok(rel) => format!("/{}", rel.to_string_lossy()),
            Err(_) => "/".to_string(),
        }
    }
}

fn map_io_err(err: &io::Error) -> StatusCode {
    match err.kind() {
        io::ErrorKind::NotFound => StatusCode::NoSuchFile,
        io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
        _ => StatusCode::Failure,
    }
}

fn ok_status(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: String::new(),
        language_tag: String::new(),
    }
}

fn metadata_to_attrs(meta: &std::fs::Metadata) -> FileAttributes {
    FileAttributes {
        size: Some(meta.len()),
        uid: Some(meta.uid()),
        user: None,
        gid: Some(meta.gid()),
        group: None,
        permissions: Some(meta.mode()),
        atime: Some(meta.atime() as u32),
        mtime: Some(meta.mtime() as u32),
    }
}

impl russh_sftp::server::Handler for WorkdirSftpHandler {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        Ok(Version {
            version: version.min(3),
            extensions: HashMap::new(),
        })
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let create = pflags.contains(OpenFlags::CREATE);
        let path = self.resolve(&filename, create)?;
        let mut opts = OpenOptions::new();
        opts.read(pflags.contains(OpenFlags::READ))
            .write(pflags.contains(OpenFlags::WRITE))
            .append(pflags.contains(OpenFlags::APPEND))
            .truncate(pflags.contains(OpenFlags::TRUNCATE))
            .create(create)
            .create_new(create && pflags.contains(OpenFlags::EXCLUDE));
        if let Some(mode) = attrs.permissions {
            opts.mode(mode & 0o777);
        }
        let file = opts.open(&path).await.map_err(|e| map_io_err(&e))?;
        let handle = self.alloc_handle()?;
        self.files.insert(handle.clone(), file);
        Ok(Handle { id, handle })
    }

    async fn close(&mut self, id: u32, handle: String) -> Result<Status, Self::Error> {
        self.files.remove(&handle);
        self.dirs.remove(&handle);
        Ok(ok_status(id))
    }

    async fn read(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let file = self.files.get_mut(&handle).ok_or(StatusCode::Failure)?;
        file.seek(io::SeekFrom::Start(offset))
            .await
            .map_err(|e| map_io_err(&e))?;
        let to_read = (len as usize).min(MAX_READ_SIZE);
        let mut buf = vec![0u8; to_read];
        let n = file.read(&mut buf).await.map_err(|e| map_io_err(&e))?;
        if n == 0 {
            return Err(StatusCode::Eof);
        }
        buf.truncate(n);
        Ok(Data { id, data: buf })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let file = self.files.get_mut(&handle).ok_or(StatusCode::Failure)?;
        file.seek(io::SeekFrom::Start(offset))
            .await
            .map_err(|e| map_io_err(&e))?;
        file.write_all(&data).await.map_err(|e| map_io_err(&e))?;
        Ok(ok_status(id))
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let resolved = self.resolve(&path, false)?;
        let meta = fs::symlink_metadata(&resolved)
            .await
            .map_err(|e| map_io_err(&e))?;
        Ok(Attrs {
            id,
            attrs: metadata_to_attrs(&meta),
        })
    }

    async fn fstat(&mut self, id: u32, handle: String) -> Result<Attrs, Self::Error> {
        let file = self.files.get(&handle).ok_or(StatusCode::Failure)?;
        let meta = file.metadata().await.map_err(|e| map_io_err(&e))?;
        Ok(Attrs {
            id,
            attrs: metadata_to_attrs(&meta),
        })
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let resolved = self.resolve(&path, false)?;
        let meta = fs::metadata(&resolved).await.map_err(|e| map_io_err(&e))?;
        Ok(Attrs {
            id,
            attrs: metadata_to_attrs(&meta),
        })
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let resolved = self.resolve(&path, false)?;
        if let Some(size) = attrs.size {
            let file = OpenOptions::new()
                .write(true)
                .open(&resolved)
                .await
                .map_err(|e| map_io_err(&e))?;
            file.set_len(size).await.map_err(|e| map_io_err(&e))?;
        }
        if let Some(mode) = attrs.permissions {
            fs::set_permissions(&resolved, std::fs::Permissions::from_mode(mode & 0o777))
                .await
                .map_err(|e| map_io_err(&e))?;
        }
        Ok(ok_status(id))
    }

    async fn fsetstat(
        &mut self,
        id: u32,
        handle: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let file = self.files.get(&handle).ok_or(StatusCode::Failure)?;
        if let Some(size) = attrs.size {
            file.set_len(size).await.map_err(|e| map_io_err(&e))?;
        }
        if let Some(mode) = attrs.permissions {
            file.set_permissions(std::fs::Permissions::from_mode(mode & 0o777))
                .await
                .map_err(|e| map_io_err(&e))?;
        }
        Ok(ok_status(id))
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        let resolved = self.resolve(&path, false)?;
        let mut rd = fs::read_dir(&resolved).await.map_err(|e| map_io_err(&e))?;
        let mut entries = Vec::new();
        while let Some(entry) = rd.next_entry().await.map_err(|e| map_io_err(&e))? {
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Ok(meta) = entry.metadata().await {
                entries.push(File::new(name, metadata_to_attrs(&meta)));
            }
        }
        let handle = self.alloc_handle()?;
        self.dirs
            .insert(handle.clone(), DirHandle { entries, offset: 0 });
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, handle: String) -> Result<Name, Self::Error> {
        let dir = self.dirs.get_mut(&handle).ok_or(StatusCode::Failure)?;
        if dir.offset >= dir.entries.len() {
            return Err(StatusCode::Eof);
        }
        let end = (dir.offset + MAX_DIR_ENTRIES).min(dir.entries.len());
        let batch = dir.entries[dir.offset..end].to_vec();
        dir.offset = end;
        Ok(Name { id, files: batch })
    }

    async fn remove(&mut self, id: u32, filename: String) -> Result<Status, Self::Error> {
        let resolved = self.resolve(&filename, false)?;
        fs::remove_file(&resolved)
            .await
            .map_err(|e| map_io_err(&e))?;
        Ok(ok_status(id))
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let resolved = self.resolve(&path, true)?;
        fs::create_dir(&resolved)
            .await
            .map_err(|e| map_io_err(&e))?;
        if let Some(mode) = attrs.permissions {
            let _ =
                fs::set_permissions(&resolved, std::fs::Permissions::from_mode(mode & 0o777)).await;
        }
        Ok(ok_status(id))
    }

    async fn rmdir(&mut self, id: u32, path: String) -> Result<Status, Self::Error> {
        let resolved = self.resolve(&path, false)?;
        if resolved == self.root {
            return Err(StatusCode::PermissionDenied);
        }
        fs::remove_dir(&resolved)
            .await
            .map_err(|e| map_io_err(&e))?;
        Ok(ok_status(id))
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        let resolved = self.resolve(&path, true)?;
        let virtual_name = self.virtual_path(&resolved);
        Ok(Name {
            id,
            files: vec![File::dummy(virtual_name)],
        })
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: String,
        newpath: String,
    ) -> Result<Status, Self::Error> {
        let old = self.resolve(&oldpath, false)?;
        let new = self.resolve(&newpath, true)?;
        if fs::try_exists(&new).await.unwrap_or(false) {
            return Err(StatusCode::Failure);
        }
        fs::rename(&old, &new).await.map_err(|e| map_io_err(&e))?;
        Ok(ok_status(id))
    }
}

/// Run the in-process SFTP v3 server confined to `workdir` over `stream`.
pub async fn serve<S>(stream: S, workdir: PathBuf)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let handler = WorkdirSftpHandler::new(workdir);
    russh_sftp::server::run_with_config(
        stream,
        handler,
        russh_sftp::server::Config {
            max_client_packet_len: MAX_PACKET_SIZE,
        },
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh_sftp::client::SftpSession;

    async fn test_client(root: &Path) -> SftpSession {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let root_owned = root.to_path_buf();
        tokio::spawn(async move {
            serve(server_io, root_owned).await;
        });
        SftpSession::new(client_io).await.unwrap()
    }

    #[tokio::test]
    async fn round_trips_files_and_rejects_escapes() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("workdir");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(parent.path().join("secret.txt"), b"outside").unwrap();
        std::os::unix::fs::symlink("../secret.txt", root.join("escape")).unwrap();

        let client = test_client(&root).await;
        let mut f = client.create("hello.txt").await.unwrap();
        f.write_all(b"hello sftp").await.unwrap();
        drop(f);

        let data = client.read("hello.txt").await.unwrap();
        assert_eq!(data, b"hello sftp");

        assert!(client.metadata("../secret.txt").await.is_err());
        assert!(client.open("escape").await.is_err());
    }
}

//! 用户级 YYDB 存储：CSR 库与 DNS API 密钥共用一个 `.yydb` 文件。
//!
//! 数据库固定在用户主目录下：`~/.open-ssl/open-ssl.yydb`。`OPEN_SSL_DATA_DIR`
//! 可以覆盖目录，测试与多实例开发用它隔离数据，不会影响默认位置。
//!
//! 记录全部是带前缀的原始 KV 行，由上层模块定义 JSON 形状：
//!
//! ```text
//! csr/<id>          一份 CSR（含请求与私钥 PEM）
//! apikey/<provider> provider API token
//! ```
//!
//! 原始行不经过 VOS schema，因此 `put` 只做字节落盘；上层读取时自行校验
//! schema 字段与摘要。Unix 上目录按 `0700`、数据库文件按 `0600` 收紧权限。

use std::{
    fmt, fs,
    path::{Path, PathBuf},
};

use database_execution::engine::{Connection, OpenFlags};

use crate::errors::{Error, ErrorKind, Result};

/// 数据目录名，位于用户主目录下。
const DATA_DIR: &str = ".open-ssl";
/// 默认数据库文件名。
const DB_FILE: &str = "open-ssl.yydb";
/// 覆盖数据目录的环境变量，仅用于测试或多实例隔离。
pub const DATA_DIR_ENV: &str = "OPEN_SSL_DATA_DIR";
/// 单次前缀扫描的上限，防止异常数据把列表接口拖垮。
const SCAN_LIMIT: usize = 10_000;

/// 一个已打开的 YYDB 文件库。
pub struct Store {
    connection: Connection,
    path: PathBuf,
}

impl fmt::Debug for Store {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Store").field("path", &self.path).finish_non_exhaustive()
    }
}

impl Store {
    /// 打开默认位置的数据库：`~/.open-ssl/open-ssl.yydb`。
    pub fn open_default() -> Result<Self> {
        Self::open(&default_db_path()?)
    }

    /// 打开（或创建）指定文件；父目录会一并创建并收紧权限。
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|error| Error::new(ErrorKind::Io { detail: format!("无法创建数据目录 `{}`：{error}", parent.display()) }))?;
            restrict_directory(parent);
        }
        let connection = Connection::open_with_flags(&path, OpenFlags::wal())
            .map_err(|error| Error::new(ErrorKind::Io { detail: format!("无法打开 YYDB 数据库 `{}`：{error}", path.display()) }))?;
        restrict_file(&path);
        Ok(Self { connection, path })
    }

    /// 当前数据库文件位置。
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 读取一个原始记录。
    pub fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        self.connection.get(key).map_err(|error| Error::new(ErrorKind::Io { detail: format!("读取 YYDB 记录 `{key}` 失败：{error}") }))
    }

    /// 写入或替换一个原始记录。
    pub fn put(&self, key: &str, bytes: &[u8]) -> Result<()> {
        self.connection
            .put(key, bytes)
            .map_err(|error| Error::new(ErrorKind::Io { detail: format!("写入 YYDB 记录 `{key}` 失败：{error}") }))
    }

    /// 删除一个原始记录；不存在视为成功。
    pub fn delete(&self, key: &str) -> Result<()> {
        self.connection
            .write_batch(&[(key.to_owned(), None)])
            .map_err(|error| Error::new(ErrorKind::Io { detail: format!("删除 YYDB 记录 `{key}` 失败：{error}") }))
    }

    /// 按前缀顺序读取记录；单个前缀最多返回 [`SCAN_LIMIT`] 条。
    pub fn scan(&self, prefix: &str) -> Result<Vec<(String, Vec<u8>)>> {
        self.connection
            .scan_prefix(prefix, None, SCAN_LIMIT)
            .map_err(|error| Error::new(ErrorKind::Io { detail: format!("扫描 YYDB 前缀 `{prefix}` 失败：{error}") }))
    }
}

/// 用户级数据目录：`~/.open-ssl`，可由 [`DATA_DIR_ENV`] 覆盖。
pub fn data_dir() -> Result<PathBuf> {
    if let Some(override_dir) = std::env::var_os(DATA_DIR_ENV) {
        let path = PathBuf::from(override_dir);
        if path.as_os_str().is_empty() {
            return Err(Error::new(ErrorKind::InvalidArgument { detail: format!("`{DATA_DIR_ENV}` 不能为空") }));
        }
        return Ok(path);
    }
    let home = home_dir()
        .ok_or_else(|| Error::new(ErrorKind::Io { detail: "无法确定用户主目录，无法定位 `~/.open-ssl`".to_owned() }))?;
    Ok(home.join(DATA_DIR))
}

/// 默认数据库文件位置。
pub fn default_db_path() -> Result<PathBuf> {
    Ok(data_dir()?.join(DB_FILE))
}

fn home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    const KEYS: &[&str] = &["USERPROFILE", "HOME"];
    #[cfg(not(windows))]
    const KEYS: &[&str] = &["HOME", "USERPROFILE"];
    for key in KEYS {
        if let Some(value) = std::env::var_os(key) {
            let path = PathBuf::from(value);
            if !path.as_os_str().is_empty() {
                return Some(path);
            }
        }
    }
    None
}

fn restrict_directory(directory: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(directory, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    let _ = directory;
}

fn restrict_file(file: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if file.exists() {
            let _ = fs::set_permissions(file, fs::Permissions::from_mode(0o600));
        }
    }
    #[cfg(not(unix))]
    let _ = file;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store(name: &str) -> (Store, PathBuf) {
        let root = std::env::temp_dir().join(format!("open-ssl-store-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let path = root.join("open-ssl.yydb");
        (Store::open(&path).expect("open store"), root)
    }

    #[test]
    fn raw_records_round_trip_and_scan_by_prefix() {
        let (store, root) = temp_store("round-trip");
        store.put("csr/a", b"first").expect("put");
        store.put("csr/b", b"second").expect("put");
        store.put("apikey/cloudflare", b"token").expect("put");
        assert_eq!(store.get("csr/a").expect("get"), Some(b"first".to_vec()));
        let csrs = store.scan("csr/").expect("scan");
        assert_eq!(csrs.len(), 2);
        assert_eq!(csrs[0].0, "csr/a");
        store.delete("csr/a").expect("delete");
        assert_eq!(store.get("csr/a").expect("get after delete"), None);
        let _ = fs::remove_dir_all(root);
    }
}

//! 项目级 DNS 凭证：每个项目只读自己的一个文件。
//!
//! 唯一接受的来源是 `<projectRoot>/.secrets/open-ssl.json`，项目根始终由调用方显式给出。
//! 这里不做环境变量查找、不向父目录遍历、不读取共享或用户级秘密文件：没有秘密文件的项目
//! 直接失败，而不是悄悄借用另一个项目的 token。
//!
//! 文档形状是 `/v0` 合同：
//!
//! ```json
//! { "schema": "open-ssl/secrets/v0", "dns": { "cloudflare": { "apiToken": "..." } } }
//! ```
//!
//! token 不会出现在错误、调试输出或审计记录里。

use std::{
    collections::BTreeMap,
    fmt, fs,
    io::Write,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{
    errors::{Error, ErrorKind, Result},
    store::Store,
};

/// 拒绝把自己渲染出来的凭证值。
#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    /// 包装一个原始凭证值。
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// 取出原始值，只供拼装那一个请求头的代码使用。
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Secret(<redacted>)")
    }
}

/// 项目秘密所在的目录，相对项目根。
const SECRETS_DIR: &str = ".secrets";
/// 本 crate 唯一读取的秘密文件名。
const SECRETS_FILE: &str = "open-ssl.json";
/// 项目私有状态目录，与输入凭证并列但分开。
const STATE_DIR: &str = "open-ssl";
/// 本 crate 唯一接受的秘密 schema。
pub const SECRETS_SCHEMA: &str = "open-ssl/secrets/v0";
/// 用户级 API key 在 YYDB 里的键前缀。
const API_KEY_PREFIX: &str = "apikey/";
/// 用户级 API key 文档 schema。
pub const API_KEY_SCHEMA: &str = "open-ssl/apikey/v0";

/// 已规范化的项目根：所有秘密路径都由它派生。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectRoot {
    path: PathBuf,
}

impl ProjectRoot {
    /// 把已存在的目录规范化为项目根。
    ///
    /// 路径不存在或无法解析属于 [`ErrorCode::Io`]，因为这是本进程无法使用的地址。
    /// 路径存在但不是目录属于 [`ErrorCode::InvalidArgument`]，因为参数形状不符合要求。
    pub fn new(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let canonical = fs::canonicalize(path)
            .map_err(|error| Error::new(ErrorKind::Io { detail: format!("项目根目录 `{}` 无法解析：{error}", path.display()) }))?;
        if !canonical.is_dir() {
            return Err(Error::new(ErrorKind::InvalidArgument { detail: format!("项目根路径 `{}` 不是目录", canonical.display()) }));
        }
        Ok(Self { path: display_canonical(canonical) })
    }

    /// 精确使用当前工作目录作为项目根。
    ///
    /// 不向上搜索，因此在子目录中启动的进程把该子目录当成自己的项目。
    pub fn from_current_dir() -> Result<Self> {
        let directory =
            std::env::current_dir().map_err(|error| Error::new(ErrorKind::Io { detail: format!("当前工作目录不可用：{error}") }))?;
        Self::new(directory)
    }

    /// 该项目根指向的规范化目录。
    pub fn as_path(&self) -> &Path {
        &self.path
    }

    /// 该项目固定的秘密文件：`<root>/.secrets/open-ssl.json`。
    pub fn secrets_file(&self) -> PathBuf {
        self.path.join(SECRETS_DIR).join(SECRETS_FILE)
    }

    /// 该项目私有状态目录：`<root>/.secrets/open-ssl`。
    pub fn state_dir(&self) -> PathBuf {
        self.path.join(SECRETS_DIR).join(STATE_DIR)
    }
}

/// 一个项目已通过校验的 DNS 凭证。
///
/// 调试输出只报告 provider id，token 始终脱敏。
#[derive(Clone, Default)]
pub struct ProjectSecrets {
    dns: BTreeMap<String, Secret>,
}

impl fmt::Debug for ProjectSecrets {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("ProjectSecrets").field("dns_providers", &self.dns.keys().collect::<Vec<_>>()).finish()
    }
}

impl ProjectSecrets {
    /// 读取并校验 `<root>/.secrets/open-ssl.json`。
    ///
    /// 三类失败给出可区分的错误码：
    ///
    /// - [`ErrorCode::InvalidArgument`]：文件不存在，因为调用方指向的项目没有携带凭证，
    ///   这里没有回退来源。
    /// - [`ErrorCode::Io`]：文件存在但读取失败。
    /// - [`ErrorCode::Protocol`]：内容不是 JSON、schema 不是 [`SECRETS_SCHEMA`]，或已知字段
    ///   类型不对、值为空。
    ///
    /// 读取前先解析 `.secrets` 的真实位置：如果它是指向项目根之外的链接或 junction，
    /// 加载以 [`ErrorCode::Denied`] 失败。
    pub fn load(root: &ProjectRoot) -> Result<Self> {
        let document = read_document(root)?.ok_or_else(|| {
            let file = root.secrets_file();
            Error::new(ErrorKind::InvalidArgument { detail: format!("项目秘密文件 `{}` 不存在", file.display()) })
        })?;
        let object = document.as_object().expect("read_document validates the object shape");
        let dns = match object.get("dns") {
            None | Some(Value::Null) => BTreeMap::new(),
            Some(value) => parse_dns(value, &root.secrets_file())?,
        };
        Ok(Self { dns })
    }

    /// 某个 provider id 配置的 DNS API token。
    ///
    /// 返回 [`ErrorCode::InvalidArgument`] 表示调用方要求了项目没有配置的 provider。
    /// provider id 是调用方输入，永远不会被拼进路径。
    pub fn dns_token(&self, provider_id: &str) -> Result<Secret> {
        self.dns
            .get(provider_id)
            .cloned()
            .ok_or_else(|| Error::new(ErrorKind::InvalidArgument { detail: format!("项目秘密文件没有 `dns.{provider_id}.apiToken`") }))
    }
}

/// 一个已配置 provider 的公开摘要：只有掩码，没有 token 正文。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiKeySummary {
    /// provider id，例如 `cloudflare`。
    pub provider: String,
    /// 该 provider 是否已配置。
    pub configured: bool,
    /// 脱敏预览，例如 `****abcd`；短 token 一律显示为 `********`。
    pub token_preview: String,
    /// token 长度，仅用于判断是否为同一值，不泄露内容。
    pub token_length: usize,
}

/// 列出项目秘密文件里的 DNS provider token 摘要。
///
/// 文件不存在时返回空清单；文件存在但不合 `/v0` 合同时明确失败。
pub fn api_keys(root: &ProjectRoot) -> Result<Vec<ApiKeySummary>> {
    let Some(document) = read_document(root)?
    else {
        return Ok(Vec::new());
    };
    let object = document.as_object().expect("read_document validates the object shape");
    let entries = match object.get("dns") {
        None | Some(Value::Null) => BTreeMap::new(),
        Some(value) => parse_dns(value, &root.secrets_file())?,
    };
    Ok(entries
        .into_iter()
        .map(|(provider, token)| ApiKeySummary {
            provider,
            configured: true,
            token_preview: mask(&token.0),
            token_length: token.0.chars().count(),
        })
        .collect())
}

/// 创建或轮换一个 provider 的 API token。
///
/// 只更新 `dns.<provider>.apiToken`，保留文件里的其他顶层字段和 provider 字段。
pub fn set_api_key(root: &ProjectRoot, provider: &str, token: &str) -> Result<ApiKeySummary> {
    let provider = validate_provider(provider)?;
    let token = validate_token(token)?;
    let mut document = read_document(root)?.unwrap_or_else(|| {
        let mut object = Map::new();
        object.insert("schema".to_owned(), Value::String(SECRETS_SCHEMA.to_owned()));
        object.insert("dns".to_owned(), Value::Object(Map::new()));
        Value::Object(object)
    });
    let object = document.as_object_mut().expect("read_document validates the object shape");
    let dns = object.entry("dns").or_insert_with(|| Value::Object(Map::new()));
    if dns.is_null() {
        *dns = Value::Object(Map::new());
    }
    let table = dns.as_object_mut().ok_or_else(|| {
        Error::new(ErrorKind::Protocol { detail: format!("项目秘密文件 `{}` 的 `dns` 不是对象", root.secrets_file().display()) })
    })?;
    let entry = table.entry(provider.clone()).or_insert_with(|| Value::Object(Map::new()));
    if entry.is_null() {
        *entry = Value::Object(Map::new());
    }
    let fields = entry.as_object_mut().ok_or_else(|| {
        Error::new(ErrorKind::Protocol {
            detail: format!("项目秘密文件 `{}` 的 `dns.{provider}` 不是对象", root.secrets_file().display())
        })
    })?;
    fields.insert("apiToken".to_owned(), Value::String(token.clone()));
    write_document(root, &document)?;
    Ok(ApiKeySummary { provider, configured: true, token_preview: mask(&token), token_length: token.chars().count() })
}

/// 删除一个 provider 的 API token；其他 provider 与顶层字段保持不变。
pub fn delete_api_key(root: &ProjectRoot, provider: &str) -> Result<()> {
    let provider = validate_provider(provider)?;
    let mut document = read_document(root)?.ok_or_else(|| {
        let file = root.secrets_file();
        Error::new(ErrorKind::InvalidArgument { detail: format!("项目秘密文件 `{}` 不存在", file.display()) })
    })?;
    let object = document.as_object_mut().expect("read_document validates the object shape");
    let removed = object.get_mut("dns").and_then(Value::as_object_mut).and_then(|table| table.remove(&provider)).is_some();
    if !removed {
        return Err(Error::new(ErrorKind::InvalidArgument { detail: format!("项目秘密文件没有 `dns.{provider}`") }));
    }
    write_document(root, &document)
}

/// 用户级 API key 文档。
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredApiKey {
    schema: String,
    provider: String,
    token: String,
    updated_unix: u64,
}

/// 读取 `~/.open-ssl/open-ssl.yydb` 里的全部 provider token 摘要。
pub fn global_api_keys() -> Result<Vec<ApiKeySummary>> {
    global_api_keys_with(&Store::open_default()?)
}

/// 在给定数据库里读取全部 provider token 摘要。
pub fn global_api_keys_with(store: &Store) -> Result<Vec<ApiKeySummary>> {
    let mut items = Vec::new();
    for (key, bytes) in store.scan(API_KEY_PREFIX)? {
        let provider = key.strip_prefix(API_KEY_PREFIX).unwrap_or_default();
        let document = parse_stored_key(&key, &bytes)?;
        if document.provider != provider {
            return Err(Error::new(ErrorKind::Protocol { detail: format!("API key 记录 `{key}` 与文档 provider 不一致") }));
        }
        items.push(ApiKeySummary {
            provider: document.provider,
            configured: true,
            token_preview: mask(&document.token),
            token_length: document.token.chars().count(),
        });
    }
    items.sort_by(|left, right| left.provider.cmp(&right.provider));
    Ok(items)
}

/// 在默认数据库中写入或轮换一个 provider token。
pub fn set_global_api_key(provider: &str, token: &str) -> Result<ApiKeySummary> {
    set_global_api_key_with(&Store::open_default()?, provider, token)
}

/// 在给定数据库中写入或轮换一个 provider token。
pub fn set_global_api_key_with(store: &Store, provider: &str, token: &str) -> Result<ApiKeySummary> {
    let provider = validate_provider(provider)?;
    let token = validate_token(token)?;
    let document =
        StoredApiKey { schema: API_KEY_SCHEMA.to_owned(), provider: provider.clone(), token: token.clone(), updated_unix: now_unix() };
    let bytes = serde_json::to_vec(&document)
        .map_err(|error| Error::new(ErrorKind::Internal { detail: format!("API key 文档无法序列化：{error}") }))?;
    store.put(&format!("{API_KEY_PREFIX}{provider}"), &bytes)?;
    Ok(ApiKeySummary { provider, configured: true, token_preview: mask(&token), token_length: token.chars().count() })
}

/// 从默认数据库删除一个 provider token。
pub fn delete_global_api_key(provider: &str) -> Result<()> {
    delete_global_api_key_with(&Store::open_default()?, provider)
}

/// 从给定数据库删除一个 provider token。
pub fn delete_global_api_key_with(store: &Store, provider: &str) -> Result<()> {
    let provider = validate_provider(provider)?;
    let key = format!("{API_KEY_PREFIX}{provider}");
    if store.get(&key)?.is_none() {
        return Err(Error::new(ErrorKind::InvalidArgument { detail: format!("YYDB 里没有 `{provider}` 的 API key") }));
    }
    store.delete(&key)
}

/// 从默认 YYDB 读取一个 provider token。
pub fn default_dns_token(provider_id: &str) -> Result<Secret> {
    let provider = validate_provider(provider_id)?;
    let key = format!("{API_KEY_PREFIX}{provider}");
    let bytes = Store::open_default()?
        .get(&key)?
        .ok_or_else(|| Error::new(ErrorKind::InvalidArgument { detail: format!("YYDB 里没有 `{provider}` 的 API key") }))?;
    let document = parse_stored_key(&key, &bytes)?;
    Ok(Secret::new(document.token))
}

/// 签发时的 token 解析：项目秘密文件是 CLI 的显式覆盖，其次才读用户级 YYDB。
///
/// 项目文件存在但不合 `/v0` 合同仍是明确失败，不会悄悄退回全局 token。
pub fn resolve_dns_token(project: &ProjectRoot, provider_id: &str) -> Result<Secret> {
    resolve_dns_token_scoped(project, provider_id, true)
}

/// 按启动形态解析 token。
///
/// CLI 在项目内启动，`include_project_secrets = true`，项目文件优先；GUI 全局启动，
/// 传 `false`，完全忽略项目 `.secrets`，只读用户级 YYDB。
pub fn resolve_dns_token_scoped(project: &ProjectRoot, provider_id: &str, include_project_secrets: bool) -> Result<Secret> {
    if include_project_secrets && project.secrets_file().is_file() {
        let secrets = ProjectSecrets::load(project)?;
        if let Ok(token) = secrets.dns_token(provider_id) {
            return Ok(token);
        }
    }
    default_dns_token(provider_id)
}

fn parse_stored_key(key: &str, bytes: &[u8]) -> Result<StoredApiKey> {
    let document: StoredApiKey = serde_json::from_slice(bytes)
        .map_err(|_| Error::new(ErrorKind::Protocol { detail: format!("API key 记录 `{key}` 不是合法 JSON") }))?;
    if document.schema != API_KEY_SCHEMA {
        return Err(Error::new(ErrorKind::Protocol { detail: format!("API key 记录 `{key}` 没有声明 `{API_KEY_SCHEMA}` schema") }));
    }
    if document.token.trim().is_empty() {
        return Err(Error::new(ErrorKind::Protocol { detail: format!("API key 记录 `{key}` 的 token 为空") }));
    }
    Ok(document)
}

fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|duration| duration.as_secs()).unwrap_or(0)
}

/// 读取并校验秘密文件；不存在返回 `Ok(None)`。
fn read_document(root: &ProjectRoot) -> Result<Option<Value>> {
    ensure_secrets_dir_inside_root(root)?;
    let file = root.secrets_file();
    let text = match fs::read_to_string(&file) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(Error::new(ErrorKind::Io { detail: format!("项目秘密文件 `{}` 无法读取：{error}", file.display()) }));
        }
    };
    let document: Value = serde_json::from_str(&text)
        .map_err(|_| Error::new(ErrorKind::Protocol { detail: format!("项目秘密文件 `{}` 不是合法 JSON", file.display()) }))?;
    let object = document
        .as_object()
        .ok_or_else(|| Error::new(ErrorKind::Protocol { detail: format!("项目秘密文件 `{}` 不是 JSON 对象", file.display()) }))?;
    validate_schema(object, &file)?;
    Ok(Some(document))
}

/// 原子写入秘密文件：先写同目录临时文件，再 rename 覆盖。
fn write_document(root: &ProjectRoot, document: &Value) -> Result<()> {
    let directory = root.as_path().join(SECRETS_DIR);
    fs::create_dir_all(&directory)
        .map_err(|error| Error::new(ErrorKind::Io { detail: format!("无法创建项目秘密目录 `{}`：{error}", directory.display()) }))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&directory, fs::Permissions::from_mode(0o700));
    }
    ensure_secrets_dir_inside_root(root)?;

    let file = root.secrets_file();
    let temporary = file.with_extension("json.tmp");
    let mut bytes = serde_json::to_vec_pretty(document)
        .map_err(|error| Error::new(ErrorKind::Internal { detail: format!("项目秘密文件无法序列化：{error}") }))?;
    bytes.push(b'\n');
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut handle = options
        .open(&temporary)
        .map_err(|error| Error::new(ErrorKind::Io { detail: format!("无法创建临时秘密文件 `{}`：{error}", temporary.display()) }))?;
    handle
        .write_all(&bytes)
        .and_then(|()| handle.sync_all())
        .map_err(|error| Error::new(ErrorKind::Io { detail: format!("无法写入临时秘密文件 `{}`：{error}", temporary.display()) }))?;
    drop(handle);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&temporary, &file).map_err(|error| {
        let _ = fs::remove_file(&temporary);
        Error::new(ErrorKind::Io { detail: format!("无法替换项目秘密文件 `{}`：{error}", file.display()) })
    })
}

fn validate_provider(value: &str) -> Result<String> {
    let provider = value.trim().to_ascii_lowercase();
    if provider.is_empty() {
        return Err(Error::new(ErrorKind::InvalidArgument { detail: "provider id 不能为空".to_owned() }));
    }
    if provider.len() > 64 {
        return Err(Error::new(ErrorKind::InvalidArgument { detail: "provider id 不能超过 64 个字符".to_owned() }));
    }
    let mut characters = provider.chars();
    let first = characters.next().expect("non-empty");
    if !first.is_ascii_alphanumeric() || !characters.all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_')) {
        return Err(Error::new(ErrorKind::InvalidArgument {
            detail: format!("`{value}` 不是合法的 provider id：只允许字母、数字、`-`、`_`，且以字母或数字开头"),
        }));
    }
    Ok(provider)
}

fn validate_token(value: &str) -> Result<String> {
    let token = value.trim();
    if token.is_empty() {
        return Err(Error::new(ErrorKind::InvalidArgument { detail: "API token 不能为空".to_owned() }));
    }
    if token.chars().count() > 4096 {
        return Err(Error::new(ErrorKind::InvalidArgument { detail: "API token 不能超过 4096 个字符".to_owned() }));
    }
    if token.chars().any(|character| character.is_control() || character.is_whitespace()) {
        return Err(Error::new(ErrorKind::InvalidArgument { detail: "API token 不能包含空白或控制字符".to_owned() }));
    }
    Ok(token.to_owned())
}

fn mask(value: &str) -> String {
    let length = value.chars().count();
    if length <= 8 {
        return "********".to_owned();
    }
    let tail: String = value.chars().skip(length - 4).collect();
    format!("****{tail}")
}

/// Windows 的 `canonicalize` 返回 `\\?\` 扩展长度路径；短路径的正常形式等价且可读。
/// 只在长度安全（远小于 260）且不是 UNC 时剥掉前缀，其余保留原样以保证可用。
#[cfg(windows)]
fn display_canonical(path: PathBuf) -> PathBuf {
    const VERBATIM_PREFIX: &str = r"\\?\";
    let text = path.to_string_lossy();
    let Some(stripped) = text.strip_prefix(VERBATIM_PREFIX)
    else {
        return path;
    };
    if stripped.starts_with("UNC\\") || stripped.chars().count() >= 240 {
        return path;
    }
    PathBuf::from(stripped)
}

#[cfg(not(windows))]
fn display_canonical(path: PathBuf) -> PathBuf {
    path
}

/// 拒绝解析后落在项目根之外的 `.secrets` 目录。
///
/// 目录不存在不在此处报错：文件读取会把它作为缺文件报告。
fn ensure_secrets_dir_inside_root(root: &ProjectRoot) -> Result<()> {
    let secrets_dir = root.as_path().join(SECRETS_DIR);
    let Ok(canonical) = fs::canonicalize(&secrets_dir).map(display_canonical)
    else {
        return Ok(());
    };
    if !canonical.starts_with(root.as_path()) {
        return Err(Error::new(ErrorKind::Denied {
            detail: format!("项目秘密目录 `{}` 解析到了项目根之外", secrets_dir.display())
        }));
    }
    Ok(())
}

fn validate_schema(object: &Map<String, Value>, file: &Path) -> Result<()> {
    let schema = object
        .get("schema")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::new(ErrorKind::Protocol { detail: format!("项目秘密文件 `{}` 没有声明 `schema`", file.display()) }))?;
    if schema != SECRETS_SCHEMA {
        // 故意不回显声明的值：文件未知键里可能带秘密，消息里只出现应遵守的合同。
        return Err(Error::new(ErrorKind::Protocol {
            detail: format!("项目秘密文件 `{}` 没有声明 `{SECRETS_SCHEMA}` schema", file.display()),
        }));
    }
    Ok(())
}

fn parse_dns(value: &Value, file: &Path) -> Result<BTreeMap<String, Secret>> {
    let table = value
        .as_object()
        .ok_or_else(|| Error::new(ErrorKind::Protocol { detail: format!("项目秘密文件 `{}` 的 `dns` 不是对象", file.display()) }))?;
    let mut tokens = BTreeMap::new();
    for (provider_id, entry) in table {
        let entry = entry.as_object().ok_or_else(|| {
            Error::new(ErrorKind::Protocol { detail: format!("项目秘密文件 `{}` 的 `dns.{provider_id}` 不是对象", file.display()) })
        })?;
        let token = entry.get("apiToken").ok_or_else(|| {
            Error::new(ErrorKind::Protocol { detail: format!("项目秘密文件 `{}` 没有 `dns.{provider_id}.apiToken`", file.display()) })
        })?;
        let token = token.as_str().ok_or_else(|| {
            Error::new(ErrorKind::Protocol {
                detail: format!("项目秘密文件 `{}` 的 `dns.{provider_id}.apiToken` 不是字符串", file.display())
            })
        })?;
        if token.trim().is_empty() {
            return Err(Error::new(ErrorKind::Protocol {
                detail: format!("项目秘密文件 `{}` 的 `dns.{provider_id}.apiToken` 为空", file.display()),
            }));
        }
        tokens.insert(provider_id.clone(), Secret::new(token));
    }
    Ok(tokens)
}

#[cfg(test)]
mod tests {
    use crate::ErrorCode;

    use super::*;

    fn project(name: &str) -> (ProjectRoot, PathBuf) {
        let root = std::env::temp_dir().join(format!("open-ssl-secrets-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("temp project");
        (ProjectRoot::new(&root).expect("project root"), root)
    }

    #[test]
    fn api_keys_round_trip_without_exposing_the_token() {
        let (project, root) = project("round-trip");
        assert!(api_keys(&project).expect("empty list").is_empty());

        let summary = set_api_key(&project, "Cloudflare", "0123456789abcdef").expect("set");
        assert_eq!(summary.provider, "cloudflare");
        assert!(summary.configured);
        assert_eq!(summary.token_preview, "****cdef");
        assert_eq!(summary.token_length, 16);

        let listed = api_keys(&project).expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0], summary);
        let text = fs::read_to_string(project.secrets_file()).expect("secrets file");
        assert!(text.contains("open-ssl/secrets/v0"));
        assert!(text.contains("0123456789abcdef"));
        assert!(!format!("{listed:?}").contains("0123456789abcdef"));

        delete_api_key(&project, "cloudflare").expect("delete");
        assert!(api_keys(&project).expect("after delete").is_empty());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn set_preserves_unrelated_fields_and_rotates_in_place() {
        let (project, root) = project("preserve");
        let directory = root.join(".secrets");
        fs::create_dir_all(&directory).expect("secrets dir");
        fs::write(
            project.secrets_file(),
            r#"{"schema":"open-ssl/secrets/v0","note":"keep","dns":{"cloudflare":{"apiToken":"old-token-value","comment":"zone"}}}"#,
        )
        .expect("seed");

        set_api_key(&project, "cloudflare", "new-token-value").expect("rotate");
        let document: Value = serde_json::from_str(&fs::read_to_string(project.secrets_file()).expect("read")).expect("json");
        assert_eq!(document["note"], "keep");
        assert_eq!(document["dns"]["cloudflare"]["comment"], "zone");
        assert_eq!(document["dns"]["cloudflare"]["apiToken"], "new-token-value");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn invalid_inputs_are_rejected() {
        let (project, root) = project("invalid");
        assert_eq!(set_api_key(&project, "", "token").unwrap_err().code(), ErrorCode::InvalidArgument);
        assert_eq!(set_api_key(&project, "../escape", "token").unwrap_err().code(), ErrorCode::InvalidArgument);
        assert_eq!(set_api_key(&project, "cloudflare", "  ").unwrap_err().code(), ErrorCode::InvalidArgument);
        assert_eq!(set_api_key(&project, "cloudflare", "a b").unwrap_err().code(), ErrorCode::InvalidArgument);
        assert_eq!(delete_api_key(&project, "cloudflare").unwrap_err().code(), ErrorCode::InvalidArgument);
        let _ = fs::remove_dir_all(root);
    }
}

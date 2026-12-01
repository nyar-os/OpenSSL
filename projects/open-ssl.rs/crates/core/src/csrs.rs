//! 用户级 CSR 库：创建、列表、检查与删除。
//!
//! 每条请求连同它的私钥一起写进 `~/.open-ssl/open-ssl.yydb` 的一行原始记录：
//!
//! ```text
//! csr/<id>   { schema, record, requestPem, privateKeyPem }
//! ```
//!
//! 请求与私钥必须一起保留，否则无法把已签发的证书对回同一份密钥。读取时先
//! 解码 PEM，再重新校验自签名，并确认库里的私钥与请求公钥一致；任何不一致按
//! 合同失败，不静默修复。列表与检查都不返回私钥正文。

use std::{
    fmt,
    net::IpAddr,
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    csr::{self, CsrKey, ExtendedKeyUsage, KeyAlgorithm, KeyUsage, SanSet, SubjectFields},
    errors::{Error, ErrorKind, Result},
    store::Store,
    x509::pem_decode,
};

/// CSR 记录在数据库里的键前缀。
const CSR_PREFIX: &str = "csr/";
/// 本模块唯一接受的文档 schema。
pub const CSR_SCHEMA: &str = "open-ssl/csr/v1";
/// 单个 DNS 标识允许的最大长度。
const MAX_DNS_NAME_LENGTH: usize = 253;
/// 单个 DNS 标签允许的最大长度。
const MAX_LABEL_LENGTH: usize = 63;
/// commonName 允许的最大长度。
const MAX_COMMON_NAME_LENGTH: usize = 64;
/// 其他主题字段允许的最大长度。
const MAX_SUBJECT_VALUE_LENGTH: usize = 128;
/// 请求 id 允许的最大长度。
const MAX_ID_LENGTH: usize = 96;
/// 默认 keyUsage。
const DEFAULT_KEY_USAGES: &[&str] = &["digitalSignature", "keyEncipherment"];
/// 默认 extendedKeyUsage。
const DEFAULT_EXTENDED_KEY_USAGES: &[&str] = &["serverAuth"];

/// 一条已落盘的 CSR 记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CsrRecord {
    /// 稳定 id，形如 `{unix_millis}-{请求 SHA-256 前 12 位}`。
    pub id: String,
    /// 主题里的 commonName。
    pub common_name: String,
    /// 主题里的 organization。
    pub organization: Option<String>,
    /// 主题里的 organizationalUnit。
    pub organizational_unit: Option<String>,
    /// 主题里的国家代码。
    pub country: Option<String>,
    /// 主题里的州/省。
    pub state: Option<String>,
    /// 主题里的城市。
    pub locality: Option<String>,
    /// 主题里的 emailAddress。
    pub email_address: Option<String>,
    /// 请求携带的 DNS SAN。
    pub dns_names: Vec<String>,
    /// 请求携带的 IP SAN。
    pub ip_addresses: Vec<String>,
    /// 请求携带的 email SAN。
    pub emails: Vec<String>,
    /// 请求携带的 URI SAN。
    pub uris: Vec<String>,
    /// 密钥曲线：`p256` 或 `p384`。
    pub key_algorithm: String,
    /// 请求的 keyUsage 列表。
    pub key_usages: Vec<String>,
    /// 请求的 extendedKeyUsage 列表。
    pub extended_key_usages: Vec<String>,
    /// 请求 DER 的 SHA-256，十六进制小写。
    pub request_sha256: String,
    /// 创建时的 Unix 秒。
    pub created_unix: u64,
}

/// 创建一份 CSR 的完整输入。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CsrOptions {
    /// 必填的 commonName。
    pub common_name: String,
    /// `O`。
    pub organization: Option<String>,
    /// `OU`。
    pub organizational_unit: Option<String>,
    /// `C`，两位国家代码。
    pub country: Option<String>,
    /// `ST`。
    pub state: Option<String>,
    /// `L`。
    pub locality: Option<String>,
    /// 主题里的 emailAddress。
    pub email_address: Option<String>,
    /// DNS SAN。
    pub dns_names: Vec<String>,
    /// IP SAN。
    pub ip_addresses: Vec<String>,
    /// email SAN。
    pub emails: Vec<String>,
    /// URI SAN。
    pub uris: Vec<String>,
    /// `p256`（默认）或 `p384`。
    pub key_algorithm: Option<String>,
    /// keyUsage 列表；省略时使用 `digitalSignature` + `keyEncipherment`。
    pub key_usages: Option<Vec<String>>,
    /// extendedKeyUsage 列表；省略时使用 `serverAuth`。
    pub extended_key_usages: Option<Vec<String>>,
}

/// 一次检查返回的完整视图。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CsrDetail {
    /// 清单记录。
    #[serde(flatten)]
    pub record: CsrRecord,
    /// 解析后的主题，形如 `CN=example.com`。
    pub subject: String,
    /// 请求 PEM 正文，可安全复制给 CA。
    pub request_pem: String,
    /// 数据库位置，只报告定位。
    pub storage: String,
    /// 私钥已与请求一起保存（不返回正文）。
    pub key_stored: bool,
}

/// 数据库行里的完整文档。
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CsrDocument {
    schema: String,
    record: CsrRecord,
    request_pem: String,
    private_key_pem: String,
}

impl fmt::Display for CsrRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} ({})", self.common_name, self.id)
    }
}

/// 创建并落盘一份新的 CSR。
///
/// 所有 SAN 都为空时使用 `commonName` 作为唯一的 DNS SAN；DNS 名会规范化成
/// 小写并去重，IP 使用标准文本形式。
pub fn create(store: &Store, options: &CsrOptions) -> Result<CsrDetail> {
    let subject = validate_subject(options)?;
    let algorithm = parse_algorithm(options.key_algorithm.as_deref())?;
    let usages = parse_key_usages(options.key_usages.as_deref())?;
    let extended = parse_extended_key_usages(options.extended_key_usages.as_deref())?;

    let mut sans = normalize_sans(options)?;
    if sans.is_empty() {
        sans.dns.push(subject.common_name.to_ascii_lowercase());
    }

    let key = CsrKey::generate(algorithm)?;
    let der = csr::create_with(&key, &subject, &sans, &usages, &extended)?;
    // 自校验失败意味着库本身出错，绝不能把不可用的请求交给调用方。
    let info =
        csr::parse_and_verify(&der).map_err(|error| Error::new(ErrorKind::Internal { detail: format!("CSR 自校验失败：{error}") }))?;
    let request_sha256 = hex_sha256(&der);
    let id = format!("{}-{}", now_millis(), &request_sha256[..12]);
    let request_pem = crate::x509::pem_encode("CERTIFICATE REQUEST", &der);
    let private_key_pem = key.private_key_pem()?;

    let record = CsrRecord {
        id: id.clone(),
        common_name: subject.common_name.clone(),
        organization: subject.organization.clone(),
        organizational_unit: subject.organizational_unit.clone(),
        country: subject.country.clone(),
        state: subject.state.clone(),
        locality: subject.locality.clone(),
        email_address: subject.email_address.clone(),
        dns_names: sans.dns.clone(),
        ip_addresses: sans.ips.clone(),
        emails: sans.emails.clone(),
        uris: sans.uris.clone(),
        key_algorithm: algorithm.as_str().to_owned(),
        key_usages: usages.iter().map(|usage| usage.as_str().to_owned()).collect(),
        extended_key_usages: extended.iter().map(|usage| usage.as_str().to_owned()).collect(),
        request_sha256,
        created_unix: now_unix(),
    };
    let document = CsrDocument { schema: CSR_SCHEMA.to_owned(), record, request_pem, private_key_pem };
    let bytes = serde_json::to_vec(&document)
        .map_err(|error| Error::new(ErrorKind::Internal { detail: format!("CSR 文档无法序列化：{error}") }))?;
    store.put(&format!("{CSR_PREFIX}{id}"), &bytes)?;

    Ok(CsrDetail {
        subject: info.subject.to_string(),
        request_pem: document.request_pem,
        storage: storage_label(store),
        key_stored: true,
        record: document.record,
    })
}

/// 列出库里全部 CSR，按创建时间降序。
pub fn list(store: &Store) -> Result<Vec<CsrRecord>> {
    let mut records = Vec::new();
    for (key, bytes) in store.scan(CSR_PREFIX)? {
        let id = key
            .strip_prefix(CSR_PREFIX)
            .ok_or_else(|| Error::new(ErrorKind::Protocol { detail: format!("CSR 记录键 `{key}` 缺少 `{CSR_PREFIX}` 前缀") }))?;
        let document = parse_document(&key, &bytes)?;
        if document.record.id != id {
            return Err(Error::new(ErrorKind::Protocol { detail: format!("CSR 记录 `{key}` 与文档 id 不一致") }));
        }
        records.push(document.record);
    }
    records.sort_by(|left, right| right.created_unix.cmp(&left.created_unix).then_with(|| right.id.cmp(&left.id)));
    Ok(records)
}

/// 读取一条 CSR 并重新校验请求、摘要与私钥配对。
pub fn inspect(store: &Store, id: &str) -> Result<CsrDetail> {
    let key = record_key(id)?;
    let bytes = store.get(&key)?.ok_or_else(|| Error::new(ErrorKind::InvalidArgument { detail: format!("库里没有 CSR `{id}`") }))?;
    let document = parse_document(&key, &bytes)?;
    let der = pem_decode("CERTIFICATE REQUEST", &document.request_pem)
        .map_err(|_| Error::new(ErrorKind::Protocol { detail: format!("CSR `{id}` 的请求不是 PEM `CERTIFICATE REQUEST` 块") }))?;
    let actual = hex_sha256(&der);
    if actual != document.record.request_sha256 {
        return Err(Error::new(ErrorKind::Protocol { detail: format!("CSR `{id}` 的请求与记录摘要不一致") }));
    }
    let info = csr::parse_and_verify(&der)
        .map_err(|error| Error::new(ErrorKind::Protocol { detail: format!("CSR `{id}` 自签名校验失败：{error}") }))?;
    let algorithm = KeyAlgorithm::parse(&document.record.key_algorithm).ok_or_else(|| {
        Error::new(ErrorKind::Protocol { detail: format!("CSR `{id}` 的密钥算法 `{}` 不受支持", document.record.key_algorithm) })
    })?;
    let stored_key = CsrKey::from_pkcs8_pem(algorithm, &document.private_key_pem)?;
    if stored_key.public_point() != info.public_key_point() {
        return Err(Error::new(ErrorKind::Protocol { detail: format!("CSR `{id}` 的私钥与请求公钥不匹配") }));
    }
    Ok(CsrDetail {
        subject: info.subject.to_string(),
        request_pem: document.request_pem,
        storage: storage_label(store),
        key_stored: true,
        record: document.record,
    })
}

/// 删除一条 CSR 及其私钥。
pub fn delete(store: &Store, id: &str) -> Result<CsrRecord> {
    let key = record_key(id)?;
    let bytes = store.get(&key)?.ok_or_else(|| Error::new(ErrorKind::InvalidArgument { detail: format!("库里没有 CSR `{id}`") }))?;
    let document = parse_document(&key, &bytes)?;
    store.delete(&key)?;
    Ok(document.record)
}

fn record_key(id: &str) -> Result<String> {
    if !valid_id(id) {
        return Err(Error::new(ErrorKind::InvalidArgument { detail: format!("`{id}` 不是合法的 CSR id") }));
    }
    Ok(format!("{CSR_PREFIX}{id}"))
}

fn parse_document(key: &str, bytes: &[u8]) -> Result<CsrDocument> {
    let document: CsrDocument = serde_json::from_slice(bytes)
        .map_err(|_| Error::new(ErrorKind::Protocol { detail: format!("CSR 记录 `{key}` 不是合法 JSON") }))?;
    if document.schema != CSR_SCHEMA {
        return Err(Error::new(ErrorKind::Protocol { detail: format!("CSR 记录 `{key}` 没有声明 `{CSR_SCHEMA}` schema") }));
    }
    if document.record.id.trim().is_empty() {
        return Err(Error::new(ErrorKind::Protocol { detail: format!("CSR 记录 `{key}` 的 id 为空") }));
    }
    Ok(document)
}

fn storage_label(store: &Store) -> String {
    format!("YYDB {}", store.path().display())
}

fn validate_subject(options: &CsrOptions) -> Result<SubjectFields> {
    let common_name = required_text(&options.common_name, "commonName", MAX_COMMON_NAME_LENGTH)?;
    if options.country.as_deref().is_some_and(|country| !country.trim().is_empty()) {
        let country = options.country.as_deref().unwrap_or_default().trim();
        if country.len() != 2 || !country.chars().all(|character| character.is_ascii_alphabetic()) {
            return Err(Error::new(ErrorKind::InvalidArgument { detail: "country 必须是两位 ASCII 字母".to_owned() }));
        }
    }
    if let Some(email) = options.email_address.as_deref().map(str::trim).filter(|value| !value.is_empty()) {
        validate_email_value(email)?;
    }
    Ok(SubjectFields {
        common_name,
        organization: optional_text(options.organization.as_deref(), "organization")?,
        organizational_unit: optional_text(options.organizational_unit.as_deref(), "organizationalUnit")?,
        country: optional_text(options.country.as_deref(), "country")?.map(|value| value.to_ascii_uppercase()),
        state: optional_text(options.state.as_deref(), "state")?,
        locality: optional_text(options.locality.as_deref(), "locality")?,
        email_address: optional_text(options.email_address.as_deref(), "emailAddress")?,
    })
}

fn optional_text(value: Option<&str>, field: &str) -> Result<Option<String>> {
    let Some(text) = value.map(str::trim).filter(|text| !text.is_empty())
    else {
        return Ok(None);
    };
    Ok(Some(required_text(text, field, MAX_SUBJECT_VALUE_LENGTH)?))
}

fn required_text(value: &str, field: &str, max: usize) -> Result<String> {
    let text = value.trim();
    if text.is_empty() {
        return Err(Error::new(ErrorKind::InvalidArgument { detail: format!("{field} 不能为空") }));
    }
    if text.chars().count() > max {
        return Err(Error::new(ErrorKind::InvalidArgument { detail: format!("{field} 不能超过 {max} 个字符") }));
    }
    if text.chars().any(char::is_control) {
        return Err(Error::new(ErrorKind::InvalidArgument { detail: format!("{field} 不能包含控制字符") }));
    }
    Ok(text.to_owned())
}

fn parse_algorithm(value: Option<&str>) -> Result<KeyAlgorithm> {
    match value.map(str::trim).filter(|value| !value.is_empty()) {
        None => Ok(KeyAlgorithm::P256),
        Some(value) => KeyAlgorithm::parse(value).ok_or_else(|| {
            Error::new(ErrorKind::InvalidArgument { detail: format!("`{value}` 不是受支持的密钥算法：使用 `p256` 或 `p384`") })
        }),
    }
}

fn parse_key_usages(values: Option<&[String]>) -> Result<Vec<KeyUsage>> {
    match values {
        None => Ok(DEFAULT_KEY_USAGES.iter().filter_map(|name| KeyUsage::parse(name)).collect()),
        Some(values) => values
            .iter()
            .map(|value| {
                KeyUsage::parse(value)
                    .ok_or_else(|| Error::new(ErrorKind::InvalidArgument { detail: format!("`{value}` 不是受支持的 keyUsage") }))
            })
            .collect(),
    }
}

fn parse_extended_key_usages(values: Option<&[String]>) -> Result<Vec<ExtendedKeyUsage>> {
    match values {
        None => Ok(DEFAULT_EXTENDED_KEY_USAGES.iter().filter_map(|name| ExtendedKeyUsage::parse(name)).collect()),
        Some(values) => values
            .iter()
            .map(|value| {
                ExtendedKeyUsage::parse(value)
                    .ok_or_else(|| Error::new(ErrorKind::InvalidArgument { detail: format!("`{value}` 不是受支持的 extendedKeyUsage") }))
            })
            .collect(),
    }
}

fn normalize_sans(options: &CsrOptions) -> Result<SanSet> {
    let mut sans = SanSet { dns: normalize_dns_names(&options.dns_names)?, ips: Vec::new(), emails: Vec::new(), uris: Vec::new() };
    for value in &options.ip_addresses {
        let text = value.trim();
        if text.is_empty() {
            continue;
        }
        let address: IpAddr =
            text.parse().map_err(|_| Error::new(ErrorKind::InvalidArgument { detail: format!("`{text}` 不是合法的 IP 地址") }))?;
        let canonical = address.to_string();
        if !sans.ips.contains(&canonical) {
            sans.ips.push(canonical);
        }
    }
    for value in &options.emails {
        let text = value.trim();
        if text.is_empty() {
            continue;
        }
        validate_email_value(text)?;
        if !sans.emails.iter().any(|existing| existing.eq_ignore_ascii_case(text)) {
            sans.emails.push(text.to_owned());
        }
    }
    for value in &options.uris {
        let text = value.trim();
        if text.is_empty() {
            continue;
        }
        if !text.is_ascii() || text.chars().any(|character| character.is_whitespace() || character.is_control()) {
            return Err(Error::new(ErrorKind::InvalidArgument { detail: format!("URI `{text}` 必须是 ASCII 且不含空白") }));
        }
        if !sans.uris.contains(&text.to_owned()) {
            sans.uris.push(text.to_owned());
        }
    }
    Ok(sans)
}

fn validate_email_value(value: &str) -> Result<()> {
    if value.chars().count() > 254 || !value.is_ascii() || value.chars().any(|character| character.is_whitespace() || character.is_control()) {
        return Err(Error::new(ErrorKind::InvalidArgument { detail: format!("email `{value}` 不是合法的电子邮件地址") }));
    }
    if !value.contains('@') || value.starts_with('@') || value.ends_with('@') {
        return Err(Error::new(ErrorKind::InvalidArgument { detail: format!("email `{value}` 不是合法的电子邮件地址") }));
    }
    Ok(())
}

fn normalize_dns_names(values: &[String]) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for value in values {
        let name = value.trim().trim_end_matches('.').to_ascii_lowercase();
        if name.is_empty() {
            continue;
        }
        if name.len() > MAX_DNS_NAME_LENGTH {
            return Err(Error::new(ErrorKind::InvalidArgument { detail: format!("DNS 名 `{name}` 超过 {MAX_DNS_NAME_LENGTH} 个字符") }));
        }
        if !name.is_ascii() {
            return Err(Error::new(ErrorKind::InvalidArgument { detail: format!("DNS 名 `{name}` 不是 ASCII") }));
        }
        if name.chars().any(char::is_whitespace) {
            return Err(Error::new(ErrorKind::InvalidArgument { detail: format!("DNS 名 `{name}` 含空白字符") }));
        }
        let bare = name.strip_prefix("*.").unwrap_or(&name);
        if bare.is_empty() || bare.split('.').any(|label| label.is_empty() || label.len() > MAX_LABEL_LENGTH) {
            return Err(Error::new(ErrorKind::InvalidArgument { detail: format!("DNS 名 `{name}` 的标签不合法") }));
        }
        if !names.contains(&name) {
            names.push(name);
        }
    }
    Ok(names)
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_ID_LENGTH
        && !value.starts_with('.')
        && value.chars().all(|character| character.is_ascii_alphanumeric() || character == '-')
}

fn hex_sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect()
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|duration| duration.as_secs()).unwrap_or(0)
}

fn now_millis() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|duration| duration.as_millis() as u64).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use crate::ErrorCode;

    use super::*;

    fn store(name: &str) -> (Store, std::path::PathBuf) {
        let root = std::env::temp_dir().join(format!("open-ssl-csrs-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let store = Store::open(root.join("open-ssl.yydb")).expect("open store");
        (store, root)
    }

    fn options(common_name: &str) -> CsrOptions {
        CsrOptions { common_name: common_name.to_owned(), ..CsrOptions::default() }
    }

    #[test]
    fn create_list_inspect_and_delete_round_trip() {
        let (store, root) = store("round-trip");
        let mut input = options("www.example.com");
        input.dns_names = vec!["www.example.com".into(), "example.com".into()];
        let detail = create(&store, &input).expect("create");
        assert_eq!(detail.record.common_name, "www.example.com");
        assert_eq!(detail.record.dns_names, vec!["www.example.com".to_string(), "example.com".to_string()]);
        assert!(detail.request_pem.contains("BEGIN CERTIFICATE REQUEST"));
        assert!(detail.key_stored);
        assert!(detail.storage.starts_with("YYDB "));

        let listed = list(&store).expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, detail.record.id);

        let inspected = inspect(&store, &detail.record.id).expect("inspect");
        assert_eq!(inspected.record, detail.record);
        assert!(inspected.subject.contains("CN=www.example.com"));

        let deleted = delete(&store, &detail.record.id).expect("delete");
        assert_eq!(deleted.id, detail.record.id);
        assert!(list(&store).expect("list after delete").is_empty());
        drop(store);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn rich_subject_and_every_san_type_are_preserved() {
        let (store, root) = store("rich");
        let input = CsrOptions {
            common_name: "svc.example.com".into(),
            organization: Some("Example Org".into()),
            organizational_unit: Some("Platform".into()),
            country: Some("us".into()),
            state: Some("California".into()),
            locality: Some("San Francisco".into()),
            email_address: Some("ops@example.com".into()),
            dns_names: vec!["svc.example.com".into()],
            ip_addresses: vec!["127.0.0.1".into(), "::1".into()],
            emails: vec!["ops@example.com".into()],
            uris: vec!["https://example.com/".into()],
            key_algorithm: Some("p384".into()),
            key_usages: Some(vec!["digitalSignature".into(), "keyAgreement".into()]),
            extended_key_usages: Some(vec!["clientAuth".into(), "codeSigning".into()]),
        };
        let detail = create(&store, &input).expect("create rich");
        assert_eq!(detail.record.country.as_deref(), Some("US"));
        assert_eq!(detail.record.key_algorithm, "p384");
        assert_eq!(detail.record.ip_addresses, vec!["127.0.0.1".to_string(), "::1".to_string()]);
        assert_eq!(detail.record.emails, vec!["ops@example.com".to_string()]);
        assert_eq!(detail.record.uris, vec!["https://example.com/".to_string()]);
        assert_eq!(detail.record.extended_key_usages, vec!["clientAuth".to_string(), "codeSigning".to_string()]);
        assert!(detail.subject.contains("CN=svc.example.com"));
        assert!(detail.subject.contains("O=Example Org"));

        let inspected = inspect(&store, &detail.record.id).expect("inspect rich");
        assert_eq!(inspected.record, detail.record);
        drop(store);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn empty_sans_fall_back_to_the_common_name() {
        let (store, root) = store("fallback");
        let detail = create(&store, &options("api.example.com")).expect("create");
        assert_eq!(detail.record.dns_names, vec!["api.example.com".to_string()]);
        drop(store);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn invalid_inputs_are_rejected() {
        let (store, root) = store("invalid");
        assert_eq!(create(&store, &options(" ")).unwrap_err().code(), ErrorCode::InvalidArgument);
        for id in ["..", "../x", "a/b", ".hidden", ""] {
            assert_eq!(inspect(&store, id).unwrap_err().code(), ErrorCode::InvalidArgument);
        }
        let mut bad_country = options("a.example.com");
        bad_country.country = Some("USA".into());
        assert_eq!(create(&store, &bad_country).unwrap_err().code(), ErrorCode::InvalidArgument);
        let mut bad_ip = options("a.example.com");
        bad_ip.ip_addresses = vec!["999.1.1.1".into()];
        assert_eq!(create(&store, &bad_ip).unwrap_err().code(), ErrorCode::InvalidArgument);
        let mut bad_usage = options("a.example.com");
        bad_usage.key_usages = Some(vec!["not-a-usage".into()]);
        assert_eq!(create(&store, &bad_usage).unwrap_err().code(), ErrorCode::InvalidArgument);
        drop(store);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn a_tampered_request_is_rejected() {
        let (store, root) = store("tamper");
        let detail = create(&store, &options("tamper.example.com")).expect("create");
        let other = create(&store, &options("other.example.com")).expect("other");
        let key = format!("{CSR_PREFIX}{}", detail.record.id);
        let mut bytes = store.get(&key).expect("get").expect("row");
        let mut document: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        document["requestPem"] = serde_json::Value::String(other.request_pem.clone());
        bytes = serde_json::to_vec(&document).expect("encode");
        store.put(&key, &bytes).expect("tamper");
        assert_eq!(inspect(&store, &detail.record.id).unwrap_err().code(), ErrorCode::Protocol);
        drop(store);
        let _ = fs::remove_dir_all(root);
    }
}

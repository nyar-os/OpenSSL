//! Product-owned PKCS#10 certificate signing requests.
//!
//! Builds a `CertificationRequest` for an ECDSA P-256 or P-384 key with the
//! subject, SAN, key usage, and extended key usage the caller asks for, and
//! validates a request by verifying its self-signature over the raw
//! `CertificationRequestInfo` bytes.

use std::net::IpAddr;

use base64::{Engine, engine::general_purpose::STANDARD};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p384::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _};
use signature::{Signer, Verifier};

use crate::x509::{EcCurve, Name, PublicKey, SignatureAlgorithm};
use data_binary_asn1::{DerError, DerErrorKind, DerResult, Oid, Reader, Tag, Writer, oids};

/// The subject attributes a request carries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubjectFields {
    /// `CN` — the only required attribute.
    pub common_name: String,
    /// `O`.
    pub organization: Option<String>,
    /// `OU`.
    pub organizational_unit: Option<String>,
    /// `C`, a two-letter country code.
    pub country: Option<String>,
    /// `ST`.
    pub state: Option<String>,
    /// `L`.
    pub locality: Option<String>,
    /// `emailAddress`.
    pub email_address: Option<String>,
}

/// Every SAN type this product can place in a request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SanSet {
    /// `dNSName` entries.
    pub dns: Vec<String>,
    /// `iPAddress` entries, textual IPv4 or IPv6.
    pub ips: Vec<String>,
    /// `rfc822Name` entries.
    pub emails: Vec<String>,
    /// `uniformResourceIdentifier` entries.
    pub uris: Vec<String>,
}

impl SanSet {
    /// Whether no SAN entry is present at all.
    pub fn is_empty(&self) -> bool {
        self.dns.is_empty() && self.ips.is_empty() && self.emails.is_empty() && self.uris.is_empty()
    }
}

/// Key usage bits this product can request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyUsage {
    /// `digitalSignature`.
    DigitalSignature,
    /// `nonRepudiation` / `contentCommitment`.
    NonRepudiation,
    /// `keyEncipherment`.
    KeyEncipherment,
    /// `dataEncipherment`.
    DataEncipherment,
    /// `keyAgreement`.
    KeyAgreement,
    /// `keyCertSign`.
    KeyCertSign,
    /// `cRLSign`.
    CrlSign,
}

impl KeyUsage {
    /// The stable identifier used by the CLI and GUI.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DigitalSignature => "digitalSignature",
            Self::NonRepudiation => "nonRepudiation",
            Self::KeyEncipherment => "keyEncipherment",
            Self::DataEncipherment => "dataEncipherment",
            Self::KeyAgreement => "keyAgreement",
            Self::KeyCertSign => "keyCertSign",
            Self::CrlSign => "cRLSign",
        }
    }

    /// Parse one stable identifier.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            "digitalSignature" => Some(Self::DigitalSignature),
            "nonRepudiation" | "contentCommitment" => Some(Self::NonRepudiation),
            "keyEncipherment" => Some(Self::KeyEncipherment),
            "dataEncipherment" => Some(Self::DataEncipherment),
            "keyAgreement" => Some(Self::KeyAgreement),
            "keyCertSign" => Some(Self::KeyCertSign),
            "cRLSign" => Some(Self::CrlSign),
            _ => None,
        }
    }

    /// The BIT STRING bit number in `KeyUsage` order.
    const fn bit(self) -> u8 {
        match self {
            Self::DigitalSignature => 0,
            Self::NonRepudiation => 1,
            Self::KeyEncipherment => 2,
            Self::DataEncipherment => 3,
            Self::KeyAgreement => 4,
            Self::KeyCertSign => 5,
            Self::CrlSign => 6,
        }
    }
}

/// Extended key usage purposes this product can request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtendedKeyUsage {
    /// `serverAuth`.
    ServerAuth,
    /// `clientAuth`.
    ClientAuth,
    /// `codeSigning`.
    CodeSigning,
    /// `emailProtection`.
    EmailProtection,
    /// `timeStamping`.
    TimeStamping,
    /// `OCSPSigning`.
    OcspSigning,
}

impl ExtendedKeyUsage {
    /// The stable identifier used by the CLI and GUI.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ServerAuth => "serverAuth",
            Self::ClientAuth => "clientAuth",
            Self::CodeSigning => "codeSigning",
            Self::EmailProtection => "emailProtection",
            Self::TimeStamping => "timeStamping",
            Self::OcspSigning => "ocspSigning",
        }
    }

    /// Parse one stable identifier.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            "serverAuth" => Some(Self::ServerAuth),
            "clientAuth" => Some(Self::ClientAuth),
            "codeSigning" => Some(Self::CodeSigning),
            "emailProtection" => Some(Self::EmailProtection),
            "timeStamping" => Some(Self::TimeStamping),
            "ocspSigning" => Some(Self::OcspSigning),
            _ => None,
        }
    }

    fn oid(self) -> Oid {
        match self {
            Self::ServerAuth => oids::server_auth(),
            Self::ClientAuth => oids::client_auth(),
            Self::CodeSigning => Oid::from_dotted("1.3.6.1.5.5.7.3.3").expect("constant OID"),
            Self::EmailProtection => Oid::from_dotted("1.3.6.1.5.5.7.3.4").expect("constant OID"),
            Self::TimeStamping => Oid::from_dotted("1.3.6.1.5.5.7.3.8").expect("constant OID"),
            Self::OcspSigning => Oid::from_dotted("1.3.6.1.5.5.7.3.9").expect("constant OID"),
        }
    }
}

/// Curve choice for the request's key pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlgorithm {
    /// NIST P-256 with ECDSA-SHA256.
    P256,
    /// NIST P-384 with ECDSA-SHA384.
    P384,
}

impl KeyAlgorithm {
    /// The stable identifier used by the CLI and GUI.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::P256 => "p256",
            Self::P384 => "p384",
        }
    }

    /// Parse one stable identifier.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "p256" | "p-256" | "prime256v1" | "secp256r1" => Some(Self::P256),
            "p384" | "p-384" | "secp384r1" => Some(Self::P384),
            _ => None,
        }
    }

    const fn signature_algorithm(self) -> SignatureAlgorithm {
        match self {
            Self::P256 => SignatureAlgorithm::EcdsaSha256,
            Self::P384 => SignatureAlgorithm::EcdsaSha384,
        }
    }
}

/// One generated private key with its curve.
#[derive(Debug)]
pub enum CsrKey {
    /// P-256 key.
    P256(SigningKey),
    /// P-384 key.
    P384(p384::ecdsa::SigningKey),
}

impl CsrKey {
    /// Generate a fresh key from the system CSPRNG.
    pub fn generate(algorithm: KeyAlgorithm) -> crate::Result<Self> {
        match algorithm {
            KeyAlgorithm::P256 => Ok(Self::P256(generate_p256_key()?)),
            KeyAlgorithm::P384 => {
                let mut entropy = boost_random::Secure::system();
                loop {
                    let mut bytes = [0u8; 48];
                    entropy
                        .fill(&mut bytes)
                        .map_err(|error| crate::Error::new(crate::ErrorKind::Io { detail: format!("system entropy unavailable: {error}") }))?;
                    if let Ok(key) = p384::ecdsa::SigningKey::from_slice(&bytes) {
                        return Ok(Self::P384(key));
                    }
                }
            }
        }
    }

    /// The curve this key belongs to.
    pub const fn algorithm(&self) -> KeyAlgorithm {
        match self {
            Self::P256(_) => KeyAlgorithm::P256,
            Self::P384(_) => KeyAlgorithm::P384,
        }
    }

    /// The SubjectPublicKeyInfo this key signs for.
    fn public_key(&self) -> PublicKey {
        match self {
            Self::P256(key) => {
                let point = key.verifying_key().to_encoded_point(false);
                PublicKey::Ec { curve: EcCurve::P256, point: point.as_bytes().to_vec() }
            }
            Self::P384(key) => {
                let point = key.verifying_key().to_encoded_point(false);
                PublicKey::Ec { curve: EcCurve::P384, point: point.as_bytes().to_vec() }
            }
        }
    }

    fn sign(&self, cri: &[u8]) -> Vec<u8> {
        match self {
            Self::P256(key) => {
                let signature: Signature = key.sign(cri);
                signature.to_der().as_bytes().to_vec()
            }
            Self::P384(key) => {
                let signature: p384::ecdsa::Signature = key.sign(cri);
                signature.to_der().as_bytes().to_vec()
            }
        }
    }

    /// Encode the key as a PKCS#8 `PRIVATE KEY` PEM block.
    pub fn private_key_pem(&self) -> crate::Result<String> {
        let der = match self {
            Self::P256(key) => key.to_pkcs8_der(),
            Self::P384(key) => key.to_pkcs8_der(),
        }
        .map_err(|error| {
            crate::Error::new(crate::ErrorKind::Internal { detail: format!("private key cannot be encoded as PKCS#8: {error}") })
        })?;
        Ok(crate::keys::pem_body(der.as_bytes()))
    }

    /// Rebuild a key from its PKCS#8 PEM block, so a stored request can be
    /// checked against the key it was created with.
    pub fn from_pkcs8_pem(algorithm: KeyAlgorithm, pem: &str) -> crate::Result<Self> {
        let body = pem
            .trim()
            .strip_prefix("-----BEGIN PRIVATE KEY-----")
            .and_then(|rest| rest.strip_suffix("-----END PRIVATE KEY-----"))
            .map(str::trim)
            .ok_or_else(|| {
                crate::Error::new(crate::ErrorKind::Protocol { detail: "stored private key is not a PEM `PRIVATE KEY` block".to_owned() })
            })?;
        let der = STANDARD
            .decode(body.replace(['\r', '\n'], ""))
            .map_err(|_| crate::Error::new(crate::ErrorKind::Protocol { detail: "stored private key has invalid base64".to_owned() }))?;
        match algorithm {
            KeyAlgorithm::P256 => SigningKey::from_pkcs8_der(&der).map(Self::P256).map_err(|_| {
                crate::Error::new(crate::ErrorKind::Protocol { detail: "stored private key is not a usable P-256 PKCS#8 key".to_owned() })
            }),
            KeyAlgorithm::P384 => p384::ecdsa::SigningKey::from_pkcs8_der(&der).map(Self::P384).map_err(|_| {
                crate::Error::new(crate::ErrorKind::Protocol { detail: "stored private key is not a usable P-384 PKCS#8 key".to_owned() })
            }),
        }
    }

    /// The raw SEC1 point of the public key, used to prove the stored key
    /// belongs to the stored request.
    pub fn public_point(&self) -> Vec<u8> {
        match &self.public_key() {
            PublicKey::Ec { point, .. } => point.clone(),
            _ => Vec::new(),
        }
    }
}

/// The subject and SANs a request carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsrInfo<'a> {
    /// The parsed subject name.
    pub subject: Name,
    /// The subject public key.
    pub public_key: PublicKey,
    /// The DNS names from the `extensionRequest` attribute.
    pub dns_names: Vec<String>,
    /// The IP addresses from the `extensionRequest` attribute.
    pub ip_addresses: Vec<String>,
    /// The email addresses from the `extensionRequest` attribute.
    pub emails: Vec<String>,
    /// The URIs from the `extensionRequest` attribute.
    pub uris: Vec<String>,
    /// The raw `CertificationRequestInfo` element covered by the signature.
    pub cri: &'a [u8],
}

impl CsrInfo<'_> {
    /// The SEC1 point of the request's public key, used to prove a stored
    /// private key belongs to this request.
    pub fn public_key_point(&self) -> Vec<u8> {
        match &self.public_key {
            PublicKey::Ec { point, .. } => point.clone(),
            _ => Vec::new(),
        }
    }
}

/// Generate a fresh P-256 private key from the system CSPRNG.
///
/// Invalid scalar draws are retried; host entropy failures are returned.
pub fn generate_p256_key() -> crate::Result<SigningKey> {
    let mut entropy = boost_random::Secure::system();
    loop {
        let mut bytes = [0u8; 32];
        entropy
            .fill(&mut bytes)
            .map_err(|error| crate::Error::new(crate::ErrorKind::Io { detail: format!("system entropy unavailable: {error}") }))?;
        if let Ok(key) = SigningKey::from_slice(&bytes) {
            return Ok(key);
        }
    }
}

fn name_der(subject: &SubjectFields) -> DerResult<Vec<u8>> {
    let mut attributes: Vec<(Oid, &str, bool)> = Vec::new();
    if let Some(country) = subject.country.as_deref().filter(|value| !value.is_empty()) {
        attributes.push((oids::country_name(), country, true));
    }
    if let Some(state) = subject.state.as_deref().filter(|value| !value.is_empty()) {
        attributes.push((Oid::from_dotted("2.5.4.8")?, state, false));
    }
    if let Some(locality) = subject.locality.as_deref().filter(|value| !value.is_empty()) {
        attributes.push((Oid::from_dotted("2.5.4.7")?, locality, false));
    }
    if let Some(organization) = subject.organization.as_deref().filter(|value| !value.is_empty()) {
        attributes.push((oids::organization_name(), organization, false));
    }
    if let Some(unit) = subject.organizational_unit.as_deref().filter(|value| !value.is_empty()) {
        attributes.push((Oid::from_dotted("2.5.4.11")?, unit, false));
    }
    attributes.push((oids::common_name(), &subject.common_name, false));
    if let Some(email) = subject.email_address.as_deref().filter(|value| !value.is_empty()) {
        attributes.push((Oid::from_dotted("1.2.840.113549.1.9.1")?, email, true));
    }

    let mut writer = Writer::new();
    writer.sequence(|sequence| {
        for (oid, value, printable) in attributes {
            sequence.set(|set| {
                set.sequence(|atv| {
                    atv.write_oid(&oid);
                    if printable {
                        // PrintableString covers the ASCII values validated upstream;
                        // anything else falls back to UTF8String instead of being lost.
                        if atv.write_printable(value).is_err() {
                            atv.write_utf8(value);
                        }
                    }
                    else {
                        atv.write_utf8(value);
                    }
                });
            });
        }
    });
    Ok(writer.finish())
}

fn key_usage_der(usages: &[KeyUsage]) -> Vec<u8> {
    let mut byte = 0u8;
    let mut highest = 0u8;
    for usage in usages {
        let bit = usage.bit();
        byte |= 1u8 << (7 - bit);
        highest = highest.max(bit);
    }
    let unused = 7 - highest;
    let mut writer = Writer::new();
    writer.write_bitstring(&[byte], unused);
    writer.finish()
}

fn extensions_der(sans: &SanSet, usages: &[KeyUsage], extended: &[ExtendedKeyUsage]) -> Vec<u8> {
    let mut entries: Vec<(Oid, Vec<u8>)> = Vec::new();

    if !sans.is_empty() {
        let mut san = Writer::new();
        san.sequence(|sequence| {
            for name in &sans.dns {
                sequence.context_primitive(2, name.as_bytes());
            }
            for email in &sans.emails {
                sequence.context_primitive(1, email.as_bytes());
            }
            for uri in &sans.uris {
                sequence.context_primitive(6, uri.as_bytes());
            }
            for ip in &sans.ips {
                if let Ok(address) = ip.parse::<IpAddr>() {
                    match address {
                        IpAddr::V4(address) => sequence.context_primitive(7, &address.octets()),
                        IpAddr::V6(address) => sequence.context_primitive(7, &address.octets()),
                    }
                }
            }
        });
        entries.push((oids::subject_alt_name(), san.finish()));
    }

    if !usages.is_empty() {
        entries.push((oids::key_usage(), key_usage_der(usages)));
    }

    if !extended.is_empty() {
        let mut eku = Writer::new();
        eku.sequence(|list| {
            for usage in extended {
                list.write_oid(&usage.oid());
            }
        });
        entries.push((oids::extended_key_usage(), eku.finish()));
    }

    let mut list = Writer::new();
    list.sequence(|outer| {
        for (oid, value) in entries {
            outer.sequence(|ext| {
                ext.write_oid(&oid);
                ext.write_octetstring(&value);
            });
        }
    });
    list.finish()
}

fn certification_request_info(subject: &SubjectFields, public_key: &PublicKey, extensions: &[u8]) -> DerResult<Vec<u8>> {
    let name = name_der(subject)?;
    let mut writer = Writer::new();
    writer.sequence(|cri| {
        cri.write_u64(0);
        cri.write_raw(&name);
        cri.write_raw(&public_key.to_der());
        cri.context(0, |attributes| {
            attributes.sequence(|attribute| {
                attribute.write_oid(&oids::extension_request());
                attribute.set(|values| {
                    values.write_raw(extensions);
                });
            });
        });
    });
    Ok(writer.finish())
}

/// Build a signed PKCS#10 DER request for the given subject, SANs, and usages.
pub fn create_with(
    key: &CsrKey,
    subject: &SubjectFields,
    sans: &SanSet,
    usages: &[KeyUsage],
    extended: &[ExtendedKeyUsage],
) -> crate::Result<Vec<u8>> {
    let extensions = extensions_der(sans, usages, extended);
    let cri = certification_request_info(subject, &key.public_key(), &extensions)
        .map_err(|error| crate::Error::new(crate::ErrorKind::Internal { detail: format!("CSR subject cannot be encoded: {error}") }))?;
    let signature = key.sign(&cri);
    let algorithm = key.algorithm().signature_algorithm();
    let mut writer = Writer::new();
    writer.sequence(|csr| {
        csr.write_raw(&cri);
        csr.write_raw(&algorithm.to_der());
        csr.write_bitstring(&signature, 0);
    });
    Ok(writer.finish())
}

/// Build a signed PKCS#10 DER request for the given names with the historical
/// server-auth defaults. Kept for the issuance flow, which always uses P-256.
pub fn create(signing_key: &SigningKey, common_name: &str, dns_names: &[String]) -> Vec<u8> {
    let key = CsrKey::P256(signing_key.clone());
    let subject = SubjectFields { common_name: common_name.to_owned(), ..SubjectFields::default() };
    let sans = SanSet { dns: dns_names.to_vec(), ..SanSet::default() };
    let usages = [KeyUsage::DigitalSignature, KeyUsage::KeyEncipherment];
    let extended = [ExtendedKeyUsage::ServerAuth];
    create_with(&key, &subject, &sans, &usages, &extended).expect("P-256 request encoding is infallible for validated input")
}

/// Parse a PKCS#10 request and verify its self-signature.
pub fn parse_and_verify(der: &[u8]) -> DerResult<CsrInfo<'_>> {
    let mut reader = Reader::new(der);
    let outer = reader.expect(Tag::SEQUENCE)?;
    reader.expect_end()?;
    let mut body = outer.reader();
    let cri = body.expect_number(Tag::SEQUENCE)?;
    let cri_element = &outer.value[cri.offset..body.position()];
    let algorithm = SignatureAlgorithm::parse(&mut body)?;
    let signature = body.expect_bitstring()?;
    if signature.unused_bits != 0 || !matches!(algorithm, SignatureAlgorithm::EcdsaSha256 | SignatureAlgorithm::EcdsaSha384) {
        return Err(DerError::new(DerErrorKind::MalformedContent, cri.offset));
    }

    let mut cri_reader = cri.reader();
    let version = cri_reader.expect_u64()?;
    if version != 0 {
        return Err(DerError::new(DerErrorKind::MalformedContent, cri.offset));
    }
    let subject = Name::parse(&mut cri_reader)?;
    let public_key = PublicKey::parse(&mut cri_reader)?;
    let mut dns_names = Vec::new();
    let mut ip_addresses = Vec::new();
    let mut emails = Vec::new();
    let mut uris = Vec::new();
    if cri_reader.remaining() > 0 {
        let attributes = cri_reader.expect_context(0, true)?;
        let mut attribute_reader = attributes.reader();
        while !attribute_reader.is_empty() {
            let attribute = attribute_reader.expect(Tag::SEQUENCE)?;
            let mut item = attribute.reader();
            let oid = item.expect_oid()?;
            if oid.dotted() != "1.2.840.113549.1.9.14" {
                continue;
            }
            let values = item.expect(Tag::SET)?;
            let mut values_reader = values.reader();
            while !values_reader.is_empty() {
                let ext_list = values_reader.expect(Tag::SEQUENCE)?;
                let mut ext_reader = ext_list.reader();
                while !ext_reader.is_empty() {
                    let extension = ext_reader.expect(Tag::SEQUENCE)?;
                    let mut ext_item = extension.reader();
                    let ext_oid = ext_item.expect_oid()?;
                    if ext_oid.dotted() != "2.5.29.17" {
                        continue;
                    }
                    let _critical = if ext_item.peek_tag()? == Tag::BOOLEAN { ext_item.expect_boolean()? } else { false };
                    let value = ext_item.expect_octetstring()?;
                    let mut san_reader = Reader::new(value);
                    let names = san_reader.expect(Tag::SEQUENCE)?;
                    let mut name_reader = names.reader();
                    while !name_reader.is_empty() {
                        let entry = name_reader.read_tlv()?;
                        if entry.tag == Tag::context(2, false) {
                            dns_names.push(entry.text()?.to_ascii_lowercase());
                        }
                        else if entry.tag == Tag::context(1, false) {
                            emails.push(entry.text()?.to_owned());
                        }
                        else if entry.tag == Tag::context(6, false) {
                            uris.push(entry.text()?.to_owned());
                        }
                        else if entry.tag == Tag::context(7, false)
                            && let Some(address) = ip_from_bytes(entry.value)
                        {
                            ip_addresses.push(address);
                        }
                    }
                }
            }
        }
    }

    let signature = match algorithm {
        SignatureAlgorithm::EcdsaSha256 => {
            Signature::from_der(signature.bytes).map_err(|_| DerError::new(DerErrorKind::MalformedContent, cri.offset))?
        }
        SignatureAlgorithm::EcdsaSha384 => {
            let p384_verifying = verifying_key_for_p384(&public_key)?;
            let signature =
                p384::ecdsa::Signature::from_der(signature.bytes).map_err(|_| DerError::new(DerErrorKind::MalformedContent, cri.offset))?;
            p384_verifying.verify(cri_element, &signature).map_err(|_| DerError::new(DerErrorKind::MalformedContent, cri.offset))?;
            return Ok(CsrInfo { subject, public_key, dns_names, ip_addresses, emails, uris, cri: cri_element });
        }
        _ => return Err(DerError::new(DerErrorKind::MalformedContent, cri.offset)),
    };
    let verifying = verifying_key_for(&public_key)?;
    verifying.verify(cri_element, &signature).map_err(|_| DerError::new(DerErrorKind::MalformedContent, cri.offset))?;
    Ok(CsrInfo { subject, public_key, dns_names, ip_addresses, emails, uris, cri: cri_element })
}

fn ip_from_bytes(bytes: &[u8]) -> Option<String> {
    match bytes.len() {
        4 => Some(IpAddr::from([bytes[0], bytes[1], bytes[2], bytes[3]]).to_string()),
        16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(bytes);
            Some(IpAddr::from(octets).to_string())
        }
        _ => None,
    }
}

fn verifying_key_for(public_key: &PublicKey) -> DerResult<VerifyingKey> {
    match public_key {
        PublicKey::Ec { curve: EcCurve::P256, point } => {
            VerifyingKey::from_sec1_bytes(point).map_err(|_| DerError::new(DerErrorKind::MalformedContent, 0))
        }
        _ => Err(DerError::new(DerErrorKind::MalformedContent, 0)),
    }
}

fn verifying_key_for_p384(public_key: &PublicKey) -> DerResult<p384::ecdsa::VerifyingKey> {
    match public_key {
        PublicKey::Ec { curve: EcCurve::P384, point } => {
            p384::ecdsa::VerifyingKey::from_sec1_bytes(point).map_err(|_| DerError::new(DerErrorKind::MalformedContent, 0))
        }
        _ => Err(DerError::new(DerErrorKind::MalformedContent, 0)),
    }
}

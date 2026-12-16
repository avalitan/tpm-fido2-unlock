use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use openssl::{
    bn::{BigNum, BigNumContext},
    ec::{EcGroup, EcKey, EcPoint},
    nid::Nid,
    sha::sha256,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::Read,
    path::Path,
};
use zeroize::Zeroize;

pub fn decode(value: &str) -> Result<Vec<u8>> {
    STANDARD.decode(value).context("invalid base64")
}

pub fn read_json<T: DeserializeOwned>(path: &Path, limit: usize) -> Result<T> {
    let mut buffer = Vec::new();
    File::open(path)?
        .take((limit + 1) as u64)
        .read_to_end(&mut buffer)?;
    ensure!(buffer.len() <= limit, "oversized JSON");
    Ok(serde_json::from_slice(&buffer)?)
}

fn validate_rp(rp: &str) -> Result<()> {
    ensure!(
        (1..=253).contains(&rp.chars().count()) && !rp.contains(['\n', '\r', '\0']),
        "invalid RP"
    );
    Ok(())
}

pub fn credential(value: &str) -> Result<Vec<u8>> {
    let value = decode(value)?;
    ensure!(
        (1..=1024).contains(&value.len()),
        "invalid credential length"
    );
    Ok(value)
}

pub fn es256(value: &str) -> Result<[u8; 64]> {
    // Canonical COSE EC2 key: {1:2, 3:-7, -1:1, -2:x, -3:y}.
    let raw = decode(value)?;
    let prefix = [0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 0x20];
    ensure!(
        raw.len() == 77 && raw.starts_with(&prefix) && raw[42..45] == [0x22, 0x58, 0x20],
        "expected canonical ES256 key"
    );
    let mut coords = [0; 64];
    coords[..32].copy_from_slice(&raw[10..42]);
    coords[32..].copy_from_slice(&raw[45..]);
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let mut point = EcPoint::new(&group)?;
    let mut context = BigNumContext::new()?;
    let x = BigNum::from_slice(&coords[..32])?;
    let y = BigNum::from_slice(&coords[32..])?;
    point.set_affine_coordinates_gfp(&group, &x, &y, &mut context)?;
    EcKey::from_public_key(&group, &point)?.check_key()?;
    Ok(coords)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    // Field order matches Python's JSON sort_keys=True.
    pub credential: String,
    pub presence: bool,
    pub public_key: String,
    pub rp: String,
    pub version: u8,
}

impl Identity {
    pub fn fingerprint(&self) -> Result<[u8; 32]> {
        ensure!(self.version == 1, "unsupported identity");
        validate_rp(&self.rp)?;
        credential(&self.credential)?;
        es256(&self.public_key)?;
        let json = serde_json::to_string(self)?;
        // Python defaults to ensure_ascii=True, with UTF-16 surrogate escapes.
        let mut canonical = String::new();
        for ch in json.chars() {
            if ch.is_ascii() && ch != '\u{7f}' {
                canonical.push(ch);
            } else {
                for unit in ch.encode_utf16(&mut [0; 2]) {
                    use std::fmt::Write as _;
                    write!(canonical, "\\u{unit:04x}")?;
                }
            }
        }
        Ok(sha256(canonical.as_bytes()))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityEntry {
    name: String,
    pub identity: Identity,
    pub bundle: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    version: u8,
    pub keys: Vec<IdentityEntry>,
}

impl Policy {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == 1 && (1..=16).contains(&self.keys.len()),
            "invalid identity policy"
        );
        let mut names = HashSet::new();
        let mut digests = HashSet::new();
        for entry in &self.keys {
            ensure!(
                (1..=64).contains(&entry.name.len())
                    && entry
                        .name
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
                    && names.insert(&entry.name),
                "invalid or duplicate key name"
            );
            ensure!(
                entry.bundle.starts_with('/') && !entry.bundle.contains(['\n', '\r', '\0']),
                "invalid bundle path"
            );
            ensure!(
                digests.insert(entry.identity.fingerprint()?),
                "duplicate identity"
            );
        }
        Ok(())
    }
}

#[derive(Deserialize)]
pub struct Parameters {
    version: u8,
    pub rp: String,
    pub credential: String,
    pub public_key: String,
    identity: String,
    pub salt: String,
    presence: bool,
    pin: bool,
    uv: bool,
}

impl Parameters {
    pub fn validate(&self, fingerprint: &[u8; 32]) -> Result<()> {
        ensure!(
            self.version == 2 && self.presence && !self.pin && !self.uv,
            "invalid interaction policy"
        );
        validate_rp(&self.rp)?;
        credential(&self.credential)?;
        es256(&self.public_key)?;
        let salt = zeroize::Zeroizing::new(decode(&self.salt)?);
        ensure!(salt.len() == 32, "invalid salt size");
        let expected = fingerprint
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        ensure!(
            self.identity == expected,
            "bundle belongs to a different identity"
        );
        Ok(())
    }
}

impl Drop for Parameters {
    fn drop(&mut self) {
        self.salt.zeroize();
        self.credential.zeroize();
    }
}

#[derive(Deserialize)]
pub struct Approval {
    pub approved: String,
    pub signature: String,
}

#[derive(Deserialize)]
pub struct Bundle {
    pub version: u8,
    pub epoch: u64,
    pub index: u32,
    pub parent: u32,
    pub public: String,
    pub private: String,
    pub authority: String,
    pub approvals: Vec<Approval>,
    pub pcrs: String,
    pub nonce: String,
    pub envelope: String,
    pub policy_ref_encoding: Option<String>,
}

impl Bundle {
    pub fn policy_ref(&self) -> Result<Vec<u8>> {
        ensure!(self.version == 2, "expected a guarded UKI bundle");
        let mut reference = b"tpm-fido2-unlock/uki-v2/epoch/".to_vec();
        reference.extend(self.epoch.to_be_bytes());
        match self.policy_ref_encoding.as_deref() {
            None => Ok(reference),
            Some("sha256") => Ok(sha256(&reference).to_vec()),
            _ => anyhow::bail!("unsupported policy reference encoding"),
        }
    }
}

#[derive(Deserialize)]
pub struct BundleSet {
    pub version: u8,
    pub index: u32,
    pub bundles: HashMap<String, Bundle>,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub enum BundleFile {
    Set(BundleSet),
    Single(Bundle),
}

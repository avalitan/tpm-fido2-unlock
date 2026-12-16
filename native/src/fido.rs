use crate::format::{Identity, Parameters, credential, decode, es256};
use anyhow::{Result, anyhow, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use libc::{c_char, c_int, c_void};
use openssl::{rand::rand_bytes, sha::sha256};
use std::{
    ffi::{CStr, CString},
    ptr::{NonNull, null},
    slice, thread,
    time::Duration,
};
use zeroize::Zeroizing;

const ES256: c_int = -7;
const HMAC_SECRET: c_int = 0x01;
const OPT_FALSE: c_int = 1;
const OPT_TRUE: c_int = 2;
const DISABLE_U2F_FALLBACK: c_int = 0x02;
const DOMAIN: &[u8] = b"tpm-fido2-unlock/identity/v1\0";

#[repr(C)]
struct Device {
    _opaque: [u8; 0],
}
#[repr(C)]
struct DeviceInfo {
    _opaque: [u8; 0],
}
#[repr(C)]
struct Assertion {
    _opaque: [u8; 0],
}
#[repr(C)]
struct PublicKey {
    _opaque: [u8; 0],
}

#[link(name = "fido2")]
unsafe extern "C" {
    fn fido_init(flags: c_int);
    fn fido_dev_new() -> *mut Device;
    fn fido_dev_free(dev: *mut *mut Device);
    fn fido_dev_open(dev: *mut Device, path: *const c_char) -> c_int;
    fn fido_dev_close(dev: *mut Device) -> c_int;
    fn fido_dev_is_fido2(dev: *const Device) -> bool;
    fn fido_dev_set_timeout(dev: *mut Device, ms: c_int) -> c_int;
    fn fido_dev_info_new(count: usize) -> *mut DeviceInfo;
    fn fido_dev_info_free(info: *mut *mut DeviceInfo, count: usize);
    fn fido_dev_info_manifest(info: *mut DeviceInfo, count: usize, found: *mut usize) -> c_int;
    fn fido_dev_info_ptr(info: *const DeviceInfo, index: usize) -> *const DeviceInfo;
    fn fido_dev_info_path(info: *const DeviceInfo) -> *const c_char;
    fn fido_assert_new() -> *mut Assertion;
    fn fido_assert_free(assertion: *mut *mut Assertion);
    fn fido_assert_set_rp(assertion: *mut Assertion, rp: *const c_char) -> c_int;
    fn fido_assert_set_clientdata_hash(
        assertion: *mut Assertion,
        data: *const u8,
        len: usize,
    ) -> c_int;
    fn fido_assert_allow_cred(assertion: *mut Assertion, id: *const u8, len: usize) -> c_int;
    fn fido_assert_set_up(assertion: *mut Assertion, value: c_int) -> c_int;
    fn fido_assert_set_uv(assertion: *mut Assertion, value: c_int) -> c_int;
    fn fido_assert_set_extensions(assertion: *mut Assertion, flags: c_int) -> c_int;
    fn fido_assert_set_hmac_salt(assertion: *mut Assertion, salt: *const u8, len: usize) -> c_int;
    fn fido_dev_get_assert(
        dev: *mut Device,
        assertion: *mut Assertion,
        pin: *const c_char,
    ) -> c_int;
    fn fido_assert_count(assertion: *const Assertion) -> usize;
    fn fido_assert_flags(assertion: *const Assertion, index: usize) -> u8;
    fn fido_assert_id_ptr(assertion: *const Assertion, index: usize) -> *const u8;
    fn fido_assert_id_len(assertion: *const Assertion, index: usize) -> usize;
    fn fido_assert_hmac_secret_ptr(assertion: *const Assertion, index: usize) -> *const u8;
    fn fido_assert_hmac_secret_len(assertion: *const Assertion, index: usize) -> usize;
    fn fido_assert_verify(
        assertion: *const Assertion,
        index: usize,
        alg: c_int,
        key: *const c_void,
    ) -> c_int;
    fn es256_pk_new() -> *mut PublicKey;
    fn es256_pk_free(key: *mut *mut PublicKey);
    fn es256_pk_from_ptr(key: *mut PublicKey, coords: *const c_void, len: usize) -> c_int;
}

fn check(status: c_int) -> Result<()> {
    ensure!(status == 0, "FIDO operation failed ({status})");
    Ok(())
}

pub struct Token {
    handle: NonNull<Device>,
    opened: bool,
}

impl Token {
    pub fn open(path: &str) -> Result<Self> {
        unsafe {
            fido_init(DISABLE_U2F_FALLBACK);
        }
        let path = select_device(path)?;
        let mut token = Self {
            handle: NonNull::new(unsafe { fido_dev_new() })
                .ok_or_else(|| anyhow!("FIDO allocation"))?,
            opened: false,
        };
        unsafe {
            check(fido_dev_open(token.handle.as_ptr(), path.as_ptr()))?;
            token.opened = true;
            ensure!(
                fido_dev_is_fido2(token.handle.as_ptr()),
                "expected CTAP2 authenticator"
            );
            check(fido_dev_set_timeout(token.handle.as_ptr(), 20_000))?;
        }
        Ok(token)
    }

    pub fn prove(&mut self, identity: &Identity) -> Result<[u8; 32]> {
        let fingerprint = identity.fingerprint()?;
        let digest = challenge(b"proof", &fingerprint)?;
        self.assert(
            &identity.rp,
            &identity.credential,
            &identity.public_key,
            &digest,
            identity.presence,
            None,
        )?;
        Ok(fingerprint)
    }

    pub fn unlock(&mut self, params: &Parameters, proof: &[u8; 32]) -> Result<Zeroizing<String>> {
        params.validate(proof)?;
        let salt = Zeroizing::new(decode(&params.salt)?);
        let assertion = self.assert(
            &params.rp,
            &params.credential,
            &params.public_key,
            &challenge(b"unlock", &[])?,
            true,
            Some(&salt),
        )?;
        let assertion = assertion.0.as_ptr();
        unsafe {
            // Access the result only after verifying the signed authenticator data.
            let output = fido_assert_hmac_secret_ptr(assertion, 0);
            let len = fido_assert_hmac_secret_len(assertion, 0);
            ensure!(
                !output.is_null() && len == 32,
                "unexpected hmac-secret output"
            );
            Ok(Zeroizing::new(
                STANDARD.encode(slice::from_raw_parts(output, len)),
            ))
        }
    }

    fn assert(
        &mut self,
        rp: &str,
        id: &str,
        public: &str,
        digest: &[u8; 32],
        presence: bool,
        salt: Option<&[u8]>,
    ) -> Result<OwnedAssertion> {
        let rp = CString::new(rp)?;
        let id = Zeroizing::new(credential(id)?);
        let coords = es256(public)?;
        let assertion = OwnedAssertion(
            NonNull::new(unsafe { fido_assert_new() })
                .ok_or_else(|| anyhow!("FIDO assertion allocation"))?,
        );
        let key = OwnedKey(
            NonNull::new(unsafe { es256_pk_new() })
                .ok_or_else(|| anyhow!("FIDO key allocation"))?,
        );
        let raw = assertion.0.as_ptr();
        unsafe {
            check(es256_pk_from_ptr(
                key.0.as_ptr(),
                coords.as_ptr().cast(),
                coords.len(),
            ))?;
            check(fido_assert_set_rp(raw, rp.as_ptr()))?;
            check(fido_assert_set_clientdata_hash(
                raw,
                digest.as_ptr(),
                digest.len(),
            ))?;
            check(fido_assert_allow_cred(raw, id.as_ptr(), id.len()))?;
            check(fido_assert_set_up(
                raw,
                if presence { OPT_TRUE } else { OPT_FALSE },
            ))?;
            check(fido_assert_set_uv(raw, OPT_FALSE))?;
            if let Some(salt) = salt {
                check(fido_assert_set_extensions(raw, HMAC_SECRET))?;
                check(fido_assert_set_hmac_salt(raw, salt.as_ptr(), salt.len()))?;
            }
            check(fido_dev_get_assert(self.handle.as_ptr(), raw, null()))?;
            ensure!(fido_assert_count(raw) == 1, "unexpected assertion count");
            let returned = fido_assert_id_ptr(raw, 0);
            let len = fido_assert_id_len(raw, 0);
            ensure!(
                len == id.len()
                    && !returned.is_null()
                    && slice::from_raw_parts(returned, len) == id.as_slice(),
                "unexpected assertion credential"
            );
            let flags = fido_assert_flags(raw, 0);
            ensure!(
                flags & 0x40 == 0 && (!presence || flags & 0x01 != 0),
                "unexpected assertion flags"
            );
            check(fido_assert_verify(raw, 0, ES256, key.0.as_ptr().cast()))?;
        }
        Ok(assertion)
    }
}

impl Drop for Token {
    fn drop(&mut self) {
        unsafe {
            let mut handle = self.handle.as_ptr();
            if self.opened {
                fido_dev_close(handle);
            }
            fido_dev_free(&mut handle);
        }
    }
}

struct OwnedAssertion(NonNull<Assertion>);
impl Drop for OwnedAssertion {
    fn drop(&mut self) {
        unsafe { fido_assert_free(&mut self.0.as_ptr()) };
    }
}

struct OwnedKey(NonNull<PublicKey>);
impl Drop for OwnedKey {
    fn drop(&mut self) {
        unsafe { es256_pk_free(&mut self.0.as_ptr()) };
    }
}

struct Manifest(NonNull<DeviceInfo>);
impl Drop for Manifest {
    fn drop(&mut self) {
        unsafe { fido_dev_info_free(&mut self.0.as_ptr(), 2) };
    }
}

fn select_device(path: &str) -> Result<CString> {
    if path != "auto" {
        ensure!(
            path.starts_with("/dev/") && !path.contains(['\n', '\r', '\0']),
            "invalid FIDO device path"
        );
        return Ok(CString::new(path)?);
    }
    for _ in 0..40 {
        let manifest = Manifest(
            NonNull::new(unsafe { fido_dev_info_new(2) })
                .ok_or_else(|| anyhow!("FIDO discovery allocation"))?,
        );
        let mut count = 0;
        unsafe {
            check(fido_dev_info_manifest(manifest.0.as_ptr(), 2, &mut count))?;
            ensure!(count <= 1, "multiple authenticators");
            if count == 1 {
                let info = fido_dev_info_ptr(manifest.0.as_ptr(), 0);
                ensure!(!info.is_null(), "missing authenticator");
                let path = fido_dev_info_path(info);
                ensure!(!path.is_null(), "missing device path");
                let path = CStr::from_ptr(path);
                ensure!(
                    path.to_bytes().starts_with(b"/dev/"),
                    "invalid detected path"
                );
                return Ok(path.to_owned());
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
    Err(anyhow!("no FIDO2 authenticator"))
}

fn challenge(purpose: &[u8], binding: &[u8]) -> Result<[u8; 32]> {
    let mut random = [0; 32];
    rand_bytes(&mut random)?;
    Ok(sha256(&[DOMAIN, purpose, b"\0", binding, &random].concat()))
}

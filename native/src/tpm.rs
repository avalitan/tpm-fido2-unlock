use crate::format::{Bundle, BundleFile, Parameters, decode};
use anyhow::{Result, anyhow, ensure};
use openssl::{
    pkey::PKey,
    sha::sha256,
    symm::{Cipher, decrypt_aead},
};
use std::{
    ffi::CStr,
    ptr::{NonNull, null, null_mut},
};
use tss_esapi_sys::*;
use zeroize::{Zeroize, Zeroizing};

const NONE: ESYS_TR = ESYS_TR_NONE;
const PASSWORD: ESYS_TR = ESYS_TR_PASSWORD;
const SHA256: u16 = 0x000b;
const NULL_ALG: u16 = 0x0010;
const AAD: &[u8] = b"nixos-trial/fido2-envelope/v1";

fn check(rc: TSS2_RC) -> Result<()> {
    ensure!(rc == 0, "TPM operation failed ({rc:#x})");
    Ok(())
}

struct Allocation<T>(NonNull<T>);

impl<T> Allocation<T> {
    fn new(call: impl FnOnce(*mut *mut T) -> TSS2_RC) -> Result<Self> {
        let mut output = null_mut();
        check(call(&mut output))?;
        Ok(Self(
            NonNull::new(output).ok_or_else(|| anyhow!("TPM returned no output"))?,
        ))
    }

    fn as_ptr(&self) -> *const T {
        self.0.as_ptr()
    }

    fn get(&self) -> &T {
        // ESAPI returned an owned initialized object valid until Esys_Free.
        unsafe { self.0.as_ref() }
    }
}

impl<T> Drop for Allocation<T> {
    fn drop(&mut self) {
        unsafe { Esys_Free(self.0.as_ptr().cast()) }
    }
}

pub struct Tpm {
    esys: *mut ESYS_CONTEXT,
    device: *mut TSS2_TCTI_CONTEXT,
    transient: Vec<ESYS_TR>,
}

impl Tpm {
    pub fn open() -> Result<Self> {
        Self::connect(c"device:/dev/tpmrm0")
    }

    pub(crate) fn connect(config: &CStr) -> Result<Self> {
        let mut result = Self {
            esys: null_mut(),
            device: null_mut(),
            transient: Vec::new(),
        };
        // Both contexts are owned by this object and finalized in reverse order.
        unsafe {
            check(Tss2_TctiLdr_Initialize(config.as_ptr(), &mut result.device))?;
            check(Esys_Initialize(&mut result.esys, result.device, null_mut()))?;
        }
        Ok(result)
    }

    fn resolve_handle(&self, handle: u32) -> Result<ESYS_TR> {
        let mut out = NONE;
        unsafe {
            check(Esys_TR_FromTPMPublic(
                self.esys, handle, NONE, NONE, NONE, &mut out,
            ))?;
        }
        Ok(out)
    }

    fn epoch(&self, index: u32) -> Result<u64> {
        let index = self.resolve_handle(index)?;
        let value = Allocation::new(|out| unsafe {
            Esys_NV_Read(self.esys, index, index, PASSWORD, NONE, NONE, 8, 0, out)
        })?;
        ensure!(value.get().size == 8, "invalid epoch counter size");
        Ok(u64::from_be_bytes(value.get().buffer[..8].try_into()?))
    }

    pub fn select(&self, bundle: BundleFile) -> Result<Bundle> {
        match bundle {
            BundleFile::Single(bundle) => {
                ensure!(bundle.version == 2, "unsupported guarded bundle");
                Ok(bundle)
            }
            BundleFile::Set(mut set) => {
                ensure!(
                    set.version == 3 && (1..=2).contains(&set.bundles.len()),
                    "invalid epoch set"
                );
                let epoch = self.epoch(set.index)?;
                let selected = set
                    .bundles
                    .remove(&epoch.to_string())
                    .ok_or_else(|| anyhow!("epoch unavailable"))?;
                ensure!(
                    selected.version == 2 && selected.epoch == epoch && selected.index == set.index,
                    "invalid selected epoch"
                );
                Ok(selected)
            }
        }
    }

    pub fn recover(&mut self, bundle: &Bundle) -> Result<Parameters> {
        // The signed UKI profile must always bind PCR4, PCR7 and PCR11.
        ensure!(
            bundle.pcrs == "sha256:4,7,11",
            "unexpected guarded PCR selection"
        );
        let parent = self.resolve_handle(bundle.parent)?;
        let index = self.resolve_handle(bundle.index)?;
        let reference = bundle.policy_ref()?;
        let policy_ref = digest(&reference)?;
        let signer_pem = authority_public(&bundle.authority)?;
        let object_public = unmarshal_public(&decode(&bundle.public)?)?;
        let object_private = unmarshal_private(&decode(&bundle.private)?)?;

        let mut signer = NONE;
        let mut auth = NONE;
        let mut object = NONE;
        // TSS structures here are C data. Each initialized union is used with
        // the matching TPM algorithm, and ESAPI owns any returned allocations.
        unsafe {
            check(Esys_LoadExternal(
                self.esys,
                NONE,
                NONE,
                NONE,
                null(),
                &signer_pem,
                ESYS_TR_RH_OWNER,
                &mut signer,
            ))?;
            self.transient.push(signer);
            let name = Allocation::new(|out| Esys_TR_GetName(self.esys, signer, out))?;
            let symmetric = TPMT_SYM_DEF {
                algorithm: NULL_ALG,
                keyBits: std::mem::zeroed(),
                mode: std::mem::zeroed(),
            };
            check(Esys_StartAuthSession(
                self.esys,
                NONE,
                NONE,
                NONE,
                NONE,
                NONE,
                null(),
                1,
                &symmetric,
                SHA256,
                &mut auth,
            ))?; // TPM2_SE_POLICY
            self.transient.push(auth);

            check(Esys_PolicyPCR(
                self.esys,
                auth,
                NONE,
                NONE,
                NONE,
                &digest(&[])?,
                &selection(&[4, 7, 11]),
            ))?;
            let approved = Allocation::new(|out| {
                Esys_PolicyGetDigest(self.esys, auth, NONE, NONE, NONE, out)
            })?;
            ensure!(approved.get().size == 32, "unexpected policy digest size");
            let current = &approved.get().buffer[..32];
            let mut matching = None;
            for candidate in &bundle.approvals {
                if decode(&candidate.approved)? == current && matching.is_none() {
                    matching = Some(candidate);
                }
            }
            let approval = matching.ok_or_else(|| anyhow!("boot measurements are not approved"))?;
            let signature = signature(&decode(&approval.signature)?)?;
            let signed_digest = digest(&sha256(&[current, &reference].concat()))?;
            let ticket = Allocation::new(|out| {
                Esys_VerifySignature(
                    self.esys,
                    signer,
                    NONE,
                    NONE,
                    NONE,
                    &signed_digest,
                    &signature,
                    out,
                )
            })?;
            check(Esys_FlushContext(self.esys, signer))?;
            self.transient.remove(0);
            check(Esys_Load(
                self.esys,
                parent,
                PASSWORD,
                NONE,
                NONE,
                &object_private,
                &object_public,
                &mut object,
            ))?;
            self.transient.push(object);
            check(Esys_PolicyAuthorize(
                self.esys,
                auth,
                NONE,
                NONE,
                NONE,
                approved.as_ptr(),
                &policy_ref,
                name.as_ptr(),
                ticket.as_ptr(),
            ))?;
            check(Esys_PolicyNV(
                self.esys,
                index,
                index,
                auth,
                PASSWORD,
                NONE,
                NONE,
                &digest(&bundle.epoch.to_be_bytes())?,
                0,
                0,
            ))?; // TPM2_EO_EQ
            let phase = digest(&sha256(&[0; 32]))?;
            check(Esys_PolicyPCR(
                self.esys,
                auth,
                NONE,
                NONE,
                NONE,
                &phase,
                &selection(&[15]),
            ))?;
            check(Esys_PolicyCommandCode(
                self.esys,
                auth,
                NONE,
                NONE,
                NONE,
                0x0000_015e,
            ))?; // TPM2_CC_Unseal
            let mut key =
                Allocation::new(|out| Esys_Unseal(self.esys, object, auth, NONE, NONE, out))?;
            let key_data = key.0.as_mut();
            let key_len = usize::from(key_data.size);
            let wrapping_key =
                Zeroizing::new(key_data.buffer[..key_len.min(key_data.buffer.len())].to_vec());
            key_data.buffer.zeroize();
            ensure!(key_len == 32, "invalid wrapping key size");
            let nonce = decode(&bundle.nonce)?;
            let envelope = decode(&bundle.envelope)?;
            ensure!(
                nonce.len() == 12 && envelope.len() >= 16,
                "invalid envelope"
            );
            let (ciphertext, tag) = envelope.split_at(envelope.len() - 16);
            let plaintext = Zeroizing::new(decrypt_aead(
                Cipher::aes_256_gcm(),
                &wrapping_key,
                Some(&nonce),
                AAD,
                ciphertext,
                tag,
            )?);
            Ok(serde_json::from_slice(&plaintext)?)
        }
    }

    pub fn close_phase(&mut self) -> Result<()> {
        // The active guarded profile always closes PCR15.
        let mut values: TPML_DIGEST_VALUES = unsafe { std::mem::zeroed() };
        values.count = 1;
        values.digests[0].hashAlg = SHA256;
        values.digests[0].digest.sha256 = sha256(b"nixos-trial/combined-unlock/closed/v1");
        unsafe {
            check(Esys_PCR_Extend(
                self.esys,
                ESYS_TR_PCR15,
                PASSWORD,
                NONE,
                NONE,
                &values,
            ))
        }
    }
}

impl Drop for Tpm {
    fn drop(&mut self) {
        unsafe {
            if !self.esys.is_null() {
                for handle in self.transient.drain(..).rev() {
                    Esys_FlushContext(self.esys, handle);
                }
                Esys_Finalize(&mut self.esys);
            }
            if !self.device.is_null() {
                Tss2_TctiLdr_Finalize(&mut self.device);
            }
        }
    }
}

fn digest(bytes: &[u8]) -> Result<TPM2B_DIGEST> {
    let mut value: TPM2B_DIGEST = unsafe { std::mem::zeroed() };
    ensure!(bytes.len() <= value.buffer.len(), "oversized TPM digest");
    value.size = bytes.len().try_into()?;
    value.buffer[..bytes.len()].copy_from_slice(bytes);
    Ok(value)
}

fn selection(indices: &[u8]) -> TPML_PCR_SELECTION {
    let mut value: TPML_PCR_SELECTION = unsafe { std::mem::zeroed() };
    value.count = 1;
    let bank = &mut value.pcrSelections[0];
    bank.hash = SHA256;
    bank.sizeofSelect = 3;
    for &pcr in indices {
        bank.pcrSelect[usize::from(pcr / 8)] |= 1 << (pcr % 8);
    }
    value
}

fn authority_public(pem: &str) -> Result<TPM2B_PUBLIC> {
    let rsa = PKey::public_key_from_pem(pem.as_bytes())?.rsa()?;
    let modulus = rsa.n().to_vec();
    let bits = u16::try_from(rsa.n().num_bits())?;
    let exponent = rsa.e().to_vec_padded(4)?;
    let exponent = u32::from_be_bytes(exponent.as_slice().try_into()?);
    // Match TPM2B_PUBLIC.from_pem in the enrollment tool byte for byte.
    let mut area = Vec::new();
    area.extend(1u16.to_be_bytes()); // RSA
    area.extend(SHA256.to_be_bytes());
    area.extend(0x0006_0040u32.to_be_bytes()); // decrypt, sign, userWithAuth
    area.extend(0u16.to_be_bytes()); // empty authPolicy
    area.extend(NULL_ALG.to_be_bytes()); // no symmetric algorithm
    area.extend(NULL_ALG.to_be_bytes()); // no default signing scheme
    area.extend(bits.to_be_bytes());
    area.extend((if exponent == 65537 { 0 } else { exponent }).to_be_bytes());
    area.extend(u16::try_from(modulus.len())?.to_be_bytes());
    area.extend(modulus);
    let mut data = u16::try_from(area.len())?.to_be_bytes().to_vec();
    data.extend(area);
    unmarshal_public(&data)
}

fn unmarshal_public(bytes: &[u8]) -> Result<TPM2B_PUBLIC> {
    let mut value = unsafe { std::mem::zeroed() };
    let mut offset = 0;
    unsafe {
        check(Tss2_MU_TPM2B_PUBLIC_Unmarshal(
            bytes.as_ptr(),
            bytes.len() as size_t,
            &mut offset,
            &mut value,
        ))?;
    }
    ensure!(offset == bytes.len() as size_t, "trailing TPM public data");
    Ok(value)
}

fn unmarshal_private(bytes: &[u8]) -> Result<TPM2B_PRIVATE> {
    let mut value = unsafe { std::mem::zeroed() };
    let mut offset = 0;
    unsafe {
        check(Tss2_MU_TPM2B_PRIVATE_Unmarshal(
            bytes.as_ptr(),
            bytes.len() as size_t,
            &mut offset,
            &mut value,
        ))?;
    }
    ensure!(offset == bytes.len() as size_t, "trailing TPM private data");
    Ok(value)
}

fn signature(bytes: &[u8]) -> Result<TPMT_SIGNATURE> {
    let mut data = vec![0, 0x14, 0, 0x0b]; // RSASSA and SHA-256
    data.extend(u16::try_from(bytes.len())?.to_be_bytes());
    data.extend(bytes);
    let mut value = unsafe { std::mem::zeroed() };
    let mut offset = 0;
    unsafe {
        check(Tss2_MU_TPMT_SIGNATURE_Unmarshal(
            data.as_ptr(),
            data.len() as size_t,
            &mut offset,
            &mut value,
        ))?;
    }
    ensure!(
        offset == data.len() as size_t,
        "trailing TPM signature data"
    );
    Ok(value)
}

// Copyright (c) F5, Inc.
//
// This source code is licensed under the Apache License, Version 2.0 license found in the
// LICENSE file in the root directory of this source tree.

//! Extensions for [openssl] types and custom wrappers for libcrypto.

use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::pkey::{Id, PKeyRef, Private};
use openssl::x509::X509Ref;
use openssl_foreign_types::ForeignTypeRef;

#[derive(Clone, Debug, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub enum MlDsaParams {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl MlDsaParams {
    pub fn from_str(value: &[u8]) -> Option<Self> {
        match value {
            b"ml-dsa-44" => Some(Self::MlDsa44),
            b"ml-dsa-65" => Some(Self::MlDsa65),
            b"ml-dsa-87" => Some(Self::MlDsa87),
            _ => None,
        }
    }

    #[cfg(not(ossl_mldsa))]
    pub fn from_key(_pkey: &PKeyRef<Private>) -> Option<Self> {
        None
    }
}

#[cfg(ossl_mldsa)]
impl MlDsaParams {
    #[cfg(openssl = "awslc")]
    pub fn from_key(pkey: &PKeyRef<Private>) -> Option<Self> {
        if pkey.id().as_raw() != openssl_sys::EVP_PKEY_PQDSA {
            return None;
        }

        match unsafe { openssl_sys::EVP_PKEY_pqdsa_get_type(pkey.as_ptr()) } {
            openssl_sys::NID_MLDSA44 => Some(Self::MlDsa44),
            openssl_sys::NID_MLDSA65 => Some(Self::MlDsa65),
            openssl_sys::NID_MLDSA87 => Some(Self::MlDsa87),
            _ => None,
        }
    }

    #[cfg(openssl = "boringssl")]
    pub fn from_key(pkey: &PKeyRef<Private>) -> Option<Self> {
        match pkey.id().as_raw() {
            openssl_sys::NID_ML_DSA_44 => Some(Self::MlDsa44),
            openssl_sys::NID_ML_DSA_65 => Some(Self::MlDsa65),
            openssl_sys::NID_ML_DSA_87 => Some(Self::MlDsa87),
            _ => None,
        }
    }

    #[cfg(openssl = "openssl300")]
    pub fn from_key(pkey: &PKeyRef<Private>) -> Option<Self> {
        use openssl::pkey::KeyType;

        if pkey.is_a(KeyType::ML_DSA_44) {
            Some(Self::MlDsa44)
        } else if pkey.is_a(KeyType::ML_DSA_65) {
            Some(Self::MlDsa65)
        } else if pkey.is_a(KeyType::ML_DSA_87) {
            Some(Self::MlDsa87)
        } else {
            None
        }
    }

    #[cfg(openssl = "awslc")]
    pub fn generate(&self) -> Result<openssl::pkey::PKey<Private>, ErrorStack> {
        let pkey_id = openssl::pkey::Id::from_raw(openssl_sys::EVP_PKEY_PQDSA);
        let nid = match self {
            Self::MlDsa44 => openssl_sys::NID_MLDSA44,
            Self::MlDsa65 => openssl_sys::NID_MLDSA65,
            Self::MlDsa87 => openssl_sys::NID_MLDSA87,
        };

        let mut ctx = openssl::pkey_ctx::PkeyCtx::<()>::new_id(pkey_id)?;
        ctx.keygen_init()?;
        cvt(unsafe { openssl_sys::EVP_PKEY_CTX_pqdsa_set_params(ctx.as_ptr(), nid) })?;
        ctx.keygen()
    }

    #[cfg(openssl = "boringssl")]
    pub fn generate(&self) -> Result<openssl::pkey::PKey<Private>, ErrorStack> {
        use openssl_foreign_types::ForeignType;

        let alg = match self {
            Self::MlDsa44 => unsafe { openssl_sys::EVP_pkey_ml_dsa_44() },
            Self::MlDsa65 => unsafe { openssl_sys::EVP_pkey_ml_dsa_65() },
            Self::MlDsa87 => unsafe { openssl_sys::EVP_pkey_ml_dsa_87() },
        };

        let pkey = cvt_mp(unsafe { openssl_sys::EVP_PKEY_generate_from_alg(alg) })?;
        Ok(unsafe { openssl::pkey::PKey::<Private>::from_ptr(pkey) })
    }

    #[cfg(openssl = "openssl300")]
    pub fn generate(&self) -> Result<openssl::pkey::PKey<Private>, ErrorStack> {
        use openssl_foreign_types::ForeignType;

        let name = match self {
            Self::MlDsa44 => c"ML-DSA-44",
            Self::MlDsa65 => c"ML-DSA-65",
            Self::MlDsa87 => c"ML-DSA-87",
        };

        unsafe {
            cvt_mp(openssl_sys::EVP_PKEY_Q_keygen(
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                name.as_ptr(),
            ))
            .map(|x| openssl::pkey::PKey::from_ptr(x))
        }
    }
}

/// Additional methods for the [X509Ref] type.
pub trait X509RefExt {
    /// Checks the consistency of private key `pkey` with the public key in the certificate.
    fn check_private_key(&self, pkey: &PKeyRef<Private>) -> Result<(), ErrorStack>;
}

impl X509RefExt for X509Ref {
    fn check_private_key(&self, pkey: &PKeyRef<Private>) -> Result<(), ErrorStack> {
        // SAFETY: both arguments are valid pointers, enforced by the rust type system.
        // Constness of the arguments varies with libssl implementation, but the underlying code
        // never mutates the objects.
        //
        // We should treat X509_R_KEY_VALUES_MISMATCH and X509_R_KEY_TYPE_MISMATCH as false and
        // forward the error on anything else.  However, openssl-sys does not translate _any_
        // OpenSSL constants, making the correct check impossible.
        cvt(unsafe { openssl_sys::X509_check_private_key(self.as_ptr(), pkey.as_ptr()) })
            .map(|_| ())
    }
}

/// Additional methods for the [openssl::x509::X509Builder] type.
pub trait X509BuilderExt {
    /// Signs the certificate with a default message digest associated with the key.
    fn sign_with_default_digest(&mut self, key: &PKeyRef<Private>) -> Result<(), ErrorStack>;
}

impl X509BuilderExt for openssl::x509::X509Builder {
    fn sign_with_default_digest(&mut self, key: &PKeyRef<Private>) -> Result<(), ErrorStack> {
        // SAFETY: the MessageDigest will be immediately unwrapped and passed to X509_sign.
        let md = unsafe { default_digest(key) };
        self.sign(key, md)
    }
}

/// Additional methods for the [openssl::x509::X509ReqBuilder] type.
pub trait X509ReqBuilderExt {
    /// Signs the request with a default message digest associated with the key.
    fn sign_with_default_digest(&mut self, key: &PKeyRef<Private>) -> Result<(), ErrorStack>;
}

impl X509ReqBuilderExt for openssl::x509::X509ReqBuilder {
    fn sign_with_default_digest(&mut self, key: &PKeyRef<Private>) -> Result<(), ErrorStack> {
        // SAFETY: the MessageDigest will be immediately unwrapped and passed to X509_REQ_sign.
        let md = unsafe { default_digest(key) };
        self.sign(key, md)
    }
}

/// Returns the default message digest for the public key signature operations associated with
/// the `pkey`.
///
/// # Safety
///
/// The function may return a MessageDigest that violates its safety requirements.
/// Such a digest cannot be used for any purpose other than passing to `X509_sign`.
unsafe fn default_digest(pkey: &PKeyRef<Private>) -> MessageDigest {
    match pkey.id() {
        // AWS-LC and BoringSSL have no defaults for algorithms that need a digest.
        Id::RSA | Id::EC | Id::DSA => MessageDigest::sha256(),

        // With OpenSSL, NULL allows the library to pick default digest for the key type.
        // With AWS-LC / BoringSSL, NULL works for algorithms that don't use digest and fails with
        // EVP_R_NO_DEFAULT_DIGEST for those that do.
        //
        // NULL is also very much not a valid, safe or acceptable raw value for the MessageDigest.
        _ => unsafe { MessageDigest::from_ptr(core::ptr::null()) },
    }
}

/// Checks for a positive OpenSSL return code.
#[inline]
pub fn cvt<T>(rc: T) -> Result<T, ErrorStack>
where
    T: PartialOrd + From<u8>,
{
    if rc <= T::from(0) {
        return Err(ErrorStack::get());
    }

    Ok(rc)
}

/// Checks for a non-negative OpenSSL return code.
#[inline]
pub fn cvt_n<T>(rc: T) -> Result<T, ErrorStack>
where
    T: PartialOrd + From<u8>,
{
    if rc < T::from(0) {
        return Err(ErrorStack::get());
    }

    Ok(rc)
}

/// Checks for a non-null mutable pointer result.
#[inline]
pub fn cvt_mp<T>(p: *mut T) -> Result<*mut T, ErrorStack> {
    if p.is_null() {
        return Err(ErrorStack::get());
    }
    Ok(p)
}

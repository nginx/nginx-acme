// Copyright (c) F5, Inc.
//
// This source code is licensed under the Apache License, Version 2.0 license found in the
// LICENSE file in the root directory of this source tree.

use core::fmt;
use std::borrow::ToOwned;
use std::string::String;

use ngx::allocator::AllocError;
use ngx::collections::Vec;
use openssl::bn::{BigNum, BigNumContext, BigNumRef};
use openssl::error::ErrorStack;
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, PKeyRef, Private};
use openssl_foreign_types::ForeignTypeRef;
use serde::{Serialize, Serializer, ser::SerializeMap, ser::SerializeStruct};
use thiserror::Error;

use crate::ossl::MlDsaParams;
use crate::util::write::{JsonError, to_json, try_format};

/// A JWS header, as defined in RFC 8555 Section 6.2.
#[derive(Serialize)]
struct JwsHeader<'a, Jwk: JsonWebKey> {
    pub alg: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<&'a str>,
    #[serde(serialize_with = "http_serde::uri::serialize")]
    pub url: &'a http::Uri,
    // Per 8555 6.2, "jwk" and "kid" fields are mutually exclusive.
    #[serde(flatten)]
    pub key: JwsHeaderKey<'a, Jwk>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum JwsHeaderKey<'a, Jwk: JsonWebKey> {
    Jwk { jwk: &'a Jwk },
    Kid { kid: &'a str },
}

#[derive(Debug)]
pub struct SignedMessage {
    /// JWS Signing Input, `<protected>.<payload>`.
    signing_input: String,
    protected_len: usize,
    signature: Base64Url<Vec<u8>>,
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("memory allocation failed")]
    Alloc,
    #[error("serialize failed: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("crypto: {0}")]
    Crypto(#[from] openssl::error::ErrorStack),
}

impl From<AllocError> for Error {
    fn from(_value: AllocError) -> Self {
        Self::Alloc
    }
}

impl From<JsonError> for Error {
    fn from(value: JsonError) -> Self {
        match value {
            JsonError::Alloc(_) => Self::Alloc,
            JsonError::Serialize(err) => Self::Serialize(err),
        }
    }
}

#[derive(Debug, Error)]
pub enum NewKeyError {
    #[error("unsupported key algorithm ({0:?})")]
    Algorithm(Id),
    #[error("unsupported key size ({0})")]
    Size(u32),
}

pub trait JsonWebKey: Serialize {
    fn alg(&self) -> &str;
    fn compute_mac(&self, signing_input: &[u8]) -> Result<Vec<u8>, Error>;

    /// Returns a key thumbprint, as defined in RFC7638
    fn thumbprint(&self) -> Result<String, Error> {
        let mut hasher = openssl::hash::Hasher::new(openssl::hash::MessageDigest::sha256())?;
        serde_json::to_writer(&mut hasher, self)?;
        let digest = hasher.finish()?;
        let len = base64::encoded_len(digest.len(), false).ok_or(Error::Alloc)?;

        let mut out = String::new();
        out.try_reserve_exact(len).map_err(|_| Error::Alloc)?;

        base64::Engine::encode_string(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            digest,
            &mut out,
        );

        Ok(out)
    }
}

#[derive(Debug)]
pub(crate) struct ShaWithEcdsaKey(PKey<Private>);

#[derive(Debug)]
pub(crate) struct ShaWithRsaKey(PKey<Private>);

#[derive(Debug)]
pub(crate) struct ShaWithHmacKey<T>(T, u16)
where
    T: AsRef<[u8]>;

#[derive(Debug)]
pub(crate) struct MlDsaKey(PKey<Private>, MlDsaParams);

/// Formats bytes as base64url without a temporary string.
#[derive(Debug)]
pub struct Base64Url<T: AsRef<[u8]>>(pub T);

impl<T: AsRef<[u8]>> fmt::Display for Base64Url<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        base64::display::Base64Display::new(
            self.0.as_ref(),
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        )
        .fmt(f)
    }
}

impl<T: AsRef<[u8]>> Serialize for Base64Url<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

pub fn sign_jws<Jwk: JsonWebKey>(
    jwk: &Jwk,
    kid: Option<&str>,
    url: &http::Uri,
    nonce: Option<&str>,
    payload: &[u8],
) -> Result<SignedMessage, Error> {
    let key = match kid {
        Some(kid) => JwsHeaderKey::Kid { kid },
        None => JwsHeaderKey::Jwk { jwk },
    };

    let header = JwsHeader { alg: jwk.alg(), nonce, url, key };

    let header_json = to_json(&header)?;

    let protected_len = base64::encoded_len(header_json.len(), false).ok_or(AllocError)?;
    let len = base64::encoded_len(payload.len(), false)
        .and_then(|x| x.checked_add(protected_len + 1))
        .ok_or(AllocError)?;

    let signing_input =
        try_format(format_args!("{}.{}", Base64Url(&header_json), Base64Url(payload)), len)?;
    let signature = Base64Url(jwk.compute_mac(signing_input.as_bytes())?);

    Ok(SignedMessage { signing_input, protected_len, signature })
}

impl SignedMessage {
    fn protected(&self) -> &str {
        &self.signing_input[..self.protected_len]
    }

    fn payload(&self) -> &str {
        &self.signing_input[self.protected_len + 1..]
    }

    pub fn to_string(&self) -> Result<String, Error> {
        let len = base64::encoded_len(self.signature.0.len(), false)
            .and_then(|x| {
                x.checked_add(
                    self.protected().len()
                        + self.payload().len()
                        + r#"{"protected":"","payload":"","signature":""}"#.len(),
                )
            })
            .ok_or(AllocError)?;

        Ok(try_format(
            format_args!(
                r#"{{"protected":"{}","payload":"{}","signature":"{}"}}"#,
                self.protected(),
                self.payload(),
                self.signature
            ),
            len,
        )?)
    }
}

impl Serialize for SignedMessage {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("SignedMessage", 3)?;
        s.serialize_field("protected", self.protected())?;
        s.serialize_field("payload", self.payload())?;
        s.serialize_field("signature", &self.signature)?;
        s.end()
    }
}

impl JsonWebKey for ShaWithEcdsaKey {
    fn alg(&self) -> &str {
        match self.0.bits() {
            256 => "ES256",
            384 => "ES384",
            521 => "ES512",
            _ => unreachable!("unsupported key size"),
        }
    }

    fn compute_mac(&self, signing_input: &[u8]) -> Result<Vec<u8>, Error> {
        let bits = self.0.bits() as usize;
        let pad_to = bits.div_ceil(8);

        let md = match bits {
            384 => openssl::hash::MessageDigest::sha384(),
            521 => openssl::hash::MessageDigest::sha512(),
            _ => openssl::hash::MessageDigest::sha256(),
        };

        let mut signer = openssl::sign::Signer::new(md, &self.0)?;
        let mut buf = try_zeroed_vec(signer.len()?)?;

        let len = signer.sign_oneshot(&mut buf, signing_input)?;
        buf.truncate(len);

        let sig = openssl::ecdsa::EcdsaSig::from_der(&buf)?;
        buf.resize(2 * pad_to, 0);

        bn2binpad(sig.r(), &mut buf[0..pad_to])?;
        bn2binpad(sig.s(), &mut buf[pad_to..])?;

        Ok(buf)
    }
}

impl Serialize for ShaWithEcdsaKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::Error;

        let ec_key = self.0.ec_key().map_err(Error::custom)?;
        let group = ec_key.group();

        let (crv, bits): (_, usize) = match group.curve_name() {
            Some(Nid::X9_62_PRIME256V1) => ("P-256", 256),
            Some(Nid::SECP384R1) => ("P-384", 384),
            Some(Nid::SECP521R1) => ("P-521", 521),
            _ => return Err(Error::custom("unsupported curve")),
        };

        let mut x = BigNum::new().map_err(Error::custom)?;
        let mut y = BigNum::new().map_err(Error::custom)?;
        let mut ctx = BigNumContext::new().map_err(Error::custom)?;
        ec_key
            .public_key()
            .affine_coordinates(group, &mut x, &mut y, &mut ctx)
            .map_err(Error::custom)?;

        let mut buf = [0u8; 521usize.div_ceil(8)];
        let buf = &mut buf[..bits.div_ceil(8)];

        let mut map = serializer.serialize_map(Some(4))?;
        // order is important for thumbprint generation (RFC7638)
        map.serialize_entry("crv", crv)?;
        map.serialize_entry("kty", "EC")?;
        let x = bn2binpad(&x, buf).map_err(Error::custom)?;
        map.serialize_entry("x", &Base64Url(x))?;
        let y = bn2binpad(&y, buf).map_err(Error::custom)?;
        map.serialize_entry("y", &Base64Url(y))?;
        map.end()
    }
}

impl TryFrom<&PKeyRef<Private>> for ShaWithEcdsaKey {
    type Error = NewKeyError;

    fn try_from(pkey: &PKeyRef<Private>) -> Result<Self, Self::Error> {
        if pkey.id() != Id::EC {
            return Err(NewKeyError::Algorithm(pkey.id()));
        }

        let bits = pkey.bits();
        if !matches!(bits, 256 | 384 | 521) {
            return Err(NewKeyError::Size(bits));
        }

        Ok(Self(pkey.to_owned()))
    }
}

impl JsonWebKey for ShaWithRsaKey {
    fn alg(&self) -> &str {
        "RS256"
    }

    fn compute_mac(&self, signing_input: &[u8]) -> Result<Vec<u8>, Error> {
        let md = openssl::hash::MessageDigest::sha256();

        let mut signer = openssl::sign::Signer::new(md, &self.0)?;
        let mut buf = try_zeroed_vec(signer.len()?)?;

        let len = signer.sign_oneshot(&mut buf, signing_input)?;
        buf.truncate(len);

        Ok(buf)
    }
}

impl Serialize for ShaWithRsaKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::Error;

        let rsa = self.0.rsa().map_err(Error::custom)?;

        let num_bytes = rsa.e().num_bytes().max(rsa.n().num_bytes()) as usize;
        let mut buf = try_zeroed_vec(num_bytes).map_err(Error::custom)?;

        let mut map = serializer.serialize_map(Some(3))?;
        // order is important for thumbprint generation (RFC7638)
        map.serialize_entry("e", &Base64Url(bn2bin(rsa.e(), &mut buf)))?;
        map.serialize_entry("kty", "RSA")?;
        map.serialize_entry("n", &Base64Url(bn2bin(rsa.n(), &mut buf)))?;
        map.end()
    }
}

impl TryFrom<&PKeyRef<Private>> for ShaWithRsaKey {
    type Error = NewKeyError;

    fn try_from(pkey: &PKeyRef<Private>) -> Result<Self, Self::Error> {
        if pkey.id() != Id::RSA {
            return Err(NewKeyError::Algorithm(pkey.id()));
        }

        let bits = pkey.bits();
        if bits < 2048 {
            return Err(NewKeyError::Size(bits));
        }

        Ok(Self(pkey.to_owned()))
    }
}

impl<T> JsonWebKey for ShaWithHmacKey<T>
where
    T: AsRef<[u8]>,
{
    fn alg(&self) -> &str {
        match self.1 {
            256 => "HS256",
            384 => "HS384",
            512 => "HS512",
            _ => unreachable!("unsupported digest"),
        }
    }

    fn compute_mac(&self, signing_input: &[u8]) -> Result<Vec<u8>, Error> {
        let md = match self.1 {
            384 => openssl::hash::MessageDigest::sha384(),
            512 => openssl::hash::MessageDigest::sha512(),
            _ => openssl::hash::MessageDigest::sha256(),
        };

        // Cannot use Signer here because BoringSSL does not provide `EVP_PKEY_new_from_mac`.
        let mut buf = try_zeroed_vec(md.size())?;

        let len = hmac(&md, self.0.as_ref(), signing_input, &mut buf)?;
        buf.truncate(len);

        Ok(buf)
    }
}

impl<T> Serialize for ShaWithHmacKey<T>
where
    T: AsRef<[u8]>,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut map = serializer.serialize_map(Some(2))?;
        // order is important for thumbprint generation (RFC7638)
        map.serialize_entry("k", &Base64Url(self.0.as_ref()))?;
        map.serialize_entry("kty", "oct")?;
        map.end()
    }
}

impl<T> ShaWithHmacKey<T>
where
    T: AsRef<[u8]>,
{
    pub fn new(key: T, bits: u16) -> Self {
        Self(key, bits)
    }
}

impl Serialize for MlDsaKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        use serde::ser::Error;

        let pubkey = self.raw_public_key().map_err(Error::custom)?;

        let mut map = serializer.serialize_map(Some(3))?;
        // order is important for thumbprint generation (RFC7638)
        map.serialize_entry("alg", self.alg())?;
        map.serialize_entry("kty", "AKP")?;
        map.serialize_entry("pub", &Base64Url(&pubkey))?;
        map.end()
    }
}

impl JsonWebKey for MlDsaKey {
    fn alg(&self) -> &str {
        match self.1 {
            MlDsaParams::MlDsa44 => "ML-DSA-44",
            MlDsaParams::MlDsa65 => "ML-DSA-65",
            MlDsaParams::MlDsa87 => "ML-DSA-87",
        }
    }

    fn compute_mac(&self, signing_input: &[u8]) -> Result<Vec<u8>, Error> {
        let mut signer = openssl::sign::Signer::new_without_digest(&self.0)?;
        let mut buf = try_zeroed_vec(signer.len()?)?;

        let len = signer.sign_oneshot(&mut buf, signing_input)?;
        buf.truncate(len);

        Ok(buf)
    }
}

impl TryFrom<&PKeyRef<Private>> for MlDsaKey {
    type Error = NewKeyError;

    fn try_from(pkey: &PKeyRef<Private>) -> Result<Self, Self::Error> {
        if let Some(param) = MlDsaParams::from_key(pkey) {
            Ok(Self(pkey.to_owned(), param))
        } else {
            Err(NewKeyError::Algorithm(pkey.id()))
        }
    }
}

impl MlDsaKey {
    /// Same as [PKeyRef::raw_public_key], but fallible and without zero-filling the buffer.
    fn raw_public_key(&self) -> Result<Vec<u8>, Error> {
        let mut len: usize = 0;

        crate::ossl::cvt(unsafe {
            openssl_sys::EVP_PKEY_get_raw_public_key(
                self.0.as_ptr(),
                core::ptr::null_mut(),
                &raw mut len,
            )
        })?;

        let mut buf = Vec::new();
        buf.try_reserve_exact(len).map_err(|_| AllocError)?;

        crate::ossl::cvt(unsafe {
            openssl_sys::EVP_PKEY_get_raw_public_key(
                self.0.as_ptr(),
                buf.spare_capacity_mut().as_mut_ptr().cast(),
                &raw mut len,
            )
        })?;

        // SAFETY: the call above either fails or fills the buffer up to the passed len
        unsafe { buf.set_len(len) };

        Ok(buf)
    }
}

fn try_zeroed_vec(len: usize) -> Result<Vec<u8>, AllocError> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(len).map_err(|_| AllocError)?;
    buf.resize(len, 0);

    Ok(buf)
}

/// [openssl] offers [BigNumRef::to_vec()], but we want to avoid an extra allocation.
fn bn2bin<'a>(bn: &BigNumRef, out: &'a mut [u8]) -> &'a [u8] {
    debug_assert!(bn.num_bytes() as usize <= out.len());
    // BN_bn2bin cannot fail.
    let n = unsafe { openssl_sys::BN_bn2bin(bn.as_ptr(), out.as_mut_ptr()) };
    #[cfg(not(any(openssl = "awslc", openssl = "boringssl")))]
    debug_assert!(n >= 0);
    &out[..n as usize]
}

/// [openssl] offers [BigNumRef::to_vec_padded()], but we want to avoid an extra allocation.
pub fn bn2binpad<'a>(bn: &BigNumRef, out: &'a mut [u8]) -> Result<&'a [u8], ErrorStack> {
    let n = crate::ossl::cvt_n(unsafe {
        openssl_sys::BN_bn2binpad(bn.as_ptr(), out.as_mut_ptr(), out.len() as _)
    })?;

    Ok(&out[..n as usize])
}

fn hmac(
    digest: &openssl::hash::MessageDigest,
    key: &[u8],
    data: &[u8],
    out: &mut [u8],
) -> Result<usize, ErrorStack> {
    debug_assert!(out.len() >= digest.size());

    let mut len: core::ffi::c_uint = 0;
    crate::ossl::cvt_mp(unsafe {
        openssl_sys::HMAC(
            digest.as_ptr(),
            key.as_ptr().cast(),
            key.len() as _,
            data.as_ptr(),
            data.len(),
            out.as_mut_ptr(),
            &mut len,
        )
    })?;

    Ok(len as _)
}

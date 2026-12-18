// Copyright (c) F5, Inc.
//
// This source code is licensed under the Apache License, Version 2.0 license found in the
// LICENSE file in the root directory of this source tree.

use core::cell::RefCell;
use core::ptr::NonNull;
use core::time::Duration;
use std::collections::VecDeque;
use std::string::{String, ToString};

use bytes::Bytes;
use http::Uri;
use iri_string::types::{UriAbsoluteString, UriReferenceStr};
use ngx::allocator::{AllocError, Allocator, Box};
use ngx::async_::sleep;
use ngx::collections::Vec;
use openssl::pkey::{PKey, PKeyRef, Private};
use openssl::x509::{self, X509, X509Req, extension as x509_ext};

use self::account_key::{AccountKey, AccountKeyError};
use self::error::{
    NewAccountError, NewCertificateError, RedirectError, RenewalInfoError, RequestError,
};
pub use self::resource::ChallengeKind;
use self::resource::{AccountStatus, AuthorizationStatus, ChallengeStatus, OrderStatus};
use crate::conf::identifier::Identifier;
use crate::conf::issuer::{CertificateChainMatcher, Issuer, Profile};
use crate::conf::order::CertificateOrder;
use crate::net::http::HttpClient;
use crate::state::certificate::CertificateIdentifier;
use crate::time::Timestamp;
use crate::util::write::{to_json, try_format};

pub mod account_key;
pub mod error;
mod headers;
mod request;
mod resource;
pub mod solvers;

const DEFAULT_ARI_CHECK_INTERVAL: Duration = Duration::from_secs(12 * 60 * 60);
const MAX_ARI_CHECK_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
const MIN_ARI_CHECK_INTERVAL: Duration = Duration::from_secs(60);

const DEFAULT_RETRY_INTERVAL: Duration = Duration::from_secs(1);

/// Upper limit for locally generated increasing backoff interval.
const MAX_BACKOFF_INTERVAL: Duration = Duration::from_secs(8);

/// Upper limit for server-generated retry intervals (Retry-After).
const MAX_SERVER_RETRY_INTERVAL: Duration = Duration::from_secs(60);

static REPLAY_NONCE: http::HeaderName = http::HeaderName::from_static("replay-nonce");

// Maximum number of redirects to follow for a single request.
const MAX_REDIRECTS: usize = 10;

/// Media type accepted for certificate downloads (RFC 8555 § 7.4.2).
const ACCEPT_PEM_CHAIN: &str = "application/pem-certificate-chain";

pub enum NewAccountOutput<'a> {
    Created(&'a str),
    Found(&'a str),
}

pub struct NewCertificateOutput {
    pub bytes: Bytes,
    pub x509: std::vec::Vec<X509>,
    pub pkey: PKey<Private>,
}

pub struct AuthorizationContext<'a> {
    /// Account key thumbprint.
    pub thumbprint: &'a [u8],
}

pub struct AcmeClient<'a, Http>
where
    Http: HttpClient,
{
    issuer: &'a Issuer,
    http: Http,
    log: NonNull<nginx_sys::ngx_log_t>,
    key: AccountKey,
    account: Option<String>,
    profile: Option<&'a str>,
    nonce: NoncePool,
    directory: resource::Directory,
    solvers: Vec<Box<dyn solvers::ChallengeSolver + Send + 'a>>,
    authorization_timeout: Duration,
    finalize_timeout: Duration,
    network_error_retries: usize,
}

#[derive(Default)]
pub struct NoncePool(RefCell<VecDeque<String>>);

impl NoncePool {
    pub fn get(&self) -> Option<String> {
        self.0.borrow_mut().pop_front()
    }

    pub fn add(&self, nonce: String) {
        self.0.borrow_mut().push_back(nonce);
    }
}

#[inline]
fn try_get_header<K: http::header::AsHeaderName>(
    headers: &http::HeaderMap,
    key: K,
) -> Option<&str> {
    headers.get(key).and_then(|x| x.to_str().ok())
}

fn resolve_uri(base: &Uri, relative: &str) -> Option<Uri> {
    let base_abs = UriAbsoluteString::try_from(base.to_string()).ok()?;
    let location_ref = UriReferenceStr::new(relative).ok()?;
    let resolved = location_ref.resolve_against(&base_abs).to_string();
    Uri::try_from(resolved).ok()
}

impl<Http> crate::log::AsLogPtr for AcmeClient<'_, Http>
where
    Http: HttpClient,
{
    fn as_log_ptr(&self) -> *mut nginx_sys::ngx_log_t {
        self.log.as_ptr()
    }
}

impl<'a, Http> AcmeClient<'a, Http>
where
    Http: HttpClient,
    RequestError: From<<Http as HttpClient>::Error>,
{
    pub fn new(
        http: Http,
        issuer: &'a Issuer,
        log: NonNull<nginx_sys::ngx_log_t>,
    ) -> Result<Self, AccountKeyError> {
        let key = AccountKey::try_from(
            issuer.pkey.as_ref().expect("checked during configuration load").as_ref(),
        )?;

        Ok(Self {
            issuer,
            http,
            log,
            key,
            account: None,
            profile: None,
            nonce: Default::default(),
            directory: Default::default(),
            solvers: Vec::new(),
            authorization_timeout: Duration::from_secs(60),
            finalize_timeout: Duration::from_secs(60),
            network_error_retries: 3,
        })
    }

    pub fn add_solver(&mut self, s: impl solvers::ChallengeSolver + Send + 'a) {
        self.solvers.push(ngx::allocator::unsize_box!(Box::new(s)))
    }

    pub fn find_solver_for(
        &self,
        kind: &ChallengeKind,
    ) -> Option<&Box<dyn solvers::ChallengeSolver + Send + 'a>> {
        self.solvers.iter().find(|x| x.supports(kind))
    }

    pub fn is_supported_challenge(&self, kind: &ChallengeKind) -> bool {
        self.solvers.iter().any(|s| s.supports(kind))
    }

    async fn get_directory(&mut self) -> Result<&resource::Directory, RequestError> {
        if self.directory.new_account.authority().is_none() {
            let res = self.idempotent(http::Request::get(&self.issuer.uri)).await?;
            self.directory = deserialize_body(res.body())?;
        }

        Ok(&self.directory)
    }

    async fn get_nonce(&self) -> Result<String, RequestError> {
        let res = self.idempotent(http::Request::head(&self.directory.new_nonce)).await?;
        try_get_header(res.headers(), &REPLAY_NONCE).ok_or(RequestError::Nonce).map(String::from)
    }

    pub async fn supports_renewal_info(&mut self) -> Result<bool, NewAccountError> {
        self.get_directory()
            .await
            .map_err(NewAccountError::Directory)
            .map(|x| x.renewal_info.is_some())
    }

    /// Sends an unsigned request without a body, following redirects.
    pub async fn idempotent(
        &self,
        template: http::request::Builder,
    ) -> Result<http::Response<Bytes>, RequestError> {
        let (mut parts, ()) = template.body(())?.into_parts();

        // Redirects and retries re-send the request.
        debug_assert!(parts.method.is_idempotent());

        let mut redirects = 0;
        let mut tries = core::iter::repeat_n(DEFAULT_RETRY_INTERVAL, self.network_error_retries);

        debug!(self, "sending request to {:?}", parts.uri);
        loop {
            // The HTTP client modifies the request URI, so each hop needs a fresh copy.
            let req = http::Request::from_parts(parts.clone(), String::new());

            let res = match self.http.request(req).await {
                Ok(res) => res,
                Err(err) => {
                    // TODO: limit retries to connection errors
                    let Some(tm) = tries.next() else {
                        return Err(err.into());
                    };

                    sleep(tm).await;
                    debug!(self, "retrying failed request ({err})");
                    continue;
                }
            };

            if res.status().is_redirection() {
                redirects += 1;

                if redirects >= MAX_REDIRECTS {
                    return Err(RedirectError::TooManyRedirects.into());
                }

                let location = try_get_header(res.headers(), http::header::LOCATION)
                    .ok_or(RedirectError::MissingRedirectUri)?;
                parts.uri =
                    resolve_uri(&parts.uri, location).ok_or(RedirectError::InvalidRedirectUri)?;
                continue;
            }

            if res.status().is_success() {
                return Ok(res);
            }

            let (err, retriable) = response_error(&res);

            if retriable && wait_for_retry(&res, &mut tries).await {
                debug!(self, "retrying failed request ({err})");
                continue;
            }

            return Err(err);
        }
    }

    pub async fn post<P: AsRef<[u8]>>(
        &self,
        url: &Uri,
        payload: P,
    ) -> Result<http::Response<Bytes>, RequestError> {
        self.signed(http::Request::post(url), payload).await
    }

    /// Sends a JWS-signed POST request for the template URI.
    ///
    /// The method, Content-Type and Content-Length of the template are replaced.
    /// Redirects are not followed, as the signature covers the URI.
    pub async fn signed<P: AsRef<[u8]>>(
        &self,
        template: http::request::Builder,
        payload: P,
    ) -> Result<http::Response<Bytes>, RequestError> {
        let (mut parts, ()) = template.body(())?.into_parts();

        parts.method = http::Method::POST;
        parts.headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/jose+json"),
        );

        let url = &parts.uri;
        let mut nonce = self.nonce.get();
        let mut tries = core::iter::repeat_n(DEFAULT_RETRY_INTERVAL, self.network_error_retries);

        debug!(self, "sending request to {url:?}");
        let res = loop {
            if nonce.is_none() {
                nonce = Some(self.get_nonce().await?);
            }

            let body = crate::jws::sign_jws(
                &self.key,
                self.account.as_deref(),
                url,
                nonce.as_deref(),
                payload.as_ref(),
            )?
            .to_string()?;

            // The HTTP client modifies the request URI, so each attempt needs a fresh copy.
            let mut head = parts.clone();
            head.headers.insert(http::header::CONTENT_LENGTH, body.len().into());
            let req = http::Request::from_parts(head, body);

            let res = match self.http.request(req).await {
                Ok(res) => res,
                Err(err) => {
                    // TODO: limit retries to connection errors
                    let Some(tm) = tries.next() else {
                        return Err(err.into());
                    };

                    sleep(tm).await;
                    debug!(self, "retrying failed request ({err})");
                    continue;
                }
            };

            // Replace consumed nonce with a fresh one from the response.
            // If there's no Replay-Nonce, just discard the old value and fetch a fresh one later.
            //
            // RFC8555 § 6.5, when retrying in response to a "badNonce" error, the client MUST use
            // the nonce provided in the error response.
            nonce = try_get_header(res.headers(), &REPLAY_NONCE).map(ToString::to_string);

            if res.status().is_success() {
                break Ok(res);
            }

            let (err, mut retriable) = response_error(&res);

            // Boulder may not find an object it just created (letsencrypt/boulder#6549).
            if res.status() == http::StatusCode::NOT_FOUND {
                retriable |= matches!(&err, RequestError::Protocol(x)
                    if x.kind == resource::ErrorKind::Malformed);
            }

            if retriable && wait_for_retry(&res, &mut tries).await {
                debug!(self, "retrying failed request ({err})");
                continue;
            }

            break Err(err);
        };

        // Return unused nonce to the pool
        if let Some(x) = nonce {
            self.nonce.add(x)
        }

        res
    }

    pub async fn new_account(&mut self) -> Result<NewAccountOutput<'_>, NewAccountError> {
        self.get_directory().await.map_err(NewAccountError::Directory)?;

        if self.directory.meta.external_account_required == Some(true)
            && self.issuer.eab_key.is_none()
        {
            return Err(NewAccountError::ExternalAccount);
        }

        let external_account_binding = self
            .issuer
            .eab_key
            .as_ref()
            .map(|x| -> Result<_, RequestError> {
                let key = crate::jws::ShaWithHmacKey::new(&x.key, 256);
                let payload = to_json(&self.key).map_err(RequestError::RequestFormat)?;
                let message = crate::jws::sign_jws(
                    &key,
                    Some(x.kid),
                    &self.directory.new_account,
                    None,
                    &payload,
                )?;
                Ok(message)
            })
            .transpose()?;

        self.profile = match self.issuer.profile {
            Profile::Required(x) => Some(x),
            Profile::Preferred(x) if self.directory.meta.profiles.contains_key(x) => Some(x),
            Profile::Preferred(x) => {
                notice!(self, "acme profile \"{x}\" is not supported by the server");
                None
            }
            _ => None,
        };

        let payload = request::Account {
            terms_of_service_agreed: self.issuer.accept_tos,
            contact: &self.issuer.contacts,
            external_account_binding,

            ..Default::default()
        };
        let payload = to_json(&payload).map_err(RequestError::RequestFormat)?;

        let res = self.post(&self.directory.new_account, payload).await?;

        let account: resource::Account = deserialize_body(res.body())?;
        if !matches!(account.status, AccountStatus::Valid) {
            return Err(NewAccountError::Status(account.status));
        }

        let key_id: &str =
            try_get_header(res.headers(), http::header::LOCATION).ok_or(NewAccountError::Url)?;

        self.account = Some(key_id.to_string());

        let key_id = self.account.as_ref().unwrap();
        match res.status() {
            http::StatusCode::CREATED => Ok(NewAccountOutput::Created(key_id)),
            _ => Ok(NewAccountOutput::Found(key_id)),
        }
    }

    pub fn is_ready(&self) -> bool {
        self.account.is_some()
    }

    pub async fn new_certificate<A>(
        &self,
        req: &CertificateOrder<&str, A>,
        replaces: Option<&str>,
    ) -> Result<NewCertificateOutput, NewCertificateError>
    where
        A: Allocator,
    {
        debug!(self, "new certificate request: {:?}", req.identifiers);

        let mut order_req = request::Order {
            identifiers: &req.identifiers,
            not_before: None,
            not_after: None,
            profile: self.profile,
            replaces,
        };

        let payload = to_json(&order_req).map_err(RequestError::RequestFormat)?;

        let res = match self.post(&self.directory.new_order, payload).await {
            Ok(x) => x,
            // if the error can be caused by an invalid `replaces` value, remove it and try again.
            Err(RequestError::Protocol(err))
                if order_req.replaces.is_some() && err.is_bad_replaces() =>
            {
                order_req.replaces = None;

                info!(
                    self,
                    "{err} while replacing certificate; retrying without \"replaces\", \
                    acme issuer: \"{}\", order: \"{}\"",
                    self.issuer.name,
                    req.cache_key()
                );

                let payload = to_json(&order_req).map_err(RequestError::RequestFormat)?;

                self.post(&self.directory.new_order, payload).await?
            }
            Err(err) => return Err(err.into()),
        };

        let order_url = try_get_header(res.headers(), http::header::LOCATION)
            .and_then(|x| Uri::try_from(x).ok())
            .ok_or(NewCertificateError::OrderUrl)?;

        let order: resource::Order = deserialize_body(res.body())?;

        let mut pending_authorizations: Vec<(http::Uri, resource::Authorization)> = Vec::new();
        for auth_url in order.authorizations {
            let res = self.post(&auth_url, b"").await?;
            let mut authorization: resource::Authorization = deserialize_body(res.body())?;

            match authorization.status {
                resource::AuthorizationStatus::Pending => {
                    authorization.challenges.retain(|x| self.is_supported_challenge(&x.kind));

                    if authorization.challenges.is_empty() {
                        return Err(NewCertificateError::NoSupportedChallenges);
                    }

                    pending_authorizations.push((auth_url, authorization))
                }
                resource::AuthorizationStatus::Valid => {
                    debug!(
                        self,
                        "authorization {:?}: identifier {:?} already validated",
                        auth_url,
                        authorization.identifier
                    );
                }
                status => return Err(NewCertificateError::AuthorizationStatus(status)),
            }
        }

        let order = AuthorizationContext { thumbprint: self.key.thumbprint() };

        for (url, authorization) in pending_authorizations {
            self.do_authorization(&order, url, authorization).await?;
        }

        let res = self.post(&order_url, b"").await?;
        let order: resource::Order = deserialize_body(res.body())?;

        if order.status != OrderStatus::Ready {
            if let Some(err) = order.error {
                return Err(err.into());
            }
            return Err(NewCertificateError::OrderStatus(order.status));
        }

        let pkey = req.key.generate()?;

        let csr = make_certificate_request(req, &pkey, self.issuer.common_name_in_csr != 0)
            .and_then(|x| x.to_der())
            .map_err(NewCertificateError::Csr)?;

        let certificate = self.finalize(&order_url, &order.finalize, &csr).await?;

        let req = http::Request::post(&certificate).header(http::header::ACCEPT, ACCEPT_PEM_CHAIN);
        let res = self.signed(req, b"").await?;

        if let Some(ref matcher) = self.issuer.chain {
            let (bytes, x509) = self.find_preferred_chain(&certificate, res, matcher).await?;
            Ok(NewCertificateOutput { bytes, x509, pkey })
        } else {
            let bytes = res.into_body();
            let x509 =
                X509::stack_from_pem(&bytes).map_err(NewCertificateError::InvalidCertificate)?;
            if x509.is_empty() {
                return Err(NewCertificateError::MissingCertificate);
            }

            Ok(NewCertificateOutput { bytes, x509, pkey })
        }
    }

    async fn find_preferred_chain(
        &self,
        base: &Uri,
        cert: http::Response<Bytes>,
        matcher: &CertificateChainMatcher,
    ) -> Result<(Bytes, std::vec::Vec<X509>), NewCertificateError> {
        let default =
            X509::stack_from_pem(cert.body()).map_err(NewCertificateError::InvalidCertificate)?;

        if !matcher.test(&default) {
            if let Ok(base) = iri_string::types::UriAbsoluteString::try_from(base.to_string()) {
                let alternates = cert
                    .headers()
                    .get_all(http::header::LINK)
                    .into_iter()
                    .filter_map(headers::parse_link)
                    .flatten()
                    .filter(|x| x.is_rel("alternate"));

                for link in alternates {
                    let uri = link.target.resolve_against(&base).to_string();
                    let Ok(uri) = Uri::try_from(uri) else {
                        continue;
                    };

                    let req =
                        http::Request::post(&uri).header(http::header::ACCEPT, ACCEPT_PEM_CHAIN);
                    let res = self.signed(req, b"").await?;
                    let bytes = res.into_body();

                    let stack = X509::stack_from_pem(&bytes)
                        .map_err(NewCertificateError::InvalidCertificate)?;
                    if matcher.test(&stack) {
                        return Ok((bytes, stack));
                    }
                }
            }
        }

        if default.is_empty() {
            return Err(NewCertificateError::MissingCertificate);
        }

        Ok((cert.into_body(), default))
    }

    async fn do_authorization(
        &self,
        order: &AuthorizationContext<'_>,
        url: http::Uri,
        authorization: resource::Authorization,
    ) -> Result<(), NewCertificateError> {
        let identifier = authorization.identifier.as_ref();

        // Find and set up first supported challenge.
        let (challenge, solver) = authorization
            .challenges
            .iter()
            .find_map(|x| {
                let solver = self.find_solver_for(&x.kind)?;
                Some((x, solver))
            })
            .ok_or(NewCertificateError::NoSupportedChallenges)?;

        solver.register(order, &identifier, challenge)?;

        scopeguard::defer! {
            let _ = solver.unregister(&identifier, challenge);
        };

        let res = self.post(&challenge.url, b"{}").await?;
        let result: resource::Challenge = deserialize_body(res.body())?;
        if !matches!(
            result.status,
            ChallengeStatus::Pending | ChallengeStatus::Processing | ChallengeStatus::Valid
        ) {
            return Err(NewCertificateError::ChallengeStatus(result.status));
        }

        let mut tries = backoff(MAX_BACKOFF_INTERVAL, self.authorization_timeout);
        wait_for_retry(&res, &mut tries).await;

        let result = loop {
            let res = self.post(&url, b"").await?;
            let result: resource::Authorization = deserialize_body(res.body())?;

            if result.status != AuthorizationStatus::Pending
                || !wait_for_retry(&res, &mut tries).await
            {
                break result;
            }
        };

        debug!(
            self,
            "authorization status for {:?}: {:?}", authorization.identifier, result.status
        );

        if result.status != AuthorizationStatus::Valid {
            let err = result
                .challenges
                .iter()
                .find(|x| x.kind == challenge.kind)
                .and_then(|x| x.error.clone());
            return Err(
                err.map_or(NewCertificateError::AuthorizationStatus(result.status), Into::into)
            );
        }

        Ok(())
    }

    async fn finalize(
        &self,
        order_url: &Uri,
        finalize_url: &Uri,
        csr: &[u8],
    ) -> Result<Uri, NewCertificateError> {
        let len = base64::encoded_len(csr.len(), false)
            .and_then(|x| x.checked_add(r#"{"csr":""}"#.len()))
            .ok_or(RequestError::RequestFormat(AllocError.into()))?;
        let payload =
            try_format(format_args!(r#"{{"csr":"{}"}}"#, crate::jws::Base64Url(csr)), len)
                .map_err(|err| RequestError::RequestFormat(err.into()))?;

        let mut res = self.post(finalize_url, payload).await?;
        let mut order: resource::Order = deserialize_body(res.body())?;
        let mut tries = backoff(MAX_BACKOFF_INTERVAL, self.finalize_timeout);

        while order.status == OrderStatus::Processing && wait_for_retry(&res, &mut tries).await {
            drop(order);
            res = self.post(order_url, b"").await?;
            order = deserialize_body(res.body())?;
        }

        if order.status != OrderStatus::Valid {
            if let Some(err) = order.error {
                return Err(err.into());
            }
            return Err(NewCertificateError::OrderStatus(order.status));
        }

        order.certificate.ok_or(NewCertificateError::MissingCertificate)
    }

    pub async fn renewal_info<A: Allocator>(
        &self,
        cert_id: &CertificateIdentifier<A>,
    ) -> Result<(resource::RenewalInfo, Duration), RenewalInfoError> {
        let base = self.directory.renewal_info.as_ref().ok_or(RenewalInfoError::Unsupported)?;

        let uri = Uri::try_from(std::format!("{}/{}", base, cert_id.as_ref()))
            .map_err(|_| RenewalInfoError::InvalidUri)?;

        let res = self.idempotent(http::Request::get(&uri)).await?;
        let info: resource::RenewalInfo = deserialize_body(res.body())?;

        if info.suggested_window.start >= info.suggested_window.end {
            return Err(RenewalInfoError::InvalidWindow);
        }

        let next = retry_after(&res)
            .unwrap_or(DEFAULT_ARI_CHECK_INTERVAL)
            .clamp(MIN_ARI_CHECK_INTERVAL, MAX_ARI_CHECK_INTERVAL);

        Ok((info, next))
    }
}

pub fn make_certificate_request<A: Allocator>(
    order: &CertificateOrder<&str, A>,
    pkey: &PKeyRef<Private>,
    set_common_name: bool,
) -> Result<X509Req, openssl::error::ErrorStack> {
    use crate::ossl::X509ReqBuilderExt;

    let mut req = X509Req::builder()?;

    let mut x509_name = x509::X509NameBuilder::new()?;
    if set_common_name {
        if let Some(name) = order.first_name() {
            x509_name.append_entry_by_text("CN", name)?;
        }
    }
    let x509_name = x509_name.build();
    req.set_subject_name(&x509_name)?;

    let mut extensions = openssl::stack::Stack::new()?;

    let mut subject_alt_name = x509_ext::SubjectAlternativeName::new();
    for identifier in &order.identifiers {
        match identifier {
            Identifier::Dns(name) => {
                subject_alt_name.dns(name);
            }
            Identifier::Ip(addr) => {
                subject_alt_name.ip(addr);
            }
            _ => (),
        };
    }
    let subject_alt_name = subject_alt_name.build(&req.x509v3_context(None))?;
    extensions.push(subject_alt_name)?;

    req.add_extensions(&extensions)?;

    req.set_pubkey(pkey)?;
    req.sign_with_default_digest(pkey)?;

    Ok(req.build())
}

/// Converts an error response and checks if the request can be retried.
fn response_error(res: &http::Response<Bytes>) -> (RequestError, bool) {
    let Ok(err) = deserialize_body::<resource::Problem>(res.body()) else {
        let status = res.status();

        if status == http::StatusCode::TOO_MANY_REQUESTS {
            // The server may ask us to retry in several hours or days.
            if let Some(val) = retry_after(res).filter(|x| x > &MAX_SERVER_RETRY_INTERVAL) {
                return (RequestError::RateLimited(val), false);
            }
            return (RequestError::Status(status), true);
        }

        return (RequestError::Status(status), status.is_server_error());
    };

    let retriable = match err.kind {
        resource::ErrorKind::RateLimited => {
            // The server may ask us to retry in several hours or days.
            if let Some(val) = retry_after(res).filter(|x| x > &MAX_SERVER_RETRY_INTERVAL) {
                return (RequestError::RateLimited(val), false);
            }
            true
        }
        resource::ErrorKind::BadNonce | resource::ErrorKind::ServerInternal => true,
        _ => false,
    };

    (err.into(), retriable)
}

fn retry_after<B>(res: &http::Response<B>) -> Option<Duration> {
    res.headers().get(http::header::RETRY_AFTER).and_then(headers::parse_retry_after)
}

/// Waits until the next retry attempt is allowed.
async fn wait_for_retry<B>(
    res: &http::Response<B>,
    policy: &mut impl Iterator<Item = Duration>,
) -> bool {
    let Some(interval) = policy.next() else {
        return false;
    };

    sleep(retry_after(res).unwrap_or(interval).min(MAX_SERVER_RETRY_INTERVAL)).await;
    true
}

/// Generate increasing intervals saturated at `max` until `timeout` has passed.
fn backoff(max: Duration, timeout: Duration) -> impl Iterator<Item = Duration> {
    let first = (Duration::ZERO, Duration::from_secs(1));
    let stop = Timestamp::now() + timeout;

    core::iter::successors(Some(first), move |prev: &(Duration, Duration)| {
        if Timestamp::now() >= stop {
            return None;
        }
        Some((prev.1, prev.0.saturating_add(prev.1)))
    })
    .map(move |(_, x)| x.min(max))
}

/// Deserializes JSON response body as T and converts error type.
#[inline(always)]
fn deserialize_body<'a, T>(bytes: &'a Bytes) -> Result<T, RequestError>
where
    T: serde::Deserialize<'a>,
{
    serde_json::from_slice(bytes).map_err(RequestError::ResponseFormat)
}

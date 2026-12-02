//! MLS and Clean-Chat Service Authentication
//!
//! Handles service auth tokens for Gateway → Delivery Service communication.
//! Supports both:
//! - Clean-chat (`blue.catbird.chat.*`, every delivery-service procedure): PDS-issued user service auth tokens (Bearer)
//!   and direct Delivery Service routing.
//! - Legacy MLS (`blue.catbird.mlsChat.*`): Gateway-issued ES256 service tokens (Bearer)
//!   and direct Delivery Service routing.
use super::atproto_client::MAX_RESPONSE_SIZE;
use crate::config::AppState;
use crate::error::{AppError, AppResult};
use crate::models::CatbirdSession;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::Utc;
use futures_util::StreamExt;
use p256::ecdsa::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use p256::pkcs8::DecodePrivateKey;
use p256::EncodedPoint;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use uuid::Uuid;

/// Every authenticated clean-chat procedure the delivery service serves under `blue.catbird.chat.*`
/// (`D-01` + `Wave-1b` + invite links: exact 44 live RPCs from `blue.catbird.chat.authFull`;
/// public unauthenticated `blue.catbird.chat.getInviteLinkPreview` and WS-only
/// `blue.catbird.chat.subscribeEvents` are intentionally excluded).
pub const CHAT_ENDPOINTS: &[&str] = &[
    "blue.catbird.chat.acceptConversation",
    "blue.catbird.chat.acknowledgeEntries",
    "blue.catbird.chat.acknowledgeWelcome",
    "blue.catbird.chat.activateReset",
    "blue.catbird.chat.approveDevice",
    "blue.catbird.chat.cancelDirectRequestPreparation",
    "blue.catbird.chat.cancelLeafRecovery",
    "blue.catbird.chat.cancelLeave",
    "blue.catbird.chat.closeConversation",
    "blue.catbird.chat.createConversation",
    "blue.catbird.chat.createInviteLink",
    "blue.catbird.chat.enrollDevice",
    "blue.catbird.chat.getConversationState",
    "blue.catbird.chat.getConversations",
    "blue.catbird.chat.getDeviceKey",
    "blue.catbird.chat.getDevices",
    "blue.catbird.chat.getDirectRequestOutcome",
    "blue.catbird.chat.getEntries",
    "blue.catbird.chat.getLeafRecoveryInbox",
    "blue.catbird.chat.getOwnDevices",
    "blue.catbird.chat.getPendingWelcomes",
    "blue.catbird.chat.getSubscriptionTicket",
    "blue.catbird.chat.listInviteLinks",
    "blue.catbird.chat.listJoinRequests",
    "blue.catbird.chat.listOwnJoinRequests",
    "blue.catbird.chat.prepareDirectRequest",
    "blue.catbird.chat.publishDirectRequest",
    "blue.catbird.chat.publishDirectRequestKeys",
    "blue.catbird.chat.publishTyping",
    "blue.catbird.chat.redeemInviteLink",
    "blue.catbird.chat.registerPushGateway",
    "blue.catbird.chat.rejectWelcome",
    "blue.catbird.chat.relaySpaceCredential",
    "blue.catbird.chat.relaySpaceRead",
    "blue.catbird.chat.replenishKeyPackages",
    "blue.catbird.chat.requestLeafRecovery",
    "blue.catbird.chat.requestLeave",
    "blue.catbird.chat.requestReset",
    "blue.catbird.chat.resolveJoinRequest",
    "blue.catbird.chat.revokeDevice",
    "blue.catbird.chat.revokeInviteLink",
    "blue.catbird.chat.sendMessage",
    "blue.catbird.chat.submitTransition",
    "blue.catbird.chat.withdrawJoinRequest",
];

/// Exact proxy body limit per procedure. The direct-request procedures mirror
/// the delivery service's route limits (a 16 MiB signed publication bundle, a
/// 64 KiB signed prepare/cancel); `com.atproto.repo.uploadBlob` matches the
/// 11 MiB route body limit so 10 MiB attachments plus AEAD overhead succeed;
/// every other procedure keeps 10 MiB.
pub fn proxy_body_limit(lexicon: &str) -> usize {
    match lexicon {
        "blue.catbird.chat.publishDirectRequest" | "blue.catbird.chat.publishDirectRequestKeys" => {
            16 * 1024 * 1024
        }
        "blue.catbird.chat.prepareDirectRequest"
        | "blue.catbird.chat.cancelDirectRequestPreparation" => 64 * 1024,
        "com.atproto.repo.uploadBlob" => 11 * 1024 * 1024,
        _ => 10 * 1024 * 1024,
    }
}

/// Public EC P-256 JWK embedded in DPoP proof headers (deny_unknown_fields)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicP256Jwk {
    pub kty: String,
    pub crv: String,
    pub x: String,
    pub y: String,
}

/// DPoP proof JWT header (deny_unknown_fields)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DpopProofHeader {
    pub typ: String,
    pub alg: String,
    pub jwk: PublicP256Jwk,
}

/// Exact claims for DPoP proof JWTs (deny_unknown_fields)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DpopProofClaims {
    pub htm: String,
    pub htu: String,
    pub ath: String,
    pub iat: i64,
    pub jti: String,
}

/// Extract PublicP256Jwk from an EC P-256 VerifyingKey
pub fn public_p256_jwk_from_verifying_key(vk: &VerifyingKey) -> PublicP256Jwk {
    let encoded_point = vk.to_encoded_point(false);
    let x_bytes = encoded_point.x().expect("uncompressed point has x");
    let y_bytes = encoded_point.y().expect("uncompressed point has y");
    PublicP256Jwk {
        kty: "EC".to_string(),
        crv: "P-256".to_string(),
        x: URL_SAFE_NO_PAD.encode(x_bytes),
        y: URL_SAFE_NO_PAD.encode(y_bytes),
    }
}

/// Extract PublicP256Jwk from an EC P-256 SigningKey
pub fn public_p256_jwk_from_signing_key(sk: &SigningKey) -> PublicP256Jwk {
    public_p256_jwk_from_verifying_key(&sk.verifying_key())
}

/// Calculate RFC 7638 SHA-256 thumbprint (base64url URL_SAFE_NO_PAD) for an EC P-256 JWK
pub fn calculate_rfc7638_jkt(jwk: &PublicP256Jwk) -> String {
    // Canonical JSON with keys in lexicographical order: crv, kty, x, y
    let canonical_json = format!(
        r#"{{"crv":"{}","kty":"{}","x":"{}","y":"{}"}}"#,
        jwk.crv, jwk.kty, jwk.x, jwk.y
    );
    let digest = Sha256::digest(canonical_json.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Calculate RFC 7638 thumbprint for a P-256 SigningKey
pub fn p256_jwk_thumbprint(sk: &SigningKey) -> String {
    let jwk = public_p256_jwk_from_signing_key(sk);
    calculate_rfc7638_jkt(&jwk)
}

/// Calculate RFC 7638 thumbprint for a P-256 VerifyingKey
pub fn p256_verifying_key_thumbprint(vk: &VerifyingKey) -> String {
    let jwk = public_p256_jwk_from_verifying_key(vk);
    calculate_rfc7638_jkt(&jwk)
}

/// Calculate access token hash (ath) for DPoP proof
pub fn calculate_ath(token: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()))
}

/// Parse a P-256 signing key from PEM, base64 SEC1, or base64 PKCS#8 DER
pub fn parse_p256_signing_key(input: &str) -> AppResult<SigningKey> {
    let trimmed = input.trim();
    if trimmed.starts_with("-----BEGIN") {
        return SigningKey::from_pkcs8_pem(trimmed)
            .map_err(|e| AppError::Crypto(format!("Failed to parse PEM signing key: {e}")));
    }
    let decoded = STANDARD
        .decode(trimmed)
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
        .map_err(|e| AppError::Crypto(format!("Failed to decode base64 signing key: {e}")))?;

    if decoded.len() == 32 {
        SigningKey::from_slice(&decoded)
            .map_err(|e| AppError::Crypto(format!("Invalid 32-byte SEC1 signing key: {e}")))
    } else {
        SigningKey::from_pkcs8_der(&decoded)
            .map_err(|e| AppError::Crypto(format!("Failed to parse PKCS#8 DER signing key: {e}")))
    }
}

/// Generate a DPoP proof JWT for clean-chat HTTP XRPC calls
pub fn generate_dpop_proof(
    dpop_signing_key: &SigningKey,
    method: &str,
    htu: &str,
    access_token: &str,
    iat: i64,
) -> AppResult<String> {
    let jwk = public_p256_jwk_from_signing_key(dpop_signing_key);
    let header = DpopProofHeader {
        typ: "dpop+jwt".to_string(),
        alg: "ES256".to_string(),
        jwk,
    };

    let mut random_bytes = [0u8; 24];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut random_bytes);
    let jti = URL_SAFE_NO_PAD.encode(random_bytes);

    let claims = DpopProofClaims {
        htm: method.to_ascii_uppercase(),
        htu: htu.to_string(),
        ath: calculate_ath(access_token),
        iat,
        jti,
    };

    let encoded_header = URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&header).map_err(|e| AppError::Internal(e.to_string()))?);
    let encoded_payload = URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&claims).map_err(|e| AppError::Internal(e.to_string()))?);

    let signing_input = format!("{}.{}", encoded_header, encoded_payload);
    let signature: Signature = dpop_signing_key.sign(signing_input.as_bytes());
    let encoded_signature = URL_SAFE_NO_PAD.encode(signature.to_bytes());

    Ok(format!("{}.{}", signing_input, encoded_signature))
}

/// Verify a DPoP proof JWT against expected method, htu, access_token, JKT, and timestamp
pub fn verify_dpop_proof(
    proof_jwt: &str,
    expected_method: &str,
    expected_htu: &str,
    access_token: &str,
    expected_jkt: Option<&str>,
    trusted_now: i64,
) -> AppResult<DpopProofClaims> {
    let parts: Vec<&str> = proof_jwt.split('.').collect();
    if parts.len() != 3 {
        return Err(AppError::BadRequest("invalid DPoP proof JWT format".into()));
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|e| AppError::BadRequest(format!("invalid base64url DPoP header: {e}")))?;
    let header: DpopProofHeader = serde_json::from_slice(&header_bytes)
        .map_err(|e| AppError::BadRequest(format!("invalid DPoP header JSON: {e}")))?;

    if header.typ != "dpop+jwt" || header.alg != "ES256" {
        return Err(AppError::BadRequest(
            "unsupported DPoP proof header alg/typ".into(),
        ));
    }
    if header.jwk.kty != "EC" || header.jwk.crv != "P-256" {
        return Err(AppError::BadRequest(
            "DPoP proof JWK must be EC P-256".into(),
        ));
    }

    let proof_jkt = calculate_rfc7638_jkt(&header.jwk);
    if let Some(expected) = expected_jkt {
        if proof_jkt != expected {
            return Err(AppError::BadRequest(format!(
                "DPoP proof JKT mismatch: got {}, expected {}",
                proof_jkt, expected
            )));
        }
    }

    let x_bytes = URL_SAFE_NO_PAD
        .decode(&header.jwk.x)
        .map_err(|e| AppError::BadRequest(format!("invalid base64url jwk.x: {e}")))?;
    let y_bytes = URL_SAFE_NO_PAD
        .decode(&header.jwk.y)
        .map_err(|e| AppError::BadRequest(format!("invalid base64url jwk.y: {e}")))?;
    if x_bytes.len() != 32 || y_bytes.len() != 32 {
        return Err(AppError::BadRequest(
            "invalid P-256 coordinate length".into(),
        ));
    }

    let mut point_bytes = Vec::with_capacity(65);
    point_bytes.push(0x04);
    point_bytes.extend_from_slice(&x_bytes);
    point_bytes.extend_from_slice(&y_bytes);

    let encoded_point = EncodedPoint::from_bytes(&point_bytes)
        .map_err(|e| AppError::BadRequest(format!("invalid P-256 encoded point: {e}")))?;
    let verifying_key = VerifyingKey::from_encoded_point(&encoded_point)
        .map_err(|e| AppError::BadRequest(format!("invalid P-256 verifying key: {e}")))?;

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|e| AppError::BadRequest(format!("invalid base64url signature: {e}")))?;
    let signature = Signature::from_slice(&sig_bytes)
        .map_err(|e| AppError::BadRequest(format!("invalid ES256 signature bytes: {e}")))?;

    verifying_key
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|e| {
            AppError::BadRequest(format!("DPoP proof signature verification failed: {e}"))
        })?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|e| AppError::BadRequest(format!("invalid base64url payload: {e}")))?;
    let claims: DpopProofClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|e| AppError::BadRequest(format!("invalid DPoP proof claims JSON: {e}")))?;

    if claims.htm != expected_method.to_ascii_uppercase() {
        return Err(AppError::BadRequest(format!(
            "DPoP htm mismatch: got {}, expected {}",
            claims.htm, expected_method
        )));
    }
    if claims.htu != expected_htu {
        return Err(AppError::BadRequest(format!(
            "DPoP htu mismatch: got {}, expected {}",
            claims.htu, expected_htu
        )));
    }
    let expected_ath = calculate_ath(access_token);
    if claims.ath != expected_ath {
        return Err(AppError::BadRequest(format!(
            "DPoP ath mismatch: got {}, expected {}",
            claims.ath, expected_ath
        )));
    }
    if (claims.iat - trusted_now).abs() > 60 {
        return Err(AppError::BadRequest(format!(
            "DPoP proof iat outside 60-second window: iat={}, now={}",
            claims.iat, trusted_now
        )));
    }

    let jti_decoded = URL_SAFE_NO_PAD
        .decode(&claims.jti)
        .map_err(|e| AppError::BadRequest(format!("invalid DPoP proof jti encoding: {e}")))?;
    if !(12..=32).contains(&jti_decoded.len()) {
        return Err(AppError::BadRequest(format!(
            "DPoP proof jti raw byte length {} outside [12, 32]",
            jti_decoded.len()
        )));
    }

    Ok(claims)
}

/// Service for generating MLS and clean-chat service auth tokens and proxying requests
pub struct MlsAuthService {
    state: Arc<AppState>,
}

impl MlsAuthService {
    pub fn new(state: Arc<AppState>) -> Self {
        Self { state }
    }

    /// Check if a lexicon is an MLS or clean-chat endpoint that should be routed directly
    pub fn is_mls_lexicon(lexicon: &str) -> bool {
        Self::is_clean_chat_lexicon(lexicon)
    }

    /// Check if a lexicon belongs to v1 legacy MLS (`blue.catbird.mlsChat.*`)
    pub fn is_v1_mls_lexicon(_lexicon: &str) -> bool {
        false
    }

    /// Check if a lexicon belongs to clean-chat (`blue.catbird.chat.*`)
    pub fn is_clean_chat_lexicon(lexicon: &str) -> bool {
        let prefix = "blue.catbird.chat";
        lexicon.len() > prefix.len()
            && lexicon.starts_with(prefix)
            && lexicon.as_bytes().get(prefix.len()) == Some(&b'.')
            && lexicon != "blue.catbird.chat.defs"
    }

    /// Check if direct MLS or clean-chat routing is enabled
    pub fn is_enabled(&self) -> bool {
        self.state.config.mls.service_url.is_some()
            || self.state.config.chat.enabled
            || std::env::var("CHAT_ENABLED")
                .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
                .unwrap_or(false)
    }

    /// Get the delivery service URL (loopback target)
    pub fn service_url(&self) -> Option<&str> {
        self.state.config.mls.service_url.as_deref().or_else(|| {
            if !self.state.config.chat.ds_internal_url.is_empty() {
                Some(self.state.config.chat.ds_internal_url.as_str())
            } else {
                None
            }
        })
    }

    pub fn chat_issuer(&self) -> &str {
        if !self.state.config.chat.issuer.is_empty() {
            &self.state.config.chat.issuer
        } else {
            "https://api.catbird.blue"
        }
    }

    pub fn chat_audience(&self) -> &str {
        if !self.state.config.chat.audience.is_empty() {
            &self.state.config.chat.audience
        } else {
            "did:web:mlschat.catbird.blue"
        }
    }

    pub fn chat_key_id(&self) -> String {
        if !self.state.config.chat.key_id.is_empty() {
            self.state.config.chat.key_id.clone()
        } else if let Some(ref ks) = self.state.key_store {
            ks.active_key().kid.clone()
        } else {
            "catbird-chat-key-1".to_string()
        }
    }

    pub fn chat_instance_id(&self) -> &str {
        if !self.state.config.chat.instance_id.is_empty() {
            &self.state.config.chat.instance_id
        } else {
            "e9a27f41-d4a6-4507-8687-b921733ec41a"
        }
    }

    pub fn chat_external_base(&self) -> &str {
        if !self.state.config.chat.external_base.is_empty() {
            &self.state.config.chat.external_base
        } else {
            "https://mlschat.catbird.blue"
        }
    }

    /// Generate legacy v1 service auth token for MLS requests (Bearer auth)
    pub fn generate_service_token(
        &self,
        session: &CatbirdSession,
        lexicon: &str,
    ) -> AppResult<String> {
        let gateway_did = self
            .state
            .config
            .mls
            .gateway_did
            .as_ref()
            .ok_or_else(|| AppError::Config("MLS gateway_did not configured".into()))?;

        let now = Utc::now().timestamp();

        let claims = json!({
            "iss": gateway_did,
            "sub": session.did,
            "aud": self.state.config.mls.service_did,
            "exp": now + 120,
            "iat": now,
            "lxm": lexicon,
            "jti": Uuid::new_v4().hyphenated().to_string(),
        });

        let key_store = self
            .state
            .key_store
            .as_ref()
            .ok_or_else(|| AppError::Config("KeyStore not configured".into()))?;
        let active_key = key_store.active_key();
        let signing_key = SigningKey::from(&active_key.secret_key);

        self.sign_jwt_with_kid(&claims, &signing_key, &active_key.kid)
    }

    /// Sign a JWT with ES256 and include kid in header
    fn sign_jwt_with_kid(
        &self,
        claims: &serde_json::Value,
        signing_key: &SigningKey,
        kid: &str,
    ) -> AppResult<String> {
        let header = json!({
            "alg": "ES256",
            "typ": "JWT",
            "kid": kid
        });

        let encoded_header = URL_SAFE_NO_PAD.encode(
            serde_json::to_string(&header)
                .map_err(|e| AppError::Internal(e.to_string()))?
                .as_bytes(),
        );
        let encoded_payload = URL_SAFE_NO_PAD.encode(
            serde_json::to_string(claims)
                .map_err(|e| AppError::Internal(e.to_string()))?
                .as_bytes(),
        );

        let signing_input = format!("{}.{}", encoded_header, encoded_payload);

        let signature: Signature = signing_key.sign(signing_input.as_bytes());
        let encoded_signature = URL_SAFE_NO_PAD.encode(signature.to_bytes());

        Ok(format!("{}.{}", signing_input, encoded_signature))
    }

    /// Make an authenticated request to the MLS/Chat delivery service
    pub async fn proxy_request(
        &self,
        session: &CatbirdSession,
        method: reqwest::Method,
        lexicon: &str,
        query_string: Option<&str>,
        body: Option<bytes::Bytes>,
        content_type: Option<&str>,
    ) -> AppResult<(u16, reqwest::header::HeaderMap, bytes::Bytes)> {
        if Self::is_clean_chat_lexicon(lexicon) {
            self.proxy_clean_chat_request(
                session,
                method,
                lexicon,
                query_string,
                body,
                content_type,
                None,
                None,
            )
            .await
        } else {
            self.proxy_v1_request(session, method, lexicon, query_string, body, content_type)
                .await
        }
    }

    /// Make a legacy v1 authenticated request to the MLS service (Authorization: Bearer)
    async fn proxy_v1_request(
        &self,
        session: &CatbirdSession,
        method: reqwest::Method,
        lexicon: &str,
        query_string: Option<&str>,
        body: Option<bytes::Bytes>,
        content_type: Option<&str>,
    ) -> AppResult<(u16, reqwest::header::HeaderMap, bytes::Bytes)> {
        let service_url = self
            .service_url()
            .ok_or_else(|| AppError::Config("MLS service_url not configured".into()))?;

        let url = if let Some(qs) = query_string {
            format!(
                "{}/xrpc/{}?{}",
                service_url.trim_end_matches('/'),
                lexicon,
                qs
            )
        } else {
            format!("{}/xrpc/{}", service_url.trim_end_matches('/'), lexicon)
        };

        let token = self.generate_service_token(session, lexicon)?;

        let mut request = self
            .state
            .http_client
            .request(method, &url)
            .header("Authorization", format!("Bearer {}", token));

        if let Some(ct) = content_type {
            request = request.header("Content-Type", ct);
        }

        if let Some(b) = body {
            request = request.body(b);
        }

        let response = request
            .send()
            .await
            .map_err(|e| AppError::Internal(format!("MLS request failed: {}", e)))?;

        let (status, headers, body) = self
            .read_bounded_mls_response(session, response, "MLS")
            .await?;

        tracing::debug!(
            lexicon = %lexicon,
            status = %status,
            body_len = %body.len(),
            "MLS direct proxy response"
        );

        Ok((status, headers, body))
    }

    async fn read_bounded_mls_response(
        &self,
        session: &CatbirdSession,
        response: reqwest::Response,
        label: &str,
    ) -> AppResult<(u16, reqwest::header::HeaderMap, bytes::Bytes)> {
        let status = response.status().as_u16();
        let mut headers = response.headers().clone();

        let had_content_encoding = headers.remove(reqwest::header::CONTENT_ENCODING).is_some();
        let content_length = if had_content_encoding {
            headers.remove(reqwest::header::CONTENT_LENGTH);
            None
        } else {
            headers
                .get(reqwest::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<usize>().ok())
        };

        if let Some(len) = content_length {
            if len > MAX_RESPONSE_SIZE {
                return Err(AppError::ResponseTooLarge(format!(
                    "{label} response size {len} bytes exceeds maximum allowed {MAX_RESPONSE_SIZE} bytes"
                )));
            }
        }

        let mut held_permit = if content_length.is_none()
            || had_content_encoding
            || content_length.is_some_and(|l| l > super::atproto_client::STREAM_THRESHOLD)
        {
            Some(
                self.state
                    .active_stream_semaphore
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| AppError::RateLimitExceeded { retry_after: 5 })?,
            )
        } else {
            None
        };

        let session_id_str = session.id.to_string();
        let mut stream = response.bytes_stream();
        let mut body_vec = Vec::with_capacity(content_length.unwrap_or(0).min(256 * 1024));

        while let Some(chunk_result) = stream.next().await {
            let chunk = chunk_result
                .map_err(|e| AppError::Internal(format!("Failed to read {label} response: {e}")))?;
            if body_vec.len() + chunk.len() > MAX_RESPONSE_SIZE {
                return Err(AppError::ResponseTooLarge(format!(
                    "{label} response exceeded maximum size of {MAX_RESPONSE_SIZE} bytes while reading"
                )));
            }
            if held_permit.is_none()
                && body_vec.len() + chunk.len() > super::atproto_client::STREAM_THRESHOLD
            {
                held_permit = Some(
                    self.state
                        .active_stream_semaphore
                        .clone()
                        .try_acquire_owned()
                        .map_err(|_| AppError::RateLimitExceeded { retry_after: 5 })?,
                );
            }
            self.state
                .rate_limit
                .check_and_record_bytes(&session_id_str, chunk.len() as u64)
                .await
                .map_err(|retry_after| AppError::RateLimitExceeded { retry_after })?;
            body_vec.extend_from_slice(&chunk);
        }

        if had_content_encoding || headers.contains_key(reqwest::header::CONTENT_LENGTH) {
            headers.insert(
                reqwest::header::CONTENT_LENGTH,
                reqwest::header::HeaderValue::from(body_vec.len()),
            );
        }

        Ok((status, headers, bytes::Bytes::from(body_vec)))
    }

    /// Make a clean-chat authenticated request (Authorization: Bearer <token>)
    #[allow(clippy::too_many_arguments)]
    pub async fn proxy_clean_chat_request(
        &self,
        session: &CatbirdSession,
        method: reqwest::Method,
        lexicon: &str,
        query_string: Option<&str>,
        body: Option<bytes::Bytes>,
        content_type: Option<&str>,
        device_id_override: Option<&str>,
        dpop_data: Option<&crate::middleware::SessionDpopData>,
    ) -> AppResult<(u16, reqwest::header::HeaderMap, bytes::Bytes)> {
        self.proxy_clean_chat_request_with_read_headers(
            session,
            method,
            lexicon,
            query_string,
            body,
            content_type,
            device_id_override,
            dpop_data,
            None,
        )
        .await
    }

    /// Make a clean-chat authenticated request while preserving optional Ed25519
    /// `catbird-chat-read` / `catbird-chat-read-signature` headers (`M-F07`).
    #[allow(clippy::too_many_arguments)]
    pub async fn proxy_clean_chat_request_with_read_headers(
        &self,
        session: &CatbirdSession,
        method: reqwest::Method,
        lexicon: &str,
        query_string: Option<&str>,
        body: Option<bytes::Bytes>,
        content_type: Option<&str>,
        device_id_override: Option<&str>,
        dpop_data: Option<&crate::middleware::SessionDpopData>,
        chat_read_headers: Option<(Option<&str>, Option<&str>)>,
    ) -> AppResult<(u16, reqwest::header::HeaderMap, bytes::Bytes)> {
        let service_url = self
            .service_url()
            .ok_or_else(|| AppError::Config("Chat delivery service URL not configured".into()))?;

        let url = if let Some(qs) = query_string {
            format!(
                "{}/xrpc/{}?{}",
                service_url.trim_end_matches('/'),
                lexicon,
                qs
            )
        } else {
            format!("{}/xrpc/{}", service_url.trim_end_matches('/'), lexicon)
        };

        // Determine device ID:
        // 1. Explicit override (e.g. from x-catbird-chat-device-id header)
        // 2. Request body (actorDeviceId / deviceId / recipientDeviceId)
        // 3. Query string (actorDeviceId / deviceId / recipientDeviceId on GET procedures)
        // 4. Database lookup for session.did in chat.devices (active device)
        // 5. Fallback UUIDv4
        let device_id = if let Some(id) =
            extract_chat_device_id(device_id_override, body.as_deref())?
        {
            id
        } else if let Some(id) = extract_chat_device_id_from_query(query_string)? {
            id
        } else if let Some(ref pool) = self.state.push_db {
            let row: Option<(Uuid,)> = sqlx::query_as(
                "SELECT device_id FROM chat.devices WHERE user_did = $1 AND status = 'active' ORDER BY updated_at DESC LIMIT 1",
            )
            .bind(&session.did)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
            row.map(|(id,)| id.hyphenated().to_string())
                .unwrap_or_else(|| Uuid::new_v4().hyphenated().to_string())
        } else {
            Uuid::new_v4().hyphenated().to_string()
        };

        // Obtain PDS-issued user service auth token using preloaded gateway DPoP key material when available
        let provider = super::service_auth::ServiceAuthProvider::new(self.state.clone());
        let token = if let Some(dpop) = dpop_data {
            provider.token_for_with_dpop(session, lexicon, dpop).await?
        } else {
            provider.token_for(session, lexicon).await?
        };

        let mut request = self
            .state
            .http_client
            .request(method, &url)
            .header("Authorization", format!("Bearer {}", token))
            .header("x-catbird-chat-device-id", &device_id);

        if let Some((read_claim, read_sig)) = chat_read_headers {
            if let Some(claim) = read_claim {
                request = request.header("catbird-chat-read", claim);
            }
            if let Some(sig) = read_sig {
                request = request.header("catbird-chat-read-signature", sig);
            }
        }

        if let Some(ct) = content_type {
            request = request.header("Content-Type", ct);
        }

        if let Some(b) = body {
            request = request.body(b);
        }

        let response = request
            .send()
            .await
            .map_err(|e| AppError::Internal(format!("Chat request failed: {}", e)))?;

        let (status, headers, body) = self
            .read_bounded_mls_response(session, response, "Chat")
            .await?;

        if lexicon != "blue.catbird.chat.relaySpaceRead" {
            probe_bytes_encoding(lexicon, status, &body);
        }

        tracing::debug!(
            lexicon = %lexicon,
            status = %status,
            body_len = %body.len(),
            "Clean-chat direct proxy response"
        );

        Ok((status, headers, body))
    }
}

/// Validate a client-supplied chat device identifier (`1..=128` ASCII `[A-Za-z0-9._:-]`).
pub fn validate_chat_device_id(id: &str) -> AppResult<&str> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err(AppError::BadRequest("Invalid chat device ID".into()));
    }
    Ok(id)
}

fn deserialize_optional_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct StringOrIgnore;
    impl<'de> serde::de::Visitor<'de> for StringOrIgnore {
        type Value = Option<String>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a string or any JSON value")
        }

        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(Some(v.to_owned()))
        }

        fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
            Ok(Some(v))
        }

        fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2: serde::Deserializer<'de>>(
            self,
            deserializer: D2,
        ) -> Result<Self::Value, D2::Error> {
            deserializer.deserialize_any(self)
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
            Ok(None)
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> Result<Self::Value, A::Error> {
            while map
                .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                .is_some()
            {}
            Ok(None)
        }
    }

    deserializer.deserialize_any(StringOrIgnore)
}

#[derive(Default, serde::Deserialize)]
struct ChatDeviceIdFields {
    #[serde(
        rename = "actorDeviceId",
        default,
        deserialize_with = "deserialize_optional_string"
    )]
    actor_device_id: Option<String>,
    #[serde(
        rename = "deviceId",
        default,
        deserialize_with = "deserialize_optional_string"
    )]
    device_id: Option<String>,
    #[serde(
        rename = "recipientDeviceId",
        default,
        deserialize_with = "deserialize_optional_string"
    )]
    recipient_device_id: Option<String>,
}

impl ChatDeviceIdFields {
    fn into_first_id(self) -> Option<String> {
        self.actor_device_id
            .or(self.device_id)
            .or(self.recipient_device_id)
    }
}

fn deserialize_optional_fields<'de, D>(
    deserializer: D,
) -> Result<Option<ChatDeviceIdFields>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct FieldsOrIgnore;
    impl<'de> serde::de::Visitor<'de> for FieldsOrIgnore {
        type Value = Option<ChatDeviceIdFields>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("an object or any JSON value")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
            let de = serde::de::value::MapAccessDeserializer::new(map);
            ChatDeviceIdFields::deserialize(de).map(Some)
        }

        fn visit_some<D2: serde::Deserializer<'de>>(
            self,
            deserializer: D2,
        ) -> Result<Self::Value, D2::Error> {
            deserializer.deserialize_any(self)
        }

        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
            Ok(None)
        }
    }

    deserializer.deserialize_any(FieldsOrIgnore)
}

#[derive(Default, serde::Deserialize)]
struct SignedRequestInner {
    #[serde(default, deserialize_with = "deserialize_optional_fields")]
    body: Option<ChatDeviceIdFields>,
}

fn deserialize_optional_signed_request<'de, D>(
    deserializer: D,
) -> Result<Option<SignedRequestInner>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct SignedReqOrIgnore;
    impl<'de> serde::de::Visitor<'de> for SignedReqOrIgnore {
        type Value = Option<SignedRequestInner>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("signedRequest object or any JSON value")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
            let de = serde::de::value::MapAccessDeserializer::new(map);
            SignedRequestInner::deserialize(de).map(Some)
        }

        fn visit_some<D2: serde::Deserializer<'de>>(
            self,
            deserializer: D2,
        ) -> Result<Self::Value, D2::Error> {
            deserializer.deserialize_any(self)
        }

        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
            Ok(None)
        }
    }

    deserializer.deserialize_any(SignedReqOrIgnore)
}

#[derive(Default, serde::Deserialize)]
struct ChatDeviceIdEnvelope {
    #[serde(
        rename = "signedRequest",
        default,
        deserialize_with = "deserialize_optional_signed_request"
    )]
    signed_request: Option<SignedRequestInner>,
    #[serde(default, deserialize_with = "deserialize_optional_fields")]
    body: Option<ChatDeviceIdFields>,
    #[serde(
        rename = "actorDeviceId",
        default,
        deserialize_with = "deserialize_optional_string"
    )]
    actor_device_id: Option<String>,
    #[serde(
        rename = "deviceId",
        default,
        deserialize_with = "deserialize_optional_string"
    )]
    device_id: Option<String>,
    #[serde(
        rename = "recipientDeviceId",
        default,
        deserialize_with = "deserialize_optional_string"
    )]
    recipient_device_id: Option<String>,
}

/// Extract and validate `x-catbird-chat-device-id` from client header override or JSON body
/// without allocating a full `serde_json::Value` DOM over ciphertext/commit payloads.
pub fn extract_chat_device_id(
    device_id_override: Option<&str>,
    body: Option<&[u8]>,
) -> AppResult<Option<String>> {
    if let Some(id) = device_id_override {
        return Ok(Some(validate_chat_device_id(id)?.to_string()));
    }
    if let Some(raw_body) = body {
        if let Ok(env) = serde_json::from_slice::<ChatDeviceIdEnvelope>(raw_body) {
            let candidate = if let Some(sr_body) = env.signed_request.and_then(|sr| sr.body) {
                sr_body.into_first_id()
            } else if let Some(inner_body) = env.body {
                inner_body.into_first_id()
            } else {
                env.actor_device_id
                    .or(env.device_id)
                    .or(env.recipient_device_id)
            };
            if let Some(id) = candidate {
                return Ok(Some(validate_chat_device_id(&id)?.to_string()));
            }
        }
    }
    Ok(None)
}

/// Extract and validate `actorDeviceId` / `deviceId` / `recipientDeviceId` from an XRPC query string.
fn extract_chat_device_id_from_query(query_string: Option<&str>) -> AppResult<Option<String>> {
    let Some(qs) = query_string.filter(|q| !q.is_empty()) else {
        return Ok(None);
    };
    let mut actor_device_id = None;
    let mut device_id = None;
    let mut recipient_device_id = None;
    for (key, value) in url::form_urlencoded::parse(qs.as_bytes()) {
        match key.as_ref() {
            "actorDeviceId" if actor_device_id.is_none() => {
                actor_device_id = Some(value.into_owned());
            }
            "deviceId" if device_id.is_none() => {
                device_id = Some(value.into_owned());
            }
            "recipientDeviceId" if recipient_device_id.is_none() => {
                recipient_device_id = Some(value.into_owned());
            }
            _ => {}
        }
    }
    if let Some(id) = actor_device_id.or(device_id).or(recipient_device_id) {
        return Ok(Some(validate_chat_device_id(&id)?.to_string()));
    }
    Ok(None)
}

/// Fast byte-level check for `probe_bytes_encoding`:
/// - Returns `Some(false)` when none of `BYTE_FIELDS` appear in `body` at all.
/// - Returns `Some(true)` when at least one `BYTE_FIELDS` key appears and EVERY occurrence
///   is immediately encoded as `{"$bytes": ...}` or `null` (so no bare-string fault exists).
/// - Returns `None` if any occurrence might be a bare string or malformed object, triggering
///   the full structured `serde_json::Value` diagnostic walk.
fn fast_check_byte_fields_clean(body: &[u8]) -> Option<bool> {
    let len = body.len();
    let mut saw_any = false;
    let mut i = 0usize;
    while i + 9 < len {
        if body[i] != b'"' {
            i += 1;
            continue;
        }
        let key_len = match body[i + 1] {
            b'g' if body[i..].starts_with(b"\"groupId\"") => 9,
            b'g' if body[i..].starts_with(b"\"groupContextHash\"") => 18,
            b'c' if body[i..].starts_with(b"\"confirmationTag\"") => 17,
            _ => {
                i += 1;
                continue;
            }
        };
        let mut cursor = i + key_len;
        i = cursor;
        while cursor < len && body[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if cursor >= len || body[cursor] != b':' {
            continue;
        }
        saw_any = true;
        cursor += 1;
        while cursor < len && body[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if cursor >= len {
            return None;
        }
        if body[cursor..].starts_with(b"null") {
            i = cursor + 4;
            continue;
        }
        if body[cursor] != b'{' {
            return None;
        }
        cursor += 1;
        while cursor < len && body[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if !body[cursor..].starts_with(b"\"$bytes\"") {
            return None;
        }
        i = cursor + 8;
    }
    Some(saw_any)
}

/// TEMPORARY diagnostic (2026-08-22). The iOS client cannot decode
/// `coordinates.groupId`: the lexicon declares it as `bytes`, whose JSON contract
/// is `{"$bytes": "<base64>"}`, but some mls-ds producers hand-roll `json!` and
/// emit a bare base64 string. Device views are correct, so the fault is
/// path-specific and we need production traffic to say which response shape is
/// wrong.
///
/// Reports only the JSON *type* of each byte-typed field plus a collapsed path.
/// Never logs a value, so no conversation metadata, key material, or token can
/// leak through it. Remove once the offending producer is fixed.
fn probe_bytes_encoding(lexicon: &str, status: u16, body: &[u8]) {
    /// Fields the chat lexicon declares as `bytes`.
    const BYTE_FIELDS: [&str; 3] = ["groupId", "groupContextHash", "confirmationTag"];
    /// Bound the work: a probe must never become the reason a request is slow.
    const MAX_PROBE_BYTES: usize = 512 * 1024;

    if status != 200
        || !lexicon.starts_with("blue.catbird.chat.")
        || body.is_empty()
        || body.len() > MAX_PROBE_BYTES
    {
        return;
    }

    match fast_check_byte_fields_clean(body) {
        Some(false) => return,
        Some(true) if !tracing::enabled!(tracing::Level::DEBUG) => return,
        _ => {}
    }

    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return;
    };

    fn walk(
        value: &serde_json::Value,
        path: &mut Vec<String>,
        out: &mut std::collections::BTreeMap<String, &'static str>,
    ) {
        match value {
            serde_json::Value::Object(map) => {
                for (key, child) in map {
                    if BYTE_FIELDS.contains(&key.as_str()) {
                        let kind = match child {
                            serde_json::Value::String(_) => "BARE-STRING",
                            serde_json::Value::Object(o) if o.contains_key("$bytes") => "$bytes",
                            serde_json::Value::Object(_) => "object-without-$bytes",
                            serde_json::Value::Null => "null",
                            _ => "other",
                        };
                        let mut full = path.join(".");
                        if !full.is_empty() {
                            full.push('.');
                        }
                        full.push_str(key);
                        out.insert(full, kind);
                    }
                    path.push(key.clone());
                    walk(child, path, out);
                    path.pop();
                }
            }
            // Only the first element: the encoding is uniform per producer, and
            // this keeps the probe O(depth) rather than O(page size).
            serde_json::Value::Array(items) => {
                if let Some(first) = items.first() {
                    path.push("[]".to_owned());
                    walk(first, path, out);
                    path.pop();
                }
            }
            _ => {}
        }
    }

    let mut findings = std::collections::BTreeMap::new();
    walk(&value, &mut Vec::new(), &mut findings);

    if findings.values().any(|kind| *kind == "BARE-STRING") {
        tracing::warn!(
            lexicon = %lexicon,
            findings = ?findings,
            "BYTES-PROBE: byte-typed field emitted as a bare string"
        );
    } else if !findings.is_empty() {
        tracing::info!(
            lexicon = %lexicon,
            findings = ?findings,
            "BYTES-PROBE: byte-typed fields encoded correctly"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_request_procedures_are_proxied_with_their_delivery_service_limits() {
        for nsid in [
            "blue.catbird.chat.prepareDirectRequest",
            "blue.catbird.chat.publishDirectRequest",
            "blue.catbird.chat.publishDirectRequestKeys",
            "blue.catbird.chat.cancelDirectRequestPreparation",
            "blue.catbird.chat.getDirectRequestOutcome",
            "blue.catbird.chat.getDeviceKey",
        ] {
            assert!(CHAT_ENDPOINTS.contains(&nsid), "{nsid} must be proxied");
        }
        assert_eq!(
            proxy_body_limit("blue.catbird.chat.publishDirectRequest"),
            16 * 1024 * 1024
        );
        assert_eq!(
            proxy_body_limit("blue.catbird.chat.prepareDirectRequest"),
            64 * 1024
        );
        assert_eq!(
            proxy_body_limit("blue.catbird.chat.sendMessage"),
            10 * 1024 * 1024
        );
        assert_eq!(
            proxy_body_limit("com.atproto.repo.uploadBlob"),
            11 * 1024 * 1024
        );
        assert!(
            proxy_body_limit("com.atproto.repo.uploadBlob") >= 10 * 1024 * 1024 + 16,
            "uploadBlob limit must fit 10 MiB plaintext plus AES-256-GCM tag overhead"
        );
    }

    #[test]
    fn invite_link_and_join_request_procedures_are_allowlisted_and_sorted() {
        assert_eq!(CHAT_ENDPOINTS.len(), 44);
        assert!(
            CHAT_ENDPOINTS.windows(2).all(|pair| pair[0] < pair[1]),
            "CHAT_ENDPOINTS must be strictly sorted and deduplicated"
        );
        for nsid in [
            "blue.catbird.chat.createInviteLink",
            "blue.catbird.chat.listInviteLinks",
            "blue.catbird.chat.listJoinRequests",
            "blue.catbird.chat.listOwnJoinRequests",
            "blue.catbird.chat.redeemInviteLink",
            "blue.catbird.chat.resolveJoinRequest",
            "blue.catbird.chat.revokeInviteLink",
            "blue.catbird.chat.withdrawJoinRequest",
        ] {
            assert!(CHAT_ENDPOINTS.contains(&nsid), "{nsid} must be allowlisted");
            assert!(
                MlsAuthService::is_clean_chat_lexicon(nsid),
                "{nsid} must be routed as clean chat"
            );
        }
        assert!(
            !CHAT_ENDPOINTS.contains(&"blue.catbird.chat.getInviteLinkPreview"),
            "public unauthenticated getInviteLinkPreview must not be in CHAT_ENDPOINTS"
        );
    }

    #[test]
    fn test_is_mls_lexicon_recognition() {
        // Legacy v1 MLS endpoints must NOT be routed as active MLS endpoints
        assert!(!MlsAuthService::is_mls_lexicon(
            "blue.catbird.mlsChat.getConvos"
        ));
        assert!(!MlsAuthService::is_mls_lexicon(
            "blue.catbird.mlsChat.sendMessage"
        ));
        assert!(!MlsAuthService::is_mls_lexicon(
            "blue.catbird.mlsChat.publishKeyPackages"
        ));
        assert!(!MlsAuthService::is_v1_mls_lexicon(
            "blue.catbird.mlsChat.getConvos"
        ));
        assert!(!MlsAuthService::is_clean_chat_lexicon(
            "blue.catbird.mlsChat.getConvos"
        ));

        // All 44 authenticated clean-chat procedures
        for endpoint in CHAT_ENDPOINTS {
            assert!(
                MlsAuthService::is_mls_lexicon(endpoint),
                "Endpoint {endpoint} must be recognized by is_mls_lexicon"
            );
            assert!(
                MlsAuthService::is_clean_chat_lexicon(endpoint),
                "Endpoint {endpoint} must be recognized by is_clean_chat_lexicon"
            );
            assert!(
                !MlsAuthService::is_v1_mls_lexicon(endpoint),
                "Endpoint {endpoint} must NOT be recognized by is_v1_mls_lexicon"
            );
        }

        // Non-MLS endpoints
        assert!(!MlsAuthService::is_mls_lexicon("app.bsky.feed.getTimeline"));
        assert!(!MlsAuthService::is_mls_lexicon(
            "chat.bsky.convo.listConvos"
        ));
        assert!(!MlsAuthService::is_mls_lexicon(
            "com.atproto.repo.getRecord"
        ));
        assert!(!MlsAuthService::is_mls_lexicon("blue.catbird.chat.defs"));
        assert!(!MlsAuthService::is_clean_chat_lexicon(
            "blue.catbird.chat.defs"
        ));
    }

    #[test]
    fn test_rfc7638_jkt_calculation() {
        let signing_key = SigningKey::random(&mut rand::thread_rng());
        let jwk = public_p256_jwk_from_signing_key(&signing_key);

        assert_eq!(jwk.kty, "EC");
        assert_eq!(jwk.crv, "P-256");
        assert_eq!(URL_SAFE_NO_PAD.decode(&jwk.x).unwrap().len(), 32);
        assert_eq!(URL_SAFE_NO_PAD.decode(&jwk.y).unwrap().len(), 32);

        let jkt = calculate_rfc7638_jkt(&jwk);
        // Base64url without padding SHA-256 is exactly 43 characters
        assert_eq!(jkt.len(), 43);
        assert_eq!(p256_jwk_thumbprint(&signing_key), jkt);
    }

    #[test]
    fn test_dpop_proof_generation_and_verification() {
        let dpop_key = SigningKey::random(&mut rand::thread_rng());
        let dpop_jkt = p256_jwk_thumbprint(&dpop_key);

        let method = "POST";
        let htu = "https://mlschat.catbird.blue/xrpc/blue.catbird.chat.sendMessage";
        let access_token = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.test_signature";
        let now = 1700000000;

        let proof = generate_dpop_proof(&dpop_key, method, htu, access_token, now).unwrap();

        // Verify valid proof
        let claims =
            verify_dpop_proof(&proof, method, htu, access_token, Some(&dpop_jkt), now).unwrap();

        assert_eq!(claims.htm, "POST");
        assert_eq!(claims.htu, htu);
        assert_eq!(claims.ath, calculate_ath(access_token));
        assert_eq!(claims.iat, now);
        assert!(!claims.jti.is_empty());

        // Test tampering detection
        // 1. Wrong method
        assert!(verify_dpop_proof(&proof, "GET", htu, access_token, Some(&dpop_jkt), now).is_err());
        // 2. Wrong htu
        assert!(verify_dpop_proof(
            &proof,
            method,
            "https://mlschat.catbird.blue/xrpc/blue.catbird.chat.getEntries",
            access_token,
            Some(&dpop_jkt),
            now
        )
        .is_err());
        // 3. Wrong access token (ath mismatch)
        assert!(
            verify_dpop_proof(&proof, method, htu, "tampered_token", Some(&dpop_jkt), now).is_err()
        );
        // 4. Wrong JKT
        assert!(verify_dpop_proof(
            &proof,
            method,
            htu,
            access_token,
            Some("different_jkt_43_chars_long_aaaaaaaaaaaaaa"),
            now
        )
        .is_err());
        // 5. Expired / clock skew > 60s
        assert!(
            verify_dpop_proof(&proof, method, htu, access_token, Some(&dpop_jkt), now + 61)
                .is_err()
        );
        assert!(
            verify_dpop_proof(&proof, method, htu, access_token, Some(&dpop_jkt), now - 61)
                .is_err()
        );
    }

    #[test]
    fn test_parse_p256_signing_key() {
        let key = SigningKey::random(&mut rand::thread_rng());
        let sec1_bytes = key.to_bytes();
        let base64_sec1 = STANDARD.encode(sec1_bytes);

        let parsed = parse_p256_signing_key(&base64_sec1).unwrap();
        assert_eq!(parsed.to_bytes(), key.to_bytes());

        // Test URL_SAFE base64 as well
        let url_safe_sec1 = URL_SAFE_NO_PAD.encode(sec1_bytes);
        let parsed_url_safe = parse_p256_signing_key(&url_safe_sec1).unwrap();
        assert_eq!(parsed_url_safe.to_bytes(), key.to_bytes());
    }

    #[tokio::test]
    async fn test_b5_validate_and_extract_chat_device_id_rejects_malformed_ids() {
        use wiremock::matchers::any;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let pds = MockServer::start().await;
        let mls_srv = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&pds)
            .await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&mls_srv)
            .await;

        let mut config = crate::config::AppConfig::test_default();
        config.mls.service_url = Some(mls_srv.uri());

        let redis_url =
            std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".to_string());
        let redis_client = redis::Client::open(redis_url.as_str()).unwrap();
        let redis = redis::aio::ConnectionManager::new(redis_client)
            .await
            .unwrap();

        let state = Arc::new(crate::config::AppState {
            config: Arc::new(config),
            http_client: reqwest::Client::new(),
            raw_http_client: crate::services::build_hardened_raw_http_client().unwrap(),
            redis,
            push_db: None,
            key_store: None,
            oauth_client: None,
            catmos_oauth_client: None,
            catmos_oauth_scopes: vec![],
            catmos_oauth_upgrade_scopes: vec![],
            trusted_proxies: vec![],
            auth_store: None,
            push: None,
            dpop_nonce_cache: Arc::new(crate::services::DpopNonceCache::new()),
            session_encryption_key: None,
            active_stream_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
            rate_limit: Arc::new(crate::middleware::RateLimitState::default()),
            session_index_ready: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            session_index_readiness: Arc::new(tokio::sync::Notify::new()),
        });

        let session = CatbirdSession {
            id: Uuid::new_v4(),
            did: "did:plc:z72i7hdynmk6r22z27h6tvur".to_string(),
            handle: "alice.test".to_string(),
            pds_url: pds.uri(),
            access_token: "mock-token".to_string(),
            refresh_token: "mock-refresh".to_string(),
            scopes: vec!["atproto".to_string()],
            access_token_expires_at: Utc::now() + chrono::Duration::hours(1),
            created_at: Utc::now(),
            last_used_at: Utc::now(),
            granted_scopes: vec!["atproto".to_string()],
        };

        let secret_key = p256::SecretKey::random(&mut rand::thread_rng());
        let crypto_key = jose_jwk::crypto::Key::from(secret_key);
        let dpop_key = jose_jwk::Key::from(&crypto_key);
        let dpop_data = crate::middleware::SessionDpopData {
            dpop_key,
            dpop_host_nonce: String::new(),
        };

        let svc = MlsAuthService::new(state);
        let overlong = "a".repeat(129);
        for bad_id in [
            "",
            overlong.as_str(),
            "device id with spaces",
            "dev\r\nx-injected:1",
            "../traversal",
            "dev;drop",
        ] {
            let err = svc
                .proxy_clean_chat_request(
                    &session,
                    reqwest::Method::GET,
                    "blue.catbird.chat.getConversations",
                    None,
                    None,
                    None,
                    Some(bad_id),
                    Some(&dpop_data),
                )
                .await
                .expect_err(&format!("invalid header device_id '{bad_id}' must fail"));
            assert!(
                matches!(err, AppError::BadRequest(_)),
                "Expected BadRequest for invalid header device_id '{bad_id}', got: {err:?}"
            );

            let body = bytes::Bytes::from(
                serde_json::to_vec(&serde_json::json!({ "actorDeviceId": bad_id })).unwrap(),
            );
            let body_err = svc
                .proxy_clean_chat_request(
                    &session,
                    reqwest::Method::POST,
                    "blue.catbird.chat.sendMessage",
                    None,
                    Some(body),
                    Some("application/json"),
                    None,
                    Some(&dpop_data),
                )
                .await
                .expect_err(&format!("invalid body actorDeviceId '{bad_id}' must fail"));
            assert!(
                matches!(body_err, AppError::BadRequest(_)),
                "Expected BadRequest for invalid body actorDeviceId '{bad_id}', got: {body_err:?}"
            );
        }
    }

    #[test]
    fn test_zero_dom_extract_chat_device_id_and_query_and_fast_bytes_probe() {
        let nested = serde_json::to_vec(&serde_json::json!({
            "signedRequest": {
                "signature": "c2ln",
                "body": {
                    "actorDeviceId": "018f3f6a-7b2c-4d91-8a5e-0f123456789a",
                    "applicationMessage": { "bytes": "A".repeat(32_768) }
                }
            }
        }))
        .unwrap();
        assert_eq!(
            extract_chat_device_id(None, Some(&nested))
                .unwrap()
                .as_deref(),
            Some("018f3f6a-7b2c-4d91-8a5e-0f123456789a")
        );

        let non_string_fallback = serde_json::to_vec(&serde_json::json!({
            "actorDeviceId": 12345,
            "deviceId": "dev-valid-01"
        }))
        .unwrap();
        assert_eq!(
            extract_chat_device_id(None, Some(&non_string_fallback))
                .unwrap()
                .as_deref(),
            Some("dev-valid-01")
        );

        assert_eq!(
            extract_chat_device_id_from_query(Some(
                "conversationId=abc&actorDeviceId=018f3f6a-7b2c-4d91-8a5e-0f123456789a&limit=20"
            ))
            .unwrap()
            .as_deref(),
            Some("018f3f6a-7b2c-4d91-8a5e-0f123456789a")
        );
        assert!(extract_chat_device_id_from_query(Some("actorDeviceId=bad%20id")).is_err());

        assert_eq!(
            fast_check_byte_fields_clean(br#"{"entries":[]}"#),
            Some(false)
        );
        assert_eq!(
            fast_check_byte_fields_clean(
                br#"{"coordinates":{"groupId":{"$bytes":"AA=="},"confirmationTag":null}}"#
            ),
            Some(true)
        );
        assert_eq!(
            fast_check_byte_fields_clean(br#"{"coordinates":{"groupId":"bareString=="}}"#),
            None
        );
    }
}

use std::{sync::Arc, time::Duration};

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rsa::{
    pkcs1v15::SigningKey,
    pkcs8::DecodePrivateKey,
    signature::{SignatureEncoding, Signer},
    RsaPrivateKey,
};
use serde::Deserialize;
use serde_json::{Map, Value};
use sha2::Sha256;
use tokio::sync::Mutex;

use crate::config::FcmConfig;

use super::{apns::ApnsNotification, types::RegistrationRow};

const DEFAULT_GOOGLE_OAUTH_TOKEN_URI: &str = "https://oauth2.googleapis.com/token";
const FCM_OAUTH_SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";
const MAX_FCM_COLLAPSE_KEY_LEN: usize = 64;

#[derive(Debug, thiserror::Error)]
#[error("FCM HTTP v1 returned HTTP {status}")]
pub struct FcmHttpError {
    pub status: reqwest::StatusCode,
    pub body: String,
}

#[async_trait::async_trait]
pub trait FcmSender: Send + Sync {
    async fn send_raw(&self, envelope: &Value) -> Result<()>;
    async fn send(
        &self,
        registration: &RegistrationRow,
        notification: &ApnsNotification,
    ) -> Result<()>;
}

#[derive(Debug, Deserialize)]
struct ServiceAccountCredentials {
    #[serde(default)]
    project_id: Option<String>,
    client_email: String,
    private_key: String,
    #[serde(default)]
    token_uri: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: Option<u64>,
}

struct CachedAccessToken {
    access_token: String,
    expires_at: tokio::time::Instant,
}

#[derive(Clone)]
enum FcmAuth {
    StaticBearer(String),
    ServiceAccount {
        client_email: String,
        signing_key: Arc<SigningKey<Sha256>>,
        token_uri: String,
        cached_token: Arc<Mutex<Option<CachedAccessToken>>>,
    },
}

#[derive(Clone)]
pub struct FcmDelivery {
    http_client: reqwest::Client,
    endpoint: String,
    auth: FcmAuth,
}

fn non_empty_trimmed(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .as_deref()
        .and_then(|s| non_empty_trimmed(Some(s)))
}

impl FcmDelivery {
    pub fn from_config_and_env(
        config: &FcmConfig,
        http_client: reqwest::Client,
    ) -> Result<Option<Self>> {
        if !config.enabled {
            return Ok(None);
        }

        let sa_json = if let Some(raw) = non_empty_trimmed(config.service_account_json.as_deref()) {
            Some(raw)
        } else if let Some(raw) = non_empty_env("CATBIRD_FCM_SERVICE_ACCOUNT_JSON") {
            Some(raw)
        } else if let Some(path) = non_empty_trimmed(config.service_account_path.as_deref())
            .or_else(|| non_empty_env("CATBIRD_FCM_SERVICE_ACCOUNT_PATH"))
        {
            let content = std::fs::read_to_string(&path)
                .with_context(|| format!("read FCM service account file {path}"))?;
            non_empty_trimmed(Some(&content))
        } else {
            None
        };

        let endpoint_override = non_empty_trimmed(config.endpoint_override.as_deref())
            .or_else(|| non_empty_env("CATBIRD_FCM_ENDPOINT_OVERRIDE"));
        let configured_project_id = non_empty_trimmed(config.project_id.as_deref())
            .or_else(|| non_empty_env("CATBIRD_FCM_PROJECT_ID"));

        if let Some(sa_json) = sa_json {
            let creds: ServiceAccountCredentials =
                serde_json::from_str(&sa_json).context("parse FCM service account JSON")?;
            let client_email = non_empty_trimmed(Some(&creds.client_email))
                .ok_or_else(|| anyhow!("FCM service account JSON missing client_email"))?;
            let private_key = RsaPrivateKey::from_pkcs8_pem(&creds.private_key)
                .context("parse FCM service account PKCS#8 private key")?;
            let signing_key = Arc::new(SigningKey::<Sha256>::new(private_key));

            let project_id =
                configured_project_id.or_else(|| non_empty_trimmed(creds.project_id.as_deref()));
            let endpoint = match (endpoint_override, project_id) {
                (Some(ep), _) => ep,
                (None, Some(pid)) => {
                    format!("https://fcm.googleapis.com/v1/projects/{pid}/messages:send")
                }
                (None, None) => {
                    return Err(anyhow!(
                        "FCM service account configured without project_id or endpoint_override"
                    ));
                }
            };
            let token_uri = non_empty_trimmed(config.token_uri.as_deref())
                .or_else(|| non_empty_trimmed(creds.token_uri.as_deref()))
                .unwrap_or_else(|| DEFAULT_GOOGLE_OAUTH_TOKEN_URI.to_string());

            return Ok(Some(Self {
                http_client,
                endpoint,
                auth: FcmAuth::ServiceAccount {
                    client_email,
                    signing_key,
                    token_uri,
                    cached_token: Arc::new(Mutex::new(None)),
                },
            }));
        }

        let bearer_token = non_empty_trimmed(config.bearer_token.as_deref())
            .or_else(|| non_empty_env("CATBIRD_FCM_BEARER_TOKEN"));

        match (bearer_token, endpoint_override, configured_project_id) {
            (Some(token), Some(ep), _) => Ok(Some(Self {
                http_client,
                endpoint: ep,
                auth: FcmAuth::StaticBearer(token),
            })),
            (Some(token), None, Some(pid)) => Ok(Some(Self {
                http_client,
                endpoint: format!("https://fcm.googleapis.com/v1/projects/{pid}/messages:send"),
                auth: FcmAuth::StaticBearer(token),
            })),
            _ => Ok(None),
        }
    }

    async fn get_access_token(&self) -> Result<String> {
        match &self.auth {
            FcmAuth::StaticBearer(token) => Ok(token.clone()),
            FcmAuth::ServiceAccount {
                client_email,
                signing_key,
                token_uri,
                cached_token,
            } => {
                let mut guard = cached_token.lock().await;
                let now = tokio::time::Instant::now();
                if let Some(cached) = guard.as_ref() {
                    if now < cached.expires_at {
                        return Ok(cached.access_token.clone());
                    }
                }

                let iat = chrono::Utc::now().timestamp();
                let exp = iat + 3600;
                let header = serde_json::json!({
                    "alg": "RS256",
                    "typ": "JWT",
                });
                let claims = serde_json::json!({
                    "iss": client_email,
                    "scope": FCM_OAUTH_SCOPE,
                    "aud": token_uri,
                    "iat": iat,
                    "exp": exp,
                });
                let signing_input = format!(
                    "{}.{}",
                    URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?),
                    URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims)?),
                );
                let signature = signing_key.sign(signing_input.as_bytes());
                let assertion = format!(
                    "{signing_input}.{}",
                    URL_SAFE_NO_PAD.encode(signature.to_bytes())
                );

                let form_body = format!(
                    "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={}",
                    urlencoding::encode(&assertion)
                );
                let resp = self
                    .http_client
                    .post(token_uri)
                    .header(
                        reqwest::header::CONTENT_TYPE,
                        "application/x-www-form-urlencoded",
                    )
                    .body(form_body)
                    .send()
                    .await
                    .context("FCM OAuth2 token exchange request failed")?;
                let status = resp.status();
                if !status.is_success() {
                    let body = resp.text().await.unwrap_or_default();
                    return Err(anyhow!(
                        "FCM OAuth2 token exchange returned HTTP {status}: {body}"
                    ));
                }

                let token_resp: OAuthTokenResponse = resp
                    .json()
                    .await
                    .context("parse FCM OAuth2 token exchange response")?;
                let ttl_secs = token_resp.expires_in.unwrap_or(3600);
                let refresh_margin = if ttl_secs > 60 { 60 } else { 5 };
                let valid_for = Duration::from_secs(ttl_secs.saturating_sub(refresh_margin));
                *guard = Some(CachedAccessToken {
                    access_token: token_resp.access_token.clone(),
                    expires_at: tokio::time::Instant::now() + valid_for,
                });
                Ok(token_resp.access_token)
            }
        }
    }

    pub async fn send_raw(&self, envelope: &Value) -> Result<()> {
        let token = self.get_access_token().await?;
        let resp = self
            .http_client
            .post(&self.endpoint)
            .bearer_auth(&token)
            .json(envelope)
            .send()
            .await
            .context("FCM HTTP v1 request failed")?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        let body = resp.text().await.unwrap_or_default();
        Err(anyhow::Error::new(FcmHttpError { status, body }))
    }
}

#[async_trait::async_trait]
impl FcmSender for FcmDelivery {
    async fn send_raw(&self, envelope: &Value) -> Result<()> {
        self.send_raw(envelope).await
    }

    async fn send(
        &self,
        registration: &RegistrationRow,
        notification: &ApnsNotification,
    ) -> Result<()> {
        let envelope = build_social_or_chat_fcm_envelope(registration, notification)?;
        self.send_raw(&envelope).await
    }
}

pub fn build_social_or_chat_fcm_envelope(
    registration: &RegistrationRow,
    notification: &ApnsNotification,
) -> Result<Value> {
    let mut data = Map::new();
    for (k, v) in &notification.custom_data {
        data.insert(k.clone(), Value::String(v.clone()));
    }

    if !notification.title.is_empty() {
        data.insert(
            "title".to_string(),
            Value::String(notification.title.clone()),
        );
    }
    if let Some(subtitle) = notification.subtitle.as_deref().filter(|s| !s.is_empty()) {
        data.insert("subtitle".to_string(), Value::String(subtitle.to_string()));
    }
    if !notification.body.is_empty() {
        data.insert("body".to_string(), Value::String(notification.body.clone()));
    }
    if let Some(thread_id) = notification.thread_id.as_deref().filter(|s| !s.is_empty()) {
        data.insert("threadId".to_string(), Value::String(thread_id.to_string()));
    }
    if let Some(collapse_id) = notification
        .collapse_id
        .as_deref()
        .filter(|s| !s.is_empty())
    {
        data.insert(
            "collapseKey".to_string(),
            Value::String(collapse_id.to_string()),
        );
    }
    if let Some(interruption_level) = notification.interruption_level {
        data.insert(
            "interruptionLevel".to_string(),
            Value::String(interruption_level.to_string()),
        );
    }
    if !notification.user_did.is_empty() {
        data.entry("recipientDid".to_string())
            .or_insert_with(|| Value::String(notification.user_did.clone()));
    }

    if !data.contains_key("uri") {
        if let (Some(actor_did), Some(event_path)) = (
            notification
                .custom_data
                .get("actorDid")
                .map(String::as_str)
                .filter(|s| !s.is_empty()),
            notification
                .custom_data
                .get("eventPath")
                .map(String::as_str)
                .filter(|s| !s.is_empty()),
        ) {
            data.insert(
                "uri".to_string(),
                Value::String(format!(
                    "at://{actor_did}/{}",
                    event_path.trim_start_matches('/')
                )),
            );
        }
    }

    if !data.contains_key("subject") {
        if let Some(subject_uri) = notification
            .custom_data
            .get("subjectUri")
            .map(String::as_str)
            .filter(|s| !s.is_empty())
        {
            data.insert(
                "subject".to_string(),
                Value::String(subject_uri.to_string()),
            );
        }
    }

    let priority = if notification.interruption_level == Some("passive") {
        "normal"
    } else {
        "high"
    };

    let mut android = Map::new();
    android.insert("priority".to_string(), Value::String(priority.to_string()));
    if let Some(collapse_id) = notification
        .collapse_id
        .as_deref()
        .filter(|s| !s.is_empty() && s.len() <= MAX_FCM_COLLAPSE_KEY_LEN)
    {
        android.insert(
            "collapse_key".to_string(),
            Value::String(collapse_id.to_string()),
        );
    }

    Ok(serde_json::json!({
        "message": {
            "token": registration.device_token,
            "android": Value::Object(android),
            "data": Value::Object(data),
        }
    }))
}

pub fn is_unregistered_fcm_error(err: &anyhow::Error) -> bool {
    let Some(http_err) = err.downcast_ref::<FcmHttpError>() else {
        return false;
    };
    http_err.status == reqwest::StatusCode::NOT_FOUND
        || http_err.status == reqwest::StatusCode::GONE
        || http_err.body.contains("UNREGISTERED")
}

pub fn is_retryable_fcm_error(err: &anyhow::Error) -> bool {
    let Some(http_err) = err.downcast_ref::<FcmHttpError>() else {
        return false;
    };
    http_err.status == reqwest::StatusCode::TOO_MANY_REQUESTS || http_err.status.is_server_error()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;
    use rsa::pkcs8::EncodePrivateKey;
    use rsa::RsaPrivateKey;
    use std::collections::HashMap;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn registration() -> RegistrationRow {
        RegistrationRow {
            id: uuid::Uuid::nil(),
            did: "did:plc:recipient".to_string(),
            device_token: "fcm-device-token-123".to_string(),
            platform: "android".to_string(),
            app_id: "blue.catbird".to_string(),
            service_did: None,
            age_restricted: false,
            is_active: true,
            apns_environment: None,
        }
    }

    #[tokio::test]
    async fn service_account_oauth_caches_access_token_across_consecutive_sends() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "oauth-access-token-1",
                "expires_in": 3600,
                "token_type": "Bearer"
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        Mock::given(method("POST"))
            .and(path("/v1/projects/catbird-test/messages:send"))
            .and(header("authorization", "Bearer oauth-access-token-1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "projects/catbird-test/messages/1"
            })))
            .expect(2)
            .mount(&mock_server)
            .await;

        let private_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
        let pem = private_key
            .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
            .unwrap()
            .to_string();
        let sa_json = serde_json::json!({
            "type": "service_account",
            "project_id": "catbird-test",
            "client_email": "push@catbird-test.iam.gserviceaccount.com",
            "private_key": pem,
            "token_uri": format!("{}/token", mock_server.uri()),
        })
        .to_string();

        let config = FcmConfig {
            enabled: true,
            service_account_json: Some(sa_json),
            endpoint_override: Some(format!(
                "{}/v1/projects/catbird-test/messages:send",
                mock_server.uri()
            )),
            ..Default::default()
        };

        let client = FcmDelivery::from_config_and_env(&config, reqwest::Client::new())
            .unwrap()
            .expect("configured service account must initialize FcmDelivery");

        let envelope = serde_json::json!({ "message": { "token": "tok-1", "data": { "k": "v" } } });
        client.send_raw(&envelope).await.unwrap();
        client.send_raw(&envelope).await.unwrap();
    }

    #[test]
    fn build_social_or_chat_fcm_envelope_splits_passive_and_high_priority_and_is_data_only() {
        let reg = registration();
        let like = ApnsNotification {
            title: "Robin liked your post".to_string(),
            subtitle: Some("Your post".to_string()),
            body: "\u{201C}hello world\u{201D}".to_string(),
            user_did: reg.did.clone(),
            custom_data: HashMap::from([
                ("reason".to_string(), "like".to_string()),
                ("recipientDid".to_string(), reg.did.clone()),
                ("actorDid".to_string(), "did:plc:robin".to_string()),
                ("actorLabel".to_string(), "Robin".to_string()),
                (
                    "eventPath".to_string(),
                    "app.bsky.feed.like/3kabc".to_string(),
                ),
                (
                    "subjectUri".to_string(),
                    "at://did:plc:recipient/app.bsky.feed.post/3jxyz".to_string(),
                ),
            ]),
            mutable_content: false,
            thread_id: Some("likes:0123456789abcdef:0123456789abcdef01234567".to_string()),
            interruption_level: Some("passive"),
            collapse_id: Some("like:0123456789abcdef:0123456789abcdef01234567".to_string()),
            category: None,
        };
        let like_env = build_social_or_chat_fcm_envelope(&reg, &like).unwrap();
        assert!(like_env["message"].get("notification").is_none());
        assert_eq!(like_env["message"]["token"], "fcm-device-token-123");
        assert_eq!(like_env["message"]["android"]["priority"], "normal");
        assert_eq!(
            like_env["message"]["android"]["collapse_key"],
            "like:0123456789abcdef:0123456789abcdef01234567"
        );
        assert_eq!(
            like_env["message"]["data"]["uri"],
            "at://did:plc:robin/app.bsky.feed.like/3kabc"
        );
        assert_eq!(
            like_env["message"]["data"]["subject"],
            "at://did:plc:recipient/app.bsky.feed.post/3jxyz"
        );
        assert_eq!(like_env["message"]["data"]["interruptionLevel"], "passive");
        assert_eq!(like_env["message"]["data"]["subtitle"], "Your post");

        let reply = ApnsNotification {
            title: "Robin replied".to_string(),
            subtitle: Some("Replied to you".to_string()),
            body: "sounds good".to_string(),
            user_did: reg.did.clone(),
            custom_data: HashMap::from([
                ("reason".to_string(), "reply".to_string()),
                ("recipientDid".to_string(), reg.did.clone()),
                ("actorDid".to_string(), "did:plc:robin".to_string()),
                (
                    "eventPath".to_string(),
                    "app.bsky.feed.post/3r1".to_string(),
                ),
            ]),
            mutable_content: true,
            thread_id: Some("replies:0123456789abcdef:0123456789abcdef01234567".to_string()),
            interruption_level: Some("active"),
            collapse_id: None,
            category: None,
        };
        let reply_env = build_social_or_chat_fcm_envelope(&reg, &reply).unwrap();
        assert!(reply_env["message"].get("notification").is_none());
        assert_eq!(reply_env["message"]["android"]["priority"], "high");
        assert!(reply_env["message"]["android"]
            .get("collapse_key")
            .is_none());

        let chat = ApnsNotification {
            title: "Robin".to_string(),
            subtitle: None,
            body: "hey".to_string(),
            user_did: reg.did.clone(),
            custom_data: HashMap::from([
                ("type".to_string(), "chat_message".to_string()),
                ("recipientDid".to_string(), reg.did.clone()),
                ("convoId".to_string(), "convo-1".to_string()),
                ("messageId".to_string(), "msg-1".to_string()),
                ("senderDid".to_string(), "did:plc:robin".to_string()),
                ("messageText".to_string(), "hey".to_string()),
            ]),
            mutable_content: true,
            thread_id: Some("chat:hash:convo-1".to_string()),
            interruption_level: Some("active"),
            collapse_id: None,
            category: Some("CHAT_MESSAGE"),
        };
        let chat_env = build_social_or_chat_fcm_envelope(&reg, &chat).unwrap();
        assert!(chat_env["message"].get("notification").is_none());
        assert_eq!(chat_env["message"]["android"]["priority"], "high");
        assert_eq!(chat_env["message"]["data"]["type"], "chat_message");
        assert!(chat_env["message"]["data"].get("uri").is_none());
    }

    #[test]
    fn fcm_error_classification_separates_unregistered_retryable_and_held() {
        let not_found = anyhow::Error::new(FcmHttpError {
            status: reqwest::StatusCode::NOT_FOUND,
            body: r#"{"error":{"status":"NOT_FOUND"}}"#.to_string(),
        });
        assert!(is_unregistered_fcm_error(&not_found));
        assert!(!is_retryable_fcm_error(&not_found));

        let gone = anyhow::Error::new(FcmHttpError {
            status: reqwest::StatusCode::GONE,
            body: String::new(),
        });
        assert!(is_unregistered_fcm_error(&gone));

        let unreg_body = anyhow::Error::new(FcmHttpError {
            status: reqwest::StatusCode::BAD_REQUEST,
            body: r#"{"error":{"details":[{"errorCode":"UNREGISTERED"}]}}"#.to_string(),
        });
        assert!(is_unregistered_fcm_error(&unreg_body));
        assert!(!is_retryable_fcm_error(&unreg_body));

        for status in [
            reqwest::StatusCode::TOO_MANY_REQUESTS,
            reqwest::StatusCode::INTERNAL_SERVER_ERROR,
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
        ] {
            let err = anyhow::Error::new(FcmHttpError {
                status,
                body: String::new(),
            });
            assert!(is_retryable_fcm_error(&err), "{status}");
            assert!(!is_unregistered_fcm_error(&err), "{status}");
        }

        for status in [
            reqwest::StatusCode::BAD_REQUEST,
            reqwest::StatusCode::FORBIDDEN,
        ] {
            let err = anyhow::Error::new(FcmHttpError {
                status,
                body: r#"{"error":{"status":"INVALID_ARGUMENT"}}"#.to_string(),
            });
            assert!(!is_retryable_fcm_error(&err), "{status}");
            assert!(!is_unregistered_fcm_error(&err), "{status}");
        }
    }
}

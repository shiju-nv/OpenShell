// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use host_server_support::{HttpRecorder, Request, Response, TEST_HOST};
use testkit::Result;

use crate::{CLIENT_ASSERTION_TYPE, SUBJECT_TOKEN, TOKEN_TYPE_ACCESS_TOKEN, claims};

/// One exchange the token service answered.
#[derive(Clone, Debug)]
pub struct Exchange {
    /// Subject of the client assertion.
    pub assertion_subject: String,
    /// `audience` parameter of the request.
    pub audience: String,
    /// Whether the subject token was the stored user token (the gateway's
    /// intermediate exchange) rather than an intermediate token.
    pub intermediate: bool,
}

#[derive(Default)]
struct TokenState {
    exchanges: Vec<Exchange>,
    /// Intermediate token -> the SPIFFE ID it was issued for.
    intermediates: HashMap<String, String>,
}

/// Token service for client credentials and RFC 8693 that binds each intermediate token to the SPIFFE ID
/// it was issued for, and issues a final token only to that identity.
pub struct TokenService {
    recorder: HttpRecorder,
    state: Arc<Mutex<TokenState>>,
}

impl TokenService {
    pub async fn start(stored_token: Option<String>) -> Result<Self> {
        let state = Arc::new(Mutex::new(TokenState::default()));
        let shared = state.clone();
        let recorder = HttpRecorder::serve(move |request| {
            answer_token_request(request, &shared, stored_token.as_deref())
        })
        .await?;
        Ok(Self { recorder, state })
    }

    pub fn port(&self) -> u16 {
        self.recorder.port
    }

    pub fn exchanges(&self) -> Vec<Exchange> {
        self.state.lock().unwrap().exchanges.clone()
    }
}

fn answer_token_request(
    request: &Request,
    state: &Mutex<TokenState>,
    stored: Option<&str>,
) -> Response {
    let fields: HashMap<String, String> = url::form_urlencoded::parse(request.body.as_bytes())
        .into_owned()
        .collect();
    let field = |name: &str| fields.get(name).cloned().unwrap_or_default();
    let assertion_subject = claims(&field("client_assertion"))["sub"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let well_formed = field("client_assertion_type") == CLIENT_ASSERTION_TYPE
        && assertion_subject.starts_with("spiffe://")
        && if stored.is_some() {
            field("grant_type") == "urn:ietf:params:oauth:grant-type:token-exchange"
                && field("subject_token_type") == TOKEN_TYPE_ACCESS_TOKEN
        } else {
            field("grant_type") == "client_credentials" && !fields.contains_key("subject_token")
        };
    let issued = {
        let mut state = state.lock().unwrap();
        let subject_token = field("subject_token");
        let audience = field("audience");
        if !well_formed {
            None
        } else if Some(subject_token.as_str()) == stored {
            // The gateway exchanges the user's token for the sandbox identity
            // named in `audience`.
            let token = format!("intermediate-{}", state.intermediates.len() + 1);
            state.intermediates.insert(token.clone(), audience.clone());
            state.exchanges.push(Exchange {
                assertion_subject,
                audience,
                intermediate: true,
            });
            Some(token)
        } else if stored.is_none()
            || state.intermediates.get(&subject_token) == Some(&assertion_subject)
        {
            // Only the identity an intermediate token names may redeem it.
            let sandbox = assertion_subject.rsplit('/').next().unwrap_or_default();
            let token = format!("final-{sandbox}-{}", state.exchanges.len() + 1);
            state.exchanges.push(Exchange {
                assertion_subject,
                audience,
                intermediate: false,
            });
            Some(token)
        } else {
            None
        }
    };
    match issued {
        Some(token) => Response::json(&serde_json::json!({
            "access_token": token,
            "issued_token_type": TOKEN_TYPE_ACCESS_TOKEN,
            "token_type": "Bearer",
            "expires_in": 300,
        })),
        None => Response::json(&serde_json::json!({"error": "invalid_grant"})).status(400),
    }
}

/// Protected endpoint that reports which sandbox a final token was issued
/// to: `SAW:<sandbox-id>` for `Bearer final-<sandbox-id>-<n>`.
pub struct Target {
    recorder: HttpRecorder,
    seen_tokens: Arc<Mutex<HashMap<String, String>>>,
}

impl Target {
    pub async fn start() -> Result<Self> {
        let seen_tokens = Arc::new(Mutex::new(HashMap::new()));
        let observed = seen_tokens.clone();
        let recorder = HttpRecorder::serve(move |request| {
            let authorization = request.header("authorization").unwrap_or_default();
            let seen = authorization
                .strip_prefix("Bearer final-")
                .and_then(|rest| rest.rsplit_once('-'))
                .map_or_else(|| "SAW:NONE".to_string(), |(id, _)| format!("SAW:{id}"));
            observed.lock().unwrap().insert(seen.clone(), authorization);
            Response::text(seen)
        })
        .await?;
        Ok(Self {
            recorder,
            seen_tokens,
        })
    }

    pub fn port(&self) -> u16 {
        self.recorder.port
    }

    /// The `Authorization` header of the latest request answered with `seen`.
    pub fn seen_token(&self, seen: &str) -> Option<String> {
        self.seen_tokens.lock().unwrap().get(seen).cloned()
    }
}

/// A SPIFFE provider bound to `target_port` on the test host.
pub fn profile(id: &str, token_endpoint: &str, target_port: u16, exchange: bool) -> String {
    let (grant, credential, subject) = if exchange {
        (
            "token_exchange",
            format!(
                "  - name: {SUBJECT_TOKEN}
    description: Stored user subject token
    required: true
"
            ),
            format!(
                "      requested_token_type: {TOKEN_TYPE_ACCESS_TOKEN}
      subject_token:
        source: provider_credential
        credential: {SUBJECT_TOKEN}
        subject_token_type: {TOKEN_TYPE_ACCESS_TOKEN}
"
            ),
        )
    } else {
        ("client_credentials", String::new(), String::new())
    };
    format!(
        r"id: {id}
display_name: E2E sandbox identity
description: Token exchange with the sandbox's SPIFFE JWT-SVID
category: other
credentials:
{credential}  - name: access_token
    description: Access token obtained through token exchange
    required: false
    auth_style: bearer
    header_name: Authorization
    token_grant:
      grant_type: {grant}
      token_endpoint: {token_endpoint}
      audience: e2e-service
      jwt_svid_audience: {token_endpoint}
      client_assertion_type: {CLIENT_ASSERTION_TYPE}
      cache_ttl_seconds: 300
{subject}endpoints:
  - host: {TEST_HOST}
    port: {target_port}
    path: /**
    protocol: rest
    access: read-write
    enforcement: enforce
    allow_plaintext_credentials: true
    allowed_ips:
      - 10.0.0.0/8
      - 172.16.0.0/12
      - 192.168.0.0/16
binaries:
  - /**
"
    )
}

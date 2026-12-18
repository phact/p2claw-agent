//! `/v1/media/endpoints` handlers: joining two WebRTC peers through
//! the agent for an app exposed with `--media`.

use std::sync::Arc;

use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use hyper::{Method, Request, Response, StatusCode};
use serde::{Deserialize, Serialize};

use super::{full_body, json_response, ApiBody, ErrorBody, LocalApi};
use p2claw_agent::media::{EndpointInfo, MediaError};

/// Session descriptions are a few kilobytes.
const MAX_BODY: usize = 256 * 1024;

/// `POST /v1/media/endpoints`. Either `{route, sdp}`, a peer's offer,
/// answered with the agent's offer for the app to relay to the other
/// peer; or `{endpoint, sdp}`, the other peer's answer to that offer,
/// answered with the agent's answer for the first peer.
#[derive(Deserialize)]
struct DescribeBody {
    route: Option<String>,
    endpoint: Option<String>,
    /// `offer` or `answer`. Optional: an offer names a route, an
    /// answer names an endpoint.
    #[serde(rename = "type")]
    kind: Option<String>,
    sdp: String,
}

#[derive(Serialize)]
struct ListBody {
    endpoints: Vec<EndpointInfo>,
}

pub(super) async fn dispatch(
    api: &Arc<LocalApi>,
    req: Request<Incoming>,
    method: &Method,
    path: &str,
) -> Response<ApiBody> {
    let rest = path.strip_prefix("/v1/media/endpoints").unwrap_or("/");
    match (method, rest) {
        (&Method::GET, "") => json_response(
            StatusCode::OK,
            &ListBody {
                endpoints: api.media.list(),
            },
        ),
        (&Method::POST, "") => describe_handler(api, req).await,
        (_, "") => error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed", None),
        _ => match rest.strip_prefix('/') {
            Some(id) if !id.is_empty() && !id.contains('/') => {
                if method != Method::DELETE {
                    return error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed", None);
                }
                if api.media.close(id).await {
                    Response::builder()
                        .status(StatusCode::NO_CONTENT)
                        .body(full_body(bytes::Bytes::new()))
                        .expect("no-content response")
                } else {
                    media_error(MediaError::NotFound)
                }
            }
            _ => error(StatusCode::NOT_FOUND, "not_found", None),
        },
    }
}

async fn describe_handler(api: &LocalApi, req: Request<Incoming>) -> Response<ApiBody> {
    let body = match Limited::new(req.into_body(), MAX_BODY).collect().await {
        Ok(b) => b.to_bytes(),
        Err(e) => return error(StatusCode::BAD_REQUEST, "bad_body", Some(e.to_string())),
    };
    let body: DescribeBody = match serde_json::from_slice(&body) {
        Ok(b) => b,
        Err(e) => return error(StatusCode::BAD_REQUEST, "bad_json", Some(e.to_string())),
    };

    let result = match (&body.route, &body.endpoint, body.kind.as_deref()) {
        (Some(route), None, None | Some("offer")) => {
            match api.routes.get(route).await {
                None => {
                    return error(
                        StatusCode::NOT_FOUND,
                        "not_found",
                        Some(format!("route `{route}` is not registered")),
                    )
                }
                Some(r) if !r.media => {
                    return error(
                        StatusCode::FORBIDDEN,
                        "media_not_enabled",
                        Some(format!(
                        "`{route}` is not exposed with media: `p2claw apps expose {route} --media`"
                    )),
                    )
                }
                Some(_) => {}
            }
            api.media.offer(route, &body.sdp).await
        }
        (None, Some(endpoint), None | Some("answer")) => {
            api.media.answer(endpoint, &body.sdp).await
        }
        _ => {
            return error(
                StatusCode::BAD_REQUEST,
                "bad_request",
                Some("send `route` with an offer, or `endpoint` with an answer".into()),
            )
        }
    };
    match result {
        Ok(described) => json_response(StatusCode::OK, &described),
        Err(e) => media_error(e),
    }
}

fn media_error(e: MediaError) -> Response<ApiBody> {
    let (status, code) = match &e {
        MediaError::BadSdp(_) => (StatusCode::BAD_REQUEST, "bad_sdp"),
        MediaError::BadRequest(_) => (StatusCode::BAD_REQUEST, "bad_request"),
        MediaError::Refused => (StatusCode::FORBIDDEN, "refused"),
        MediaError::Unsupported(_) => (StatusCode::NOT_IMPLEMENTED, "not_supported"),
        MediaError::NotFound => (StatusCode::NOT_FOUND, "not_found"),
        MediaError::AlreadyAnswered => (StatusCode::CONFLICT, "already_answered"),
        MediaError::Limit => (StatusCode::TOO_MANY_REQUESTS, "too_many_endpoints"),
        MediaError::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
    };
    error(status, code, Some(e.to_string()))
}

fn error(status: StatusCode, code: &'static str, detail: Option<String>) -> Response<ApiBody> {
    json_response(
        status,
        &ErrorBody {
            error: code,
            detail,
        },
    )
}

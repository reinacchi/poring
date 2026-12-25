//! Async middleware on the fluent API: an API-key check that awaits a lookup, a deadline
//! and a timing header.
//!
//! ```text
//! cargo run -p poring-examples --example middleware
//! curl -i http://127.0.0.1:3000/                                  # 200, x-elapsed-ms
//! curl -i http://127.0.0.1:3000/api/whoami                        # 401
//! curl -i -H 'x-api-key: k1' http://127.0.0.1:3000/api/whoami     # Hello, Ada!
//! curl -i -H 'x-api-key: k1' http://127.0.0.1:3000/api/slow       # 504 after a second
//! ```
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use poring::prelude::*;

#[derive(Clone)]
struct Keys(Arc<HashMap<&'static str, &'static str>>);

impl Keys {
    /// Stands in for a database query.
    async fn owner(&self, key: &str) -> Option<&'static str> {
        tokio::time::sleep(Duration::from_millis(1)).await;
        self.0.get(key).copied()
    }
}

#[derive(Clone)]
struct Caller(&'static str);

async fn timing(next: Next) -> Response {
    let start = Instant::now();
    let mut res = next.run().await;
    let ms = HeaderValue::from(start.elapsed().as_millis() as u64);
    res.headers_mut().insert("x-elapsed-ms", ms);
    res
}

/// Looks up the caller and passes it on to the handler.
async fn api_key(
    State(keys): State<Keys>,
    headers: HeaderMap,
    next: Next,
) -> Result<Response, ApiError> {
    let key = headers.get("x-api-key").and_then(|v| v.to_str().ok());
    let owner = match key {
        Some(key) => keys.owner(key).await,
        None => None,
    };
    let Some(owner) = owner else {
        let status = StatusCode::UNAUTHORIZED;
        return Err(ApiError::new(status, "bad_api_key", "unknown API key"));
    };
    Ok(next.extension(Caller(owner)).run().await)
}

/// Cancels handlers that take too long.
async fn deadline(next: Next) -> Response {
    match tokio::time::timeout(Duration::from_secs(1), next.run()).await {
        Ok(res) => res,
        Err(_) => (StatusCode::GATEWAY_TIMEOUT, "too slow").into_response(),
    }
}

fn main() -> Result<(), poring::StartupError> {
    let keys = Keys(Arc::new(HashMap::from([("k1", "Ada")])));
    Poring::with_state(keys)
        .middleware(timing)
        .get("/", || async { "Try /api/whoami" })
        .group("/api", |api| {
            api.middleware(api_key)
                .middleware(deadline)
                .get("/whoami", |Extension(c): Extension<Caller>| async move {
                    format!("Hello, {}!", c.0)
                })
                .get("/slow", || async {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    "done"
                })
        })
        .run("127.0.0.1:3000")
}

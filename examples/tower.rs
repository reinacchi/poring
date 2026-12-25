//! Tower middleware and services: static files, response compression and panic handling
//! from `tower-http`.
//!
//! ```text
//! cargo run -p poring-examples --example tower
//! curl -i --compressed http://127.0.0.1:3000/files/tower.rs
//! curl -i http://127.0.0.1:3000/item/9     # panics: 500, not a dropped connection
//! ```
use std::time::Duration;

use poring::prelude::*;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::compression::CompressionLayer;
use tower_http::services::ServeDir;

fn main() -> Result<(), poring::StartupError> {
    Poring::new()
        .get("/", || async { "Try /files/tower.rs" })
        .get("/item/{n}", |Path(n): Path<usize>| async move {
            ["first", "second"][n]
        })
        // Mounted services are routes: policies apply to them like to any handler.
        .nest_service_with(
            &[RouteMethod::Get],
            "/files",
            Policy::new().with_rate_limit(RateLimit::new(100, Duration::from_secs(1))),
            ServeDir::new("examples"),
        )
        // The layer added last sees the request first.
        .layer(CatchPanicLayer::new())
        .layer(CompressionLayer::new())
        .run("127.0.0.1:3000")
}

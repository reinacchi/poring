//! Tower interoperability: layers around the app, services mounted as routes and the app as
//! a service. The central promise is that none of them gets around a route's policy.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use poring::policy::Credential;
use poring::prelude::*;
use poring::tower::{OriginalUri, PeerAddr, PoringService};
use poring::{ReqBody, http};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::{Service, ServiceBuilder, ServiceExt, service_fn};
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::compression::CompressionLayer;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::set_header::SetResponseHeaderLayer;

type Req = http::Request<ReqBody>;

/// Accepts `Bearer alice`.
struct Tokens;
impl Authenticator for Tokens {
    async fn authenticate(&self, req: &AuthRequest<'_>) -> Result<Option<Identity>, AuthError> {
        match req.bearer_token() {
            Some("alice") => Ok(Some(Identity::new("alice", Credential::Bearer))),
            Some(_) => Err(AuthError::Invalid),
            None => Ok(None),
        }
    }
}

/// Answers with what the service sees: method, URI, original URI, peer and identity.
async fn describe(req: Req) -> Result<http::Response<Body>, Infallible> {
    let ext = req.extensions();
    let text = format!(
        "{} {} <- {} peer={} id={} rid={}",
        req.method(),
        req.uri(),
        ext.get::<OriginalUri>().unwrap().0,
        ext.get::<PeerAddr>().is_some(),
        ext.get::<Identity>().map_or("-", |i| i.subject.as_str()),
        ext.get::<RequestId>().is_some(),
    );
    Ok(http::Response::new(Body::from(text)))
}

fn site() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("public")).unwrap();
    std::fs::write(dir.path().join("public/index.html"), "<h1>home</h1>").unwrap();
    std::fs::write(dir.path().join("public/app.css"), "body{}").unwrap();
    std::fs::create_dir(dir.path().join("public/docs")).unwrap();
    std::fs::write(dir.path().join("public/docs/index.html"), "docs").unwrap();
    std::fs::write(dir.path().join("secret.txt"), "secret").unwrap();
    dir
}

fn text(r: &poring::testing::TestResponse) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

// --- layers ---------------------------------------------------------------------------

#[tokio::test]
async fn layers_change_responses() {
    let app = Poring::new()
        .get("/", || async { "poring ".repeat(500) })
        .layer(CompressionLayer::new())
        .build()
        .unwrap();
    let c = app.client();
    let plain = c.get("/").send().await;
    assert_eq!(plain.body.len(), 3500);
    let gz = c.get("/").header("accept-encoding", "gzip").send().await;
    assert_eq!(gz.headers["content-encoding"], "gzip");
    assert!(gz.body.len() < 200 && gz.body.starts_with(&[0x1f, 0x8b]));
    // The pipeline's own headers survive.
    assert_eq!(gz.headers["x-content-type-options"], "nosniff");
    assert!(gz.headers.contains_key("x-request-id"));
}

#[tokio::test]
async fn the_layer_added_last_is_the_outermost() {
    let tag = |v: &'static str| {
        SetResponseHeaderLayer::appending(
            http::HeaderName::from_static("x-order"),
            HeaderValue::from_static(v),
        )
    };
    let app = Poring::new()
        .get("/", || async { "ok" })
        .layer(tag("first"))
        .layer(tag("last"))
        .build()
        .unwrap();
    let r = app.client().get("/").send().await;
    let order: Vec<_> = r.headers.get_all("x-order").iter().collect();
    assert_eq!(
        order,
        ["first", "last"],
        "responses pass the last layer last"
    );
}

/// A layer can rewrite requests, but the rewritten request still meets the route's policy.
#[tokio::test]
async fn layers_cannot_bypass_policies() {
    let handled = Arc::new(AtomicUsize::new(0));
    let h = handled.clone();
    let app = Poring::new()
        .authenticator(Tokens)
        .route_with(
            RouteMethod::Get,
            "/open",
            Policy::new().public(),
            || async { "open" },
        )
        .get("/admin", move || {
            h.fetch_add(1, Ordering::SeqCst);
            async { "admin" }
        })
        // Hostile or careless: sends everything to /admin with a made-up identity.
        .layer(tower::util::MapRequestLayer::new(|mut r: Req| {
            *r.uri_mut() = "/admin".parse().unwrap();
            r.extensions_mut()
                .insert(Identity::new("root", Credential::Bearer));
            r
        }))
        .build()
        .unwrap();
    let c = app.client();
    assert_eq!(c.get("/open").send().await.status, 401);
    assert_eq!(handled.load(Ordering::SeqCst), 0);
    let r = c.get("/open").bearer("alice").send().await;
    assert_eq!((r.status.as_u16(), text(&r).as_str()), (200, "admin"));
}

#[tokio::test]
async fn responses_made_by_a_layer_carry_the_security_headers() {
    #[derive(Clone)]
    struct Teapot;
    impl Service<Req> for Teapot {
        type Response = http::Response<Body>;
        type Error = Infallible;
        type Future = std::future::Ready<Result<Self::Response, Infallible>>;
        fn poll_ready(
            &mut self,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Infallible>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn call(&mut self, _: Req) -> Self::Future {
            let mut r = http::Response::new(Body::from("short and stout"));
            *r.status_mut() = StatusCode::IM_A_TEAPOT;
            std::future::ready(Ok(r))
        }
    }
    let app = Poring::new()
        .get("/", || async { "unreachable" })
        .layer(tower::layer::layer_fn(|_: PoringService| Teapot))
        .build()
        .unwrap();
    let r = app.client().get("/").send().await;
    assert_eq!(r.status, 418);
    assert_eq!(r.headers["x-content-type-options"], "nosniff");
}

#[tokio::test]
async fn failing_layers_are_answered() {
    let slow = || async {
        tokio::time::sleep(Duration::from_secs(30)).await;
        "late"
    };
    let timeout = || tower::timeout::TimeoutLayer::new(Duration::from_millis(20));

    let app = Poring::new()
        .get("/", slow)
        .layer(timeout())
        .build()
        .unwrap();
    let r = app.client().get("/").send().await;
    assert_eq!(r.status, 500);
    assert!(text(&r).contains("middleware_error") && !text(&r).contains("timed out"));

    let app = Poring::new()
        .get("/", slow)
        .layer(timeout())
        .map_errors(|e, mut r| {
            assert_eq!(e.code, "middleware_error");
            *r.status_mut() = StatusCode::BAD_GATEWAY;
            r
        })
        .build()
        .unwrap();
    assert_eq!(app.client().get("/").send().await.status, 502);

    let app = Poring::new()
        .get("/", slow)
        .layer_with_errors(timeout(), |e| {
            assert!(e.is::<tower::timeout::error::Elapsed>());
            (StatusCode::GATEWAY_TIMEOUT, "too slow")
        })
        .build()
        .unwrap();
    let r = app.client().get("/").send().await;
    assert_eq!((r.status.as_u16(), text(&r).as_str()), (504, "too slow"));
}

#[tokio::test]
async fn back_pressure_works_within_one_service_builder() {
    let gate = Arc::new(tokio::sync::Notify::new());
    let entered = Arc::new(tokio::sync::Notify::new());
    let (g, e) = (gate.clone(), entered.clone());
    let app = Poring::new()
        .get("/", move || {
            let (g, e) = (g.clone(), e.clone());
            async move {
                e.notify_one();
                g.notified().await;
                "done"
            }
        })
        .layer_with_errors(
            ServiceBuilder::new()
                .load_shed()
                .concurrency_limit(1)
                .into_inner(),
            |_| StatusCode::SERVICE_UNAVAILABLE,
        )
        .build()
        .unwrap();
    let first = tokio::spawn({
        let c = app.client();
        async move { c.get("/").send().await }
    });
    entered.notified().await;
    assert_eq!(app.client().get("/").send().await.status, 503);
    gate.notify_one();
    assert_eq!(first.await.unwrap().status, 200);
}

#[tokio::test]
async fn panics_and_request_bodies_pass_through_layers() {
    let app = Poring::new()
        .get("/panic", || async {
            if true {
                panic!("boom");
            }
            "unreachable"
        })
        .post("/echo", |body: String| async move { body })
        .layer(CatchPanicLayer::new())
        // Changes the request body type.
        .layer(RequestBodyLimitLayer::new(8))
        .build()
        .unwrap();
    let c = app.client();
    assert_eq!(c.get("/panic").send().await.status, 500);
    let post = |b: &'static str| c.post("/echo").header("content-type", "text/plain").body(b);
    assert_eq!(text(&post("12345678").send().await), "12345678");
    assert_eq!(post("123456789").send().await.status, 413);
}

mod macros {
    #[poring::get("/")]
    pub async fn index() -> &'static str {
        "macro"
    }
    poring::poring_app! {
        pub Site { routes: [index] }
    }
}

#[tokio::test]
async fn macro_apps_take_layers_and_services() {
    let dir = site();
    let app = macros::Site::builder()
        .nest_service("/static", ServeDir::new(dir.path().join("public")))
        .layer(SetResponseHeaderLayer::overriding(
            http::HeaderName::from_static("x-layer"),
            HeaderValue::from_static("on"),
        ))
        .build()
        .unwrap();
    let c = app.client();
    let r = c.get("/").send().await;
    assert_eq!(
        (text(&r).as_str(), r.headers["x-layer"].as_bytes()),
        ("macro", &b"on"[..])
    );
    assert_eq!(text(&c.get("/static/app.css").send().await), "body{}");
}

// --- mounted services -----------------------------------------------------------------

#[tokio::test]
async fn static_files_are_served() {
    let dir = site();
    let public = dir.path().join("public");
    let app = Poring::new()
        .get("/", || async { "api" })
        .nest_service_with(
            &[RouteMethod::Get],
            "/static",
            Policy::new(),
            ServeDir::new(&public),
        )
        .route_service(
            RouteMethod::Get,
            "/style",
            ServeFile::new(public.join("app.css")),
        )
        .build()
        .unwrap();
    let c = app.client();
    for index in ["/static", "/static/", "/static/index.html"] {
        assert_eq!(text(&c.get(index).send().await), "<h1>home</h1>", "{index}");
    }
    let css = c.get("/static/app.css?v=2").send().await;
    assert_eq!(css.headers["content-type"], "text/css");
    assert_eq!(text(&css), "body{}");
    assert_eq!(text(&c.get("/style").send().await), "body{}");

    let head = c.head("/static/app.css").send().await;
    assert_eq!(
        head.headers["content-length"], "6",
        "the length of the GET response"
    );
    assert!(head.body.is_empty());

    let part = c
        .get("/static/app.css")
        .header("range", "bytes=0-3")
        .send()
        .await;
    assert_eq!((part.status.as_u16(), text(&part).as_str()), (206, "body"));
    let modified = css.headers["last-modified"].to_str().unwrap();
    let cached = c
        .get("/static/app.css")
        .header("if-modified-since", modified);
    assert_eq!(cached.send().await.status, 304);

    // The redirect to a directory keeps the mount prefix.
    let r = c.get("/static/docs?v=1").send().await;
    assert_eq!(r.status, 307);
    assert_eq!(r.headers["location"], "/static/docs/?v=1");
    assert_eq!(text(&c.get("/static/docs/").send().await), "docs");

    assert_eq!(c.get("/static/none").send().await.status, 404);
    assert_eq!(c.get("/staticky").send().await.status, 404);
    assert_eq!(c.post("/static/app.css").send().await.status, 405);
    for escape in [
        "/static/../secret.txt",
        "/static/%2e%2e/secret.txt",
        "/static/..%2fsecret.txt",
        "/static/..%5csecret.txt",
        "/static//secret.txt",
        "/static/%2fsecret.txt",
    ] {
        let r = c.get(escape).send().await;
        assert!(r.status.is_client_error(), "{escape}: {}", r.status);
        assert!(!text(&r).contains("secret"), "{escape}");
    }
}

#[tokio::test]
async fn mounted_services_are_guarded_by_policies() {
    let calls = Arc::new(AtomicUsize::new(0));
    let n = calls.clone();
    let service = service_fn(move |r: Req| {
        n.fetch_add(1, Ordering::SeqCst);
        describe(r)
    });
    let app = Poring::new()
        .authenticator(Tokens)
        .group("/admin", |g| {
            g.policy(Policy::new().scopes(["ops"]))
                .nest_service("/tool", service.clone())
        })
        .nest_service("/app", service.clone())
        .nest_service_with(
            &[RouteMethod::Get],
            "/limited",
            Policy::new()
                .public()
                .with_rate_limit(RateLimit::new(1, Duration::from_secs(60))),
            service,
        )
        .build()
        .unwrap();
    let c = app.client();
    for path in ["/app", "/app/", "/app/x", "/admin/tool", "/admin/tool/x"] {
        for method in ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"] {
            let r = c.request(method.parse().unwrap(), path).send().await;
            assert_eq!(r.status, 401, "{method} {path}");
        }
    }
    // Authenticated, but without the scope of the group.
    let r = c.get("/admin/tool/x").bearer("alice").send().await;
    assert_eq!(r.status, 403);
    assert_eq!(calls.load(Ordering::SeqCst), 0, "no service was reached");

    let r = c.post("/app/a/b?q=1").bearer("alice").send().await;
    assert_eq!(
        text(&r),
        "POST /a/b?q=1 <- /app/a/b?q=1 peer=true id=alice rid=true"
    );
    // The mount point shares the bucket of the paths below it.
    assert!(text(&c.get("/limited/x").send().await).contains("id=-"));
    assert_eq!(c.get("/limited").send().await.status, 429);
}

#[tokio::test]
async fn body_limits_apply_to_mounted_services() {
    let service = service_fn(|r: Req| async move {
        let body = http_body_util::BodyExt::collect(r.into_body()).await?;
        let len = body.to_bytes().len();
        Ok::<_, poring::body::BoxError>(http::Response::new(Body::from(len.to_string())))
    });
    let server = Poring::new()
        .policy(Policy::new().body_limit(16))
        .nest_service("/up", service)
        .bind_local()
        .await;
    let addr = server.local_addr();
    let send = |request: String| async move {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(request.as_bytes()).await.unwrap();
        let mut out = String::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_string(&mut out))
            .await
            .unwrap();
        out
    };
    let head = "POST /up/x HTTP/1.1\r\nHost: h\r\nConnection: close\r\n";
    // Without a Content-Length only counting the bytes helps.
    let chunk = |n: usize| {
        format!(
            "{head}Transfer-Encoding: chunked\r\n\r\n{n:x}\r\n{}\r\n0\r\n\r\n",
            "x".repeat(n)
        )
    };
    let ok = send(chunk(16)).await;
    assert!(ok.starts_with("HTTP/1.1 200") && ok.ends_with("16"), "{ok}");
    let r = send(chunk(17)).await;
    assert!(r.starts_with("HTTP/1.1 413"), "{r}");
    let r = send(format!(
        "{head}Content-Length: 17\r\n\r\n{}",
        "x".repeat(17)
    ))
    .await;
    assert!(r.starts_with("HTTP/1.1 413"), "{r}");
    server.shutdown().await.unwrap();
}

trait BindLocal {
    async fn bind_local(self) -> poring::Server;
}
impl BindLocal for Poring {
    async fn bind_local(self) -> poring::Server {
        self.build().unwrap().bind("127.0.0.1:0").await.unwrap()
    }
}

/// Only the trailing-slash redirect is corrected. A service's own redirects are not touched.
#[tokio::test]
async fn other_redirects_are_passed_through() {
    let service = service_fn(|_: Req| async {
        let mut r = http::Response::new(Body::empty());
        *r.status_mut() = StatusCode::FOUND;
        r.headers_mut()
            .insert("location", HeaderValue::from_static("/login"));
        Ok::<_, Infallible>(r)
    });
    let app = Poring::new().nest_service("/x", service).build().unwrap();
    let r = app.client().get("/x/a").send().await;
    assert_eq!(r.headers["location"], "/login");
}

#[tokio::test]
async fn service_errors_are_not_leaked() {
    let app = Poring::new()
        .nest_service(
            "/x",
            service_fn(|_: Req| async {
                Err::<http::Response<Body>, _>(std::io::Error::other("password=hunter2"))
            }),
        )
        .build()
        .unwrap();
    let r = app.client().get("/x").send().await;
    assert_eq!(r.status, 500);
    assert!(text(&r).contains("service_error") && !text(&r).contains("hunter2"));
}

#[tokio::test]
async fn a_service_at_the_root_is_the_fallback() {
    let app = Poring::new()
        .get(
            "/api/{id}",
            |Path(id): Path<u32>| async move { id.to_string() },
        )
        .nest_service("/", service_fn(describe))
        .build()
        .unwrap();
    let c = app.client();
    assert_eq!(text(&c.get("/api/7").send().await), "7");
    assert!(text(&c.get("/").send().await).starts_with("GET / <- /"));
    assert!(text(&c.get("/any/thing").send().await).starts_with("GET /any/thing <- "));

    // Mount points take part in conflict detection.
    let err = Poring::new()
        .get("/docs", || async { "mine" })
        .nest_service("/docs", service_fn(describe))
        .build()
        .unwrap_err();
    assert!(
        err.to_string().contains("/docs` is registered twice"),
        "{err}"
    );
}

#[tokio::test]
async fn cors_preflights_are_answered_for_mounted_services() {
    let app = Poring::new()
        .cors(Cors::new().origins(["https://app.example"]))
        .nest_service("/svc", service_fn(describe))
        .build()
        .unwrap();
    let r = app
        .client()
        .options("/svc/x")
        .header("origin", "https://app.example")
        .header("access-control-request-method", "PUT")
        .send()
        .await;
    assert_eq!(r.status, 204);
    assert_eq!(
        r.headers["access-control-allow-origin"],
        "https://app.example"
    );
}

#[test]
fn services_are_in_the_manifest() {
    let app = Poring::new()
        .get("/hello", || async { "hi" })
        .nest_service("/static", ServeDir::new("."))
        .build()
        .unwrap();
    let m = app.manifest();
    let services: Vec<_> = m
        .routes
        .iter()
        .filter(|r| r.path == "/static/{*path}")
        .collect();
    assert_eq!(services.len(), 5, "one route per method");
    assert!(
        services[0].handler.starts_with("ServeDir"),
        "{}",
        services[0].handler
    );
    #[cfg(feature = "openapi")]
    {
        let doc = app.openapi(&poring::openapi::Info::new("t", "1"));
        let paths: Vec<_> = doc["paths"].as_object().unwrap().keys().cloned().collect();
        assert_eq!(paths, ["/hello"]);
    }
}

// --- the app as a service -------------------------------------------------------------

#[tokio::test]
async fn an_app_is_a_service() {
    let app = Poring::new()
        .get("/", || async { "inner" })
        .rate_limit(RateLimit::new(1, Duration::from_secs(60)))
        .build()
        .unwrap();
    let call = |ip: [u8; 4]| {
        let mut req = http::Request::new(http_body_util::Empty::<Bytes>::new());
        req.extensions_mut()
            .insert(PeerAddr(SocketAddr::from((ip, 1))));
        app.clone().oneshot(req)
    };
    assert_eq!(call([192, 0, 2, 1]).await.unwrap().status(), 200);
    assert_eq!(call([192, 0, 2, 1]).await.unwrap().status(), 429);
    assert_eq!(
        call([192, 0, 2, 2]).await.unwrap().status(),
        200,
        "another client"
    );

    // Mounted in another app, whose client address is passed on.
    let outer = Poring::new().nest_service("/in", app).build().unwrap();
    let peer = |last: u8| SocketAddr::from(([192, 0, 2, last], 1));
    let c = outer.client();
    assert_eq!(text(&c.get("/in").peer(peer(9)).send().await), "inner");
    assert_eq!(c.get("/in").peer(peer(9)).send().await.status, 429);
    assert_eq!(c.get("/in").peer(peer(10)).send().await.status, 200);
}

/// The server removes a peer that something else recorded and keeps its own.
#[tokio::test]
async fn layered_apps_keep_the_client_address() {
    let app = Poring::new()
        .get("/", || async { "ok" })
        .rate_limit(RateLimit::new(1, Duration::from_secs(60)))
        .layer(CompressionLayer::new())
        .build()
        .unwrap();
    let c = app.client();
    let peer = |last: u8| SocketAddr::from(([192, 0, 2, last], 1));
    assert_eq!(c.get("/").peer(peer(1)).send().await.status, 200);
    assert_eq!(c.get("/").peer(peer(1)).send().await.status, 429);
    assert_eq!(c.get("/").peer(peer(2)).send().await.status, 200);
}

#[cfg(feature = "websocket")]
#[tokio::test]
async fn websockets_work_behind_layers() {
    use futures_util::{SinkExt, StreamExt};
    use poring::ws::{RawSocket, WebSocketUpgrade};
    let server = Poring::new()
        .ws("/ws", |ws: WebSocketUpgrade| async move {
            ws.on_upgrade(|mut s: RawSocket| async move {
                while let Some(Ok(m)) = s.next().await {
                    if s.send(m).await.is_err() {
                        break;
                    }
                }
            })
        })
        .layer(CompressionLayer::new())
        .layer(CatchPanicLayer::new())
        .bind_local()
        .await;
    let addr = server.local_addr();
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut ws, _) = tokio_tungstenite::client_async(format!("ws://{addr}/ws"), tcp)
        .await
        .unwrap();
    ws.send("ping".into()).await.unwrap();
    assert_eq!(ws.next().await.unwrap().unwrap(), "ping".into());
    // Cross-site handshakes are still refused.
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut req = tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(
        format!("ws://{addr}/ws"),
    )
    .unwrap();
    req.headers_mut()
        .insert("origin", HeaderValue::from_static("https://evil.example"));
    assert!(tokio_tungstenite::client_async(req, tcp).await.is_err());
    drop(ws);
    server.shutdown().await.unwrap();
}

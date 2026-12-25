//! Async middleware on fluent apps: order, short-circuiting, cancellation and what
//! `build()` rejects.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use poring::middleware::Next;
use poring::policy::Credential;
use poring::prelude::*;

const BOUND: Duration = Duration::from_secs(5);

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

fn text(r: &poring::testing::TestResponse) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<String>>>);
impl Log {
    fn add(&self, s: &str) {
        self.0.lock().unwrap().push(s.to_owned());
    }
    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

/// Logs on the way in and out, with a suspension on both sides.
fn logged(
    log: &Log,
    name: &'static str,
) -> impl Fn(Next) -> std::pin::Pin<Box<dyn Future<Output = Response> + Send>>
+ Send
+ Sync
+ 'static
+ use<> {
    let log = log.clone();
    move |next| {
        let log = log.clone();
        Box::pin(async move {
            log.add(&format!("{name} in"));
            tokio::task::yield_now().await;
            let res = next.run().await;
            tokio::time::sleep(Duration::from_millis(1)).await;
            log.add(&format!("{name} out"));
            res
        })
    }
}

#[tokio::test]
async fn middleware_wraps_the_handler_inside_the_hooks() {
    let log = Log::default();
    let (l1, l2, l3, l4, l5) = (
        log.clone(),
        log.clone(),
        log.clone(),
        log.clone(),
        log.clone(),
    );
    let app = Poring::new()
        .before(move |_cx: &mut Ctx<'_, ()>| l1.add("before app"))
        .after(move |_cx, _res| l2.add("after app"))
        .middleware(logged(&log, "app 1"))
        .group("/g", |g| {
            g.before(move |_cx| l3.add("before group"))
                .after(move |_cx, _res| l4.add("after group"))
                .get("/", move || {
                    l5.add("handler");
                    async { "ok" }
                })
                // Added after the route: applies to the whole group all the same.
                .middleware(logged(&log, "group 1"))
                .middleware(logged(&log, "group 2"))
        })
        .middleware(logged(&log, "app 2"))
        .get("/plain", || async { "plain" })
        .build()
        .unwrap();
    let c = app.client();
    assert_eq!(text(&c.get("/g").send().await), "ok");
    assert_eq!(
        log.take(),
        [
            "before app",
            "before group",
            "app 1 in",
            "app 2 in",
            "group 1 in",
            "group 2 in",
            "handler",
            "group 2 out",
            "group 1 out",
            "app 2 out",
            "app 1 out",
            "after group",
            "after app",
        ]
    );
    // Group middleware stays in its group, and 404s reach neither.
    assert_eq!(text(&c.get("/plain").send().await), "plain");
    let plain = [
        "before app",
        "app 1 in",
        "app 2 in",
        "app 2 out",
        "app 1 out",
        "after app",
    ];
    assert_eq!(log.take(), plain);
    assert_eq!(c.get("/none").send().await.status, 404);
    assert!(log.take().is_empty());
}

#[tokio::test]
async fn returning_early_skips_the_handler_but_not_the_after_hooks() {
    let handled = Arc::new(AtomicUsize::new(0));
    let h = handled.clone();
    let app = Poring::new()
        .middleware(|headers: HeaderMap, next: Next| async move {
            tokio::task::yield_now().await;
            if !headers.contains_key("x-api-key") {
                return Err(ApiError::new(StatusCode::FORBIDDEN, "no_key", "no key"));
            }
            Ok(next.run().await)
        })
        .after(|_cx: &Ctx<'_, ()>, res| {
            res.headers_mut()
                .insert("x-after", HeaderValue::from_static("ran"));
        })
        .get("/", move || {
            h.fetch_add(1, Ordering::SeqCst);
            async { "secret" }
        })
        .build()
        .unwrap();
    let c = app.client();
    let r = c.get("/").send().await;
    assert_eq!(r.status, 403);
    assert!(text(&r).contains("no_key"));
    assert_eq!(r.headers["x-after"], "ran");
    assert_eq!(handled.load(Ordering::SeqCst), 0);
    assert_eq!(
        text(&c.get("/").header("x-api-key", "k").send().await),
        "secret"
    );
}

#[tokio::test]
async fn policies_and_guards_come_first() {
    let seen = Arc::new(AtomicUsize::new(0));
    let n = seen.clone();
    let app = Poring::new()
        .authenticator(Tokens)
        .policy(Policy::new().body_limit(4))
        .before(|cx: &mut Ctx<'_, ()>| {
            (cx.headers().contains_key("x-blocked"))
                .then(|| StatusCode::IM_A_TEAPOT.into_response())
        })
        .middleware(move |next: Next| {
            n.fetch_add(1, Ordering::SeqCst);
            next.run()
        })
        .post("/", |b: String| async move { b })
        .build()
        .unwrap();
    let c = app.client();
    assert_eq!(c.post("/").send().await.status, 401);
    let r = c.post("/").bearer("alice").body("too long").send().await;
    assert_eq!(r.status, 413);
    let r = c
        .post("/")
        .bearer("alice")
        .header("x-blocked", "1")
        .send()
        .await;
    assert_eq!(r.status, 418);
    assert_eq!(seen.load(Ordering::SeqCst), 0);
    // The handler still gets the body.
    let r = c.post("/").bearer("alice").body("four").send().await;
    assert_eq!(
        (text(&r).as_str(), seen.load(Ordering::SeqCst)),
        ("four", 1)
    );
}

#[derive(Clone)]
struct Db(Arc<str>);

#[derive(Clone)]
struct User(String);

#[tokio::test]
async fn extractors_and_values_for_the_handler() {
    async fn load_user(
        State(db): State<Db>,
        id: Option<Principal<Identity>>,
        next: Next,
    ) -> Response {
        let who = id.map_or("nobody".to_owned(), |p| p.0.subject);
        next.extension(User(format!("{who}@{}", db.0))).run().await
    }
    let app = Poring::with_state(Db("db1".into()))
        .authenticator(Tokens)
        .middleware(load_user)
        .get("/me", |Extension(u): Extension<User>| async move { u.0 })
        .route_with(
            RouteMethod::Get,
            "/open",
            Policy::new().public(),
            |Extension(u): Extension<User>| async move { u.0 },
        )
        .build()
        .unwrap();
    let c = app.client();
    assert_eq!(
        text(&c.get("/me").bearer("alice").send().await),
        "alice@db1"
    );
    assert_eq!(text(&c.get("/open").send().await), "nobody@db1");
}

#[tokio::test]
async fn extractor_rejections_answer_the_request() {
    let app = Poring::new()
        .middleware(|_missing: Extension<User>, next: Next| next.run())
        .get("/", || async { "unreachable" })
        .build()
        .unwrap();
    let r = app.client().get("/").send().await;
    assert_eq!(r.status, 500);
    assert!(text(&r).contains("missing_extension"), "{}", text(&r));
}

struct OnDrop(Arc<AtomicUsize>);
impl Drop for OnDrop {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn dropping_the_run_future_cancels_the_handler() {
    let dropped = Arc::new(AtomicUsize::new(0));
    let d = dropped.clone();
    let seen = dropped.clone();
    let app = Poring::new()
        .middleware(move |next: Next| {
            let seen = seen.clone();
            async move {
                match tokio::time::timeout(Duration::from_millis(20), next.run()).await {
                    Ok(res) => res,
                    Err(_) => {
                        // Still running after the timeout: the handler ends meanwhile.
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        let gone = seen.load(Ordering::SeqCst);
                        (StatusCode::GATEWAY_TIMEOUT, format!("dropped {gone}")).into_response()
                    }
                }
            }
        })
        .get("/slow", move || {
            let guard = OnDrop(d.clone());
            async move {
                let _guard = guard;
                std::future::pending::<&'static str>().await
            }
        })
        .get("/fast", || async { "fast" })
        .build()
        .unwrap();
    let c = app.client();
    let r = tokio::time::timeout(BOUND, c.get("/slow").send())
        .await
        .unwrap();
    assert_eq!((r.status.as_u16(), text(&r).as_str()), (504, "dropped 1"));
    assert_eq!(text(&c.get("/fast").send().await), "fast");
}

/// `next.run()` may be awaited anywhere, not only by the middleware's own future.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_run_future_works_in_other_tasks_and_combinators() {
    async fn spawned(next: Next) -> Response {
        tokio::spawn(next.run()).await.unwrap()
    }
    async fn combined(next: Next) -> Response {
        use futures_util::StreamExt;
        let mut set = futures_util::stream::FuturesUnordered::new();
        set.push(next.run());
        set.next().await.unwrap()
    }
    async fn raced(next: Next) -> Response {
        tokio::select! {
            r = next.run() => r,
            () = tokio::time::sleep(BOUND) => StatusCode::GATEWAY_TIMEOUT.into_response(),
        }
    }
    let app = Poring::new()
        .middleware(spawned)
        .middleware(combined)
        .middleware(raced)
        .get("/", || async {
            tokio::time::sleep(Duration::from_millis(2)).await;
            "done"
        })
        .build()
        .unwrap();
    let mut requests = Vec::new();
    for _ in 0..200 {
        let c = app.client();
        requests.push(tokio::spawn(async move { text(&c.get("/").send().await) }));
    }
    for r in requests {
        let got = tokio::time::timeout(BOUND, r)
            .await
            .expect("no lost wake-up")
            .unwrap();
        assert_eq!(got, "done");
    }
}

#[tokio::test]
async fn a_run_future_left_behind_resolves() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let t = tx.clone();
    let app = Poring::new()
        .group("/started", move |g| {
            g.middleware(move |next: Next| {
                let tx = tx.clone();
                async move {
                    tokio::spawn(async move { tx.send(next.run().await.status()) });
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    "early"
                }
            })
            .get("/", std::future::pending::<&'static str>)
        })
        .group("/unstarted", move |g| {
            g.middleware(move |next: Next| {
                let tx = t.clone();
                async move {
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        tx.send(next.run().await.status())
                    });
                    "early"
                }
            })
            .get("/", || async { "never" })
        })
        .build()
        .unwrap();
    for path in ["/started", "/unstarted"] {
        assert_eq!(text(&app.client().get(path).send().await), "early");
        let status = tokio::time::timeout(BOUND, rx.recv()).await.expect(path);
        assert_eq!(status.unwrap(), 500, "{path}");
    }
}

#[tokio::test]
async fn the_route_timeout_covers_middleware() {
    let app = Poring::new()
        .policy(Policy::new().timeout(Duration::from_millis(20)))
        .middleware(|next: Next| async move {
            tokio::time::sleep(BOUND * 2).await;
            next.run().await
        })
        .get("/", || async { "late" })
        .build()
        .unwrap();
    let r = tokio::time::timeout(BOUND, app.client().get("/").send())
        .await
        .unwrap();
    assert_eq!(r.status, 503);
}

#[test]
fn build_rejects_middleware_that_would_always_fail() {
    async fn needs_user(_u: Principal<Identity>, next: Next) -> Response {
        next.run().await
    }
    async fn needs_id(_id: Path<u32>, next: Next) -> Response {
        next.run().await
    }
    let err = |app: poring::Poring| app.build().unwrap_err().to_string();
    let e = err(Poring::new()
        .middleware(needs_user)
        .get("/x", || async { "" }));
    assert!(
        e.contains("needs_user") && e.contains("Option<Principal") && e.contains("GET /x"),
        "{e}"
    );
    let e = err(Poring::new().group("/g", |g| {
        g.middleware(needs_id)
            .get("/{id}", || async { "" })
            .get("/list", || async { "" })
    }));
    assert!(e.contains("needs_id") && e.contains("GET /g/list"), "{e}");
    assert!(
        Poring::new()
            .group("/g", |g| g
                .middleware(needs_id)
                .get("/{id}", || async { "" }))
            .build()
            .is_ok()
    );
    // State has to come first, as for routes and hooks.
    let e = Poring::new()
        .middleware(|next: Next| next.run())
        .state(Db("late".into()))
        .build()
        .unwrap_err();
    assert!(e.to_string().contains("call it first"), "{e}");
}

mod macros {
    #[poring::hook]
    pub async fn guard(cx: &mut poring::Ctx<'_, ()>) -> Result<(), poring::StatusCode> {
        match cx.headers().contains_key("x-pass") {
            true => Ok(()),
            false => Err(poring::StatusCode::IM_A_TEAPOT),
        }
    }
    #[poring::get("/")]
    pub async fn index() -> &'static str {
        "macro"
    }
    poring::poring_app! {
        pub Site { before: [guard], routes: [index] }
    }
}

/// Groups mounted on a macro app: its global guards run before their middleware.
#[tokio::test]
async fn groups_on_macro_apps_take_middleware() {
    let log = Log::default();
    let app = macros::Site::builder()
        .group("/g", |g| {
            g.middleware(logged(&log, "g"))
                .get("/", || async { "fluent" })
        })
        .build()
        .unwrap();
    let c = app.client();
    assert_eq!(c.get("/g").send().await.status, 418);
    assert!(log.take().is_empty());
    assert_eq!(
        text(&c.get("/g").header("x-pass", "1").send().await),
        "fluent"
    );
    assert_eq!(log.take(), ["g in", "g out"]);
}

#[cfg(feature = "trace-flow")]
#[tokio::test]
async fn manifests_graphs_and_traces_show_middleware() {
    async fn outer(headers: HeaderMap, next: Next) -> Response {
        if headers.contains_key("x-stop") {
            return "stopped".into_response();
        }
        next.run().await
    }
    let app = Poring::new()
        .flow_recording(poring::flow::FlowConfig {
            sample_every: 1,
            ..Default::default()
        })
        .middleware(outer)
        .after(|_cx: &Ctx<'_, ()>, _res| {})
        .group("/g", |g| {
            g.middleware(|next: Next| next.run())
                .get("/{id}", |_id: Path<u32>| async { "ok" })
        })
        .build()
        .unwrap();
    let m = app.manifest();
    let mw: Vec<_> = m.routes[0]
        .hooks
        .middleware
        .iter()
        .map(|h| (h.name.as_str(), h.scope.as_str()))
        .collect();
    assert_eq!(mw, [("outer", "global"), ("middleware closure", "group")]);

    let c = app.client();
    c.get("/g/1").send().await;
    c.get("/g/1").header("x-stop", "1").send().await;
    let traces = app.flow().recent();
    let path = |i: usize| -> Vec<String> {
        traces[i]
            .path()
            .iter()
            .map(|s| s.replace("get_g_id.", ""))
            .collect()
    };
    let full = path(0);
    let at = |n: &str| {
        full.iter()
            .position(|s| s == n)
            .unwrap_or_else(|| panic!("{n}: {full:?}"))
    };
    assert!(at("middleware.0") < at("middleware.1") && at("middleware.1") < at("extract.0"));
    assert!(at("handler") < at("after.0"));
    assert!(!full.contains(&"extract.1".to_owned()), "{full:?}");
    let short = path(1);
    assert!(short.contains(&"short_circuit".to_owned()) && !short.contains(&"handler".to_owned()));

    // Every recorded step is an edge of the static graph.
    let g = app.graph(Some("GET /g/{id}")).unwrap();
    for t in &traces {
        for w in t.path().windows(2) {
            assert!(
                g.edges.iter().any(|e| e.from == w[0] && e.to == w[1]),
                "{} -> {} is not in the static graph",
                w[0],
                w[1]
            );
        }
    }
}

#[cfg(feature = "tower")]
#[tokio::test]
async fn middleware_wraps_mounted_services() {
    let service = tower::service_fn(|r: poring::http::Request<poring::ReqBody>| async move {
        let user = r.extensions().get::<User>().map(|u| u.0.clone());
        Ok::<_, std::convert::Infallible>(poring::http::Response::new(Body::from(
            user.unwrap_or_default(),
        )))
    });
    let app = Poring::new()
        .middleware(|next: Next| next.extension(User("from middleware".into())).run())
        .nest_service("/svc", service)
        .build()
        .unwrap();
    assert_eq!(
        text(&app.client().get("/svc/x").send().await),
        "from middleware"
    );
}

#[cfg(feature = "websocket")]
#[tokio::test]
async fn websocket_upgrades_pass_through() {
    use futures_util::{SinkExt, StreamExt};
    use poring::ws::{RawSocket, WebSocketUpgrade};
    let server = Poring::new()
        .middleware(|headers: HeaderMap, next: Next| async move {
            match headers.contains_key("x-stop") {
                true => StatusCode::FORBIDDEN.into_response(),
                false => next.run().await,
            }
        })
        .ws("/ws", |ws: WebSocketUpgrade| async move {
            ws.on_upgrade(|mut s: RawSocket| async move {
                while let Some(Ok(m)) = s.next().await {
                    if s.send(m).await.is_err() {
                        break;
                    }
                }
            })
        })
        .build()
        .unwrap()
        .bind("127.0.0.1:0")
        .await
        .unwrap();
    let addr = server.local_addr();
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut ws, _) = tokio_tungstenite::client_async(format!("ws://{addr}/ws"), tcp)
        .await
        .unwrap();
    ws.send("ping".into()).await.unwrap();
    assert_eq!(ws.next().await.unwrap().unwrap(), "ping".into());
    drop(ws);
    server.shutdown().await.unwrap();
}

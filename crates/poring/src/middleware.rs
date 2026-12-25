//! Async middleware for fluent routes.
//!
//! ```no_run
//! use poring::prelude::*;
//!
//! /// Rejects requests without an API key and times the others.
//! async fn api_key(headers: HeaderMap, next: Next) -> Result<Response, ApiError> {
//!     if !headers.contains_key("x-api-key") {
//!         return Err(ApiError::new(StatusCode::FORBIDDEN, "no_key", "missing API key"));
//!     }
//!     let start = std::time::Instant::now();
//!     let mut res = next.run().await;
//!     let ms = HeaderValue::from(start.elapsed().as_millis() as u64);
//!     res.headers_mut().insert("x-handler-ms", ms);
//!     Ok(res)
//! }
//!
//! # fn app() -> Poring {
//! Poring::new()
//!     .middleware(api_key)
//!     .get("/", || async { "Hello!" })
//! # }
//! ```
//!
//! A middleware is an `async` function or closure taking up to eight extractors, like a
//! handler, and [`Next`] as its last argument. It may answer the request itself, await
//! other work before or after [`Next::run`], and change the response.
//!
//! # Order
//!
//! Middleware added with `.middleware(..)` on [`Poring`](crate::Poring) runs for every fluent
//! route and mounted service, on a [`Group`](crate::Group) for the routes of that group,
//! wherever in the chain it was added. The first one added is the outermost, and the app's
//! is outside the group's:
//!
//! 1. the route's policy (authentication, rate limits, CSRF, ..) and all before hooks,
//! 2. app middleware, then group middleware, up to their `next.run()`,
//! 3. the handler (or mounted service),
//! 4. group middleware, then app middleware, from `next.run()` on,
//! 5. all after hooks, also if a middleware did not call `next.run()`.
//!
//! So a middleware only sees requests that the policy and the hooks let through. The
//! route's timeout covers it together with the handler. For something that wraps the whole
//! app, including `404`s and denied requests, use a Tower layer (`tower` feature).
//!
//! # What it can access
//!
//! * The request, through extractors that do not read the body (the handler needs it).
//!   Mistakes that would fail every request are reported by `build()`: `Principal<T>` on a
//!   public route (use `Option<Principal<T>>`) and `Path<T>` that does not fit a route.
//! * The handler, by passing it values with [`Next::extension`].
//!
//! # Cancellation
//!
//! Dropping the future of [`Next::run`] cancels the handler, so
//! `tokio::time::timeout(limit, next.run())` works as expected.

use std::future::Future;
use std::marker::PhantomData;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};

use crate::ctx::Ctx;
use crate::descriptor::{ExtractorDesc, ExtractorKind};
use crate::dynamic::BoxFuture;
use crate::extract::{ExtractorMeta, FromRequest};
use crate::flow::Stage;
use crate::handler::ErasedHandler;
use crate::response::{IntoResponse, Response};

/// The rest of the chain: further middleware and the handler.
///
/// Not calling [`run`](Next::run) skips them.
#[must_use = "the handler only runs when `next.run()` is awaited"]
pub struct Next {
    link: Arc<Link>,
    extensions: http::Extensions,
}

impl std::fmt::Debug for Next {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Next").finish_non_exhaustive()
    }
}

impl Next {
    /// Passes a value on: inner middleware and the handler extract it with
    /// [`Extension<T>`](crate::extract::Extension).
    pub fn extension<T: Clone + Send + Sync + 'static>(mut self, value: T) -> Self {
        self.extensions.insert(value);
        self
    }

    /// Runs the rest of the chain and returns its response. Dropping the returned future
    /// cancels it.
    ///
    /// The handler runs as part of the middleware's own request: if the middleware returns
    /// first, a future it left behind (in a spawned task) resolves to a `500`.
    pub fn run(self) -> Run {
        Run {
            link: self.link,
            request: Some(self.extensions),
            done: false,
        }
    }
}

/// Future returned by [`Next::run`].
#[must_use = "futures do nothing unless awaited"]
pub struct Run {
    link: Arc<Link>,
    request: Option<http::Extensions>,
    done: bool,
}

impl std::fmt::Debug for Run {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Run").finish_non_exhaustive()
    }
}

/// Connects a middleware's `Next` with the driver ([`Erased::call`]).
///
/// The rest of the chain borrows the request context, which a middleware closure cannot
/// hold: closures over such borrows cannot be proven `Send`. `Next` is an owned handle
/// instead. Awaiting [`Run`] asks the driver, which owns the context and polls both
/// futures within the same task, to run the rest and hand back the response.
struct Link(Mutex<LinkState>);

struct LinkState {
    phase: Phase,
    /// Wakes the driver, if it is waiting. Not set while it polls the middleware itself.
    driver: Option<Waker>,
    /// Wakes the `Run` future (it may sit in a combinator with wakers of its own).
    run: Option<Waker>,
}

enum Phase {
    /// `run()` was not polled yet.
    Idle,
    /// The rest should run, with these extensions.
    Requested(http::Extensions),
    /// The rest is running.
    Running,
    /// Its response, not yet taken.
    Done(Box<Response>),
    /// The `Run` future was dropped early.
    Cancelled,
    /// The driver has ended: nothing will run any more.
    Closed,
}

impl Link {
    fn new() -> Self {
        Link(Mutex::new(LinkState {
            phase: Phase::Idle,
            driver: None,
            run: None,
        }))
    }

    fn lock(&self) -> MutexGuard<'_, LinkState> {
        // No user code runs under the lock.
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Moves to `phase` if `from` accepts the current one, then wakes the driver if it is
    /// waiting (only the case when the change comes from another task). Returns whether
    /// the phase changed.
    fn tell_driver(&self, from: fn(&Phase) -> bool, phase: Phase) -> bool {
        let waker = {
            let mut s = self.lock();
            if !from(&s.phase) {
                return false;
            }
            s.phase = phase;
            s.driver.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
        true
    }

    fn tell_run(&self, phase: Phase) {
        let (_old, waker) = {
            let mut s = self.lock();
            (std::mem::replace(&mut s.phase, phase), s.run.take())
        };
        if let Some(w) = waker {
            w.wake();
        }
    }
}

impl Future for Run {
    type Output = Response;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Response> {
        if let Some(extensions) = self.request.take() {
            self.link.lock().run = Some(cx.waker().clone());
            let requested = self
                .link
                .tell_driver(|p| matches!(p, Phase::Idle), Phase::Requested(extensions));
            if requested {
                return Poll::Pending;
            }
        }
        let mut s = self.link.lock();
        let res = match std::mem::replace(&mut s.phase, Phase::Running) {
            Phase::Done(res) => {
                s.phase = Phase::Idle;
                *res
            }
            Phase::Closed => {
                s.phase = Phase::Closed;
                crate::error::rejection::internal("middleware_ended").into_response()
            }
            other => {
                s.phase = other;
                s.run = Some(cx.waker().clone());
                return Poll::Pending;
            }
        };
        drop(s);
        self.done = true;
        Poll::Ready(res)
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        if self.done || self.request.is_some() {
            return;
        }
        self.link.tell_driver(
            |p| matches!(p, Phase::Requested(_) | Phase::Running),
            Phase::Cancelled,
        );
    }
}

/// Closes the link when the driver ends, however it ends.
struct Driver(Arc<Link>);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.tell_run(Phase::Closed);
    }
}

enum Event<T> {
    /// The middleware returned.
    Returned(Response),
    /// Something else happened first.
    Other(T),
}

impl Driver {
    /// Polls the middleware until it returns or asks for the rest of the chain.
    async fn until_requested(
        &self,
        mut middleware: Pin<&mut impl Future<Output = Response>>,
    ) -> Event<http::Extensions> {
        std::future::poll_fn(|cx| {
            // While the middleware is polled here, its requests need no wake-up.
            self.0.lock().driver = None;
            if let Poll::Ready(res) = middleware.as_mut().poll(cx) {
                return Poll::Ready(Event::Returned(res));
            }
            let mut s = self.0.lock();
            if let Phase::Requested(ext) = &mut s.phase {
                let ext = std::mem::take(ext);
                s.phase = Phase::Running;
                return Poll::Ready(Event::Other(ext));
            }
            s.driver = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }

    /// Polls the rest of the chain and the middleware until the rest has a response
    /// (`Some`), was cancelled (`None`), or the middleware returned without it.
    async fn run_rest(
        &self,
        mut middleware: Pin<&mut impl Future<Output = Response>>,
        mut rest: BoxFuture<'_, Response>,
    ) -> Event<Option<Response>> {
        std::future::poll_fn(|cx| {
            self.0.lock().driver = None;
            // The rest first: if it is ready, a deadline of the middleware lost the race.
            if let Poll::Ready(res) = rest.as_mut().poll(cx) {
                return Poll::Ready(Event::Other(Some(res)));
            }
            if let Poll::Ready(res) = middleware.as_mut().poll(cx) {
                return Poll::Ready(Event::Returned(res));
            }
            let mut s = self.0.lock();
            if matches!(s.phase, Phase::Cancelled) {
                return Poll::Ready(Event::Other(None));
            }
            s.driver = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }
}

/// An `async` function or closure usable with `.middleware(..)`.
///
/// Implemented for every `Fn(T1, .., Tn, Next) -> Fut` with `n <= 8` where each `Ti` is an
/// extractor for the app state `S` that does not read the body, and `Fut` is a `Send` future
/// whose output implements [`IntoResponse`].
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a Poring middleware for app state `{S}`",
    label = "not a valid middleware",
    note = "a middleware is an `async fn` or a closure returning a `Send` future; it takes up to 8 extractors (each implementing `FromRequest<{S}>`), then `Next` as the last argument, and its output implements `IntoResponse`",
    note = "`State<T>` needs the app state to provide `T`: call `.state(..)` (or `Poring::with_state`) before adding middleware"
)]
pub trait Middleware<Args, S>: Send + Sync + 'static {
    /// Compile-time check of the extractors.
    #[doc(hidden)]
    const EXTRACTORS_OK: ();

    #[doc(hidden)]
    type Output: IntoResponse;
    // Not borrowing from the context: the driver keeps using it.
    #[doc(hidden)]
    type Future: Future<Output = Self::Output> + Send + 'static;

    #[doc(hidden)]
    fn __extractors() -> Vec<ExtractorDesc>;

    /// Extracts the arguments and calls the middleware. `Err` is a rejection.
    #[doc(hidden)]
    fn __start<'a, 'c>(
        &'c self,
        cx: &'c mut Ctx<'a, S>,
        next: Next,
    ) -> impl Future<Output = Result<Self::Future, Response>> + Send + 'c;
}

const fn check_extractor<T: ExtractorMeta>() {
    assert!(
        !T::CONSUMES_BODY,
        "poring: middleware cannot read the request body, the handler needs it"
    );
    assert!(
        !matches!(T::KIND, ExtractorKind::WebSocket),
        "poring: only the handler may take the WebSocketUpgrade"
    );
}

macro_rules! impl_middleware {
    ($($t:ident $v:ident),*) => {
        impl<F, Fut, R, S, $($t,)*> Middleware<($($t,)*), S> for F
        where
            F: Fn($($t,)* Next) -> Fut + Send + Sync + 'static,
            Fut: Future<Output = R> + Send + 'static,
            R: IntoResponse,
            S: Send + Sync + 'static,
            $($t: FromRequest<S> + Send,)*
        {
            const EXTRACTORS_OK: () = {
                $(check_extractor::<$t>();)*
            };
            type Output = R;
            type Future = Fut;

            fn __extractors() -> Vec<ExtractorDesc> {
                vec![$(crate::handler::desc::<$t>()),*]
            }

            #[allow(unused_variables, clippy::manual_async_fn)]
            fn __start<'a, 'c>(
                &'c self,
                cx: &'c mut Ctx<'a, S>,
                next: Next,
            ) -> impl Future<Output = Result<Fut, Response>> + Send + 'c {
                async move {
                    $(
                        let $v = match <$t as FromRequest<S>>::from_request(cx).await {
                            Ok(v) => v,
                            Err(e) => return Err(e.into_response()),
                        };
                    )*
                    Ok((self)($($v,)* next))
                }
            }
        }
    };
}

impl_middleware!();
impl_middleware!(T1 a1);
impl_middleware!(T1 a1, T2 a2);
impl_middleware!(T1 a1, T2 a2, T3 a3);
impl_middleware!(T1 a1, T2 a2, T3 a3, T4 a4);
impl_middleware!(T1 a1, T2 a2, T3 a3, T4 a4, T5 a5);
impl_middleware!(T1 a1, T2 a2, T3 a3, T4 a4, T5 a5, T6 a6);
impl_middleware!(T1 a1, T2 a2, T3 a3, T4 a4, T5 a5, T6 a6, T7 a7);
impl_middleware!(T1 a1, T2 a2, T3 a3, T4 a4, T5 a5, T6 a6, T7 a7, T8 a8);

/// A registered middleware.
pub(crate) struct Entry<S> {
    pub(crate) name: String,
    pub(crate) extractors: Vec<ExtractorDesc>,
    middleware: Box<dyn ErasedMiddleware<S>>,
}

impl<S: Send + Sync + 'static> Entry<S> {
    pub(crate) fn new<M: Middleware<Args, S>, Args: 'static>(middleware: M) -> Self {
        let () = M::EXTRACTORS_OK;
        Entry {
            name: crate::handler::hook_name::<M>("middleware"),
            extractors: M::__extractors(),
            middleware: Box::new(Erased(middleware, PhantomData)),
        }
    }
}

trait ErasedMiddleware<S>: Send + Sync {
    fn call<'a, 'c>(&'c self, cx: &'c mut Ctx<'a, S>, rest: Rest<'c, S>)
    -> BoxFuture<'c, Response>;
}

struct Erased<M, A>(M, PhantomData<fn() -> A>);

impl<S, A, M> ErasedMiddleware<S> for Erased<M, A>
where
    S: Send + Sync + 'static,
    A: 'static,
    M: Middleware<A, S>,
{
    fn call<'a, 'c>(
        &'c self,
        cx: &'c mut Ctx<'a, S>,
        rest: Rest<'c, S>,
    ) -> BoxFuture<'c, Response> {
        Box::pin(async move {
            let link = Arc::new(Link::new());
            let driver = Driver(link.clone());
            let next = Next {
                link,
                extensions: http::Extensions::new(),
            };
            // Extraction steps are recorded for the handler's extractors only.
            let flow = cx.flow.take();
            let started = self.0.__start(cx, next).await;
            cx.flow = flow;
            let middleware = match started {
                Ok(m) => m,
                Err(rejection) => {
                    cx.mark(Stage::ShortCircuit);
                    return rejection;
                }
            };
            let mut middleware = pin!(async move { middleware.await.into_response() });

            let extensions = match driver.until_requested(middleware.as_mut()).await {
                Event::Returned(res) => {
                    cx.mark(Stage::ShortCircuit);
                    return res;
                }
                Event::Other(ext) => ext,
            };
            cx.parts.extensions.extend(extensions);
            match driver.run_rest(middleware.as_mut(), rest.run(cx)).await {
                Event::Other(Some(res)) => driver.0.tell_run(Phase::Done(Box::new(res))),
                // The rest was dropped with `run_rest`: it no longer runs.
                Event::Other(None) => cx.mark(Stage::ShortCircuit),
                Event::Returned(res) => {
                    cx.mark(Stage::ShortCircuit);
                    return res;
                }
            }
            middleware.await
        })
    }
}

/// What is left of a route's chain.
pub(crate) struct Rest<'c, S> {
    pub(crate) app: &'c [Entry<S>],
    pub(crate) group: &'c [Entry<S>],
    pub(crate) handler: &'c dyn ErasedHandler<S>,
    /// Position in the chain (flow graph).
    pub(crate) index: u8,
}

impl<'c, S> Rest<'c, S> {
    pub(crate) fn run<'a>(mut self, cx: &'c mut Ctx<'a, S>) -> BoxFuture<'c, Response> {
        let first = match (self.app, self.group) {
            ([first, app @ ..], _) => {
                self.app = app;
                first
            }
            ([], [first, group @ ..]) => {
                self.group = group;
                first
            }
            ([], []) => return self.handler.call(cx),
        };
        cx.mark(Stage::Middleware(self.index));
        self.index = self.index.saturating_add(1);
        first.middleware.call(cx, self)
    }
}

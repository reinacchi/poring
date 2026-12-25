//! [Tower](https://docs.rs/tower) interoperability (`tower` feature).
//!
//! * **Middleware.** `.layer(..)` on [`Poring`](crate::Poring) and on `poring_app!` builders
//!   wraps the whole app in a Tower layer, for example from `tower-http`.
//! * **Services.** `.nest_service("/static", ServeDir::new("public"))` and
//!   `.route_service(..)` serve a Tower service (static files, a proxy, an Axum router) as
//!   Poring routes.
//! * **Embedding.** A built [`App`] is itself a [`Service`], so it can be called by any
//!   Tower-based server or mounted in another router.
//!
//! # Policies are never bypassed
//!
//! Layers run *outside* the app, before routing. A layer may answer a request itself or
//! change it, but the only way from a layer to a handler is through routing and the route's
//! full policy (authentication, authorisation, CSRF, rate limits, body limits, timeouts).
//! Layers therefore cannot see which route or principal a request resolves to.
//!
//! Mounted services are ordinary routes: they are listed in the manifest, inherit the app
//! and group policies, and are called only after every check passed. They are trusted host
//! code and receive the request's headers unchanged, including credentials. They are left
//! out of the OpenAPI document, because their contract is unknown.
//!
//! # Order
//!
//! The layer added last is the outermost and sees the request first. Each `.layer(..)`
//! is always ready for the layer around it, so layers that react to back-pressure must be
//! combined with their source in one `tower::ServiceBuilder` (load shedding around a
//! concurrency limit, for example) and added with a single call.
//!
//! # Errors
//!
//! Middleware may fail (timeouts, load shedding). The error is logged and answered with a
//! generic `500` that [`map_errors`](crate::Poring::map_errors) can rewrite (code
//! `middleware_error`). Use `.layer_with_errors(..)` to choose the response yourself.
//!
//! # Request data
//!
//! Requests carry these extensions, for layers and services that need them: [`PeerAddr`]
//! everywhere, and [`OriginalUri`], [`RequestId`](crate::RequestId) and
//! [`Identity`](crate::policy::Identity) (authenticated routes) in mounted services.

use std::convert::Infallible;
use std::error::Error;
use std::future::poll_fn;
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{Request, StatusCode, Uri};
use tower_layer::Layer;
use tower_service::Service;

use crate::app::{App, AppSpec};
use crate::body::{Body, BoxError, ReqBody};
use crate::ctx::Ctx;
use crate::dynamic::BoxFuture;
use crate::error::ApiError;
use crate::flow::Stage;
use crate::handler::ErasedHandler;
use crate::response::{IntoResponse, Response};

/// The TCP peer address of a request (a request extension).
///
/// Insert it before calling an [`App`] as a [`Service`] from another server: IP-keyed rate
/// limits and trusted-proxy handling need it. Without it, all such clients share one bucket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerAddr(pub SocketAddr);

/// The request URI as the client sent it (a request extension in mounted services, whose
/// own URI has the mount prefix removed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginalUri(pub Uri);

/// Something that answers requests, type-erased.
pub(crate) trait Dispatch: Send + Sync {
    fn dispatch(self: Arc<Self>, req: Request<ReqBody>) -> BoxFuture<'static, Response>;
}

/// The service a layer added with `.layer(..)` wraps: the app, or the app with the layers
/// added before. Cheap to clone and always ready.
#[derive(Clone)]
pub struct PoringService(pub(crate) Arc<dyn Dispatch>);

impl std::fmt::Debug for PoringService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PoringService").finish_non_exhaustive()
    }
}

impl<B> Service<Request<B>> for PoringService
where
    B: http_body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    type Response = Response;
    type Error = Infallible;
    type Future = BoxFuture<'static, Result<Response, Infallible>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<B>) -> Self::Future {
        let res = self.0.clone().dispatch(req.map(ReqBody::new));
        Box::pin(async move { Ok(res.await) })
    }
}

impl<A: AppSpec, B> Service<Request<B>> for App<A>
where
    B: http_body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    type Response = Response;
    type Error = Infallible;
    type Future = BoxFuture<'static, Result<Response, Infallible>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    /// Handles a request through the app's layers and pipeline. The client address is taken
    /// from the [`PeerAddr`] extension. WebSocket upgrades need Poring's own server.
    fn call(&mut self, req: Request<B>) -> Self::Future {
        let app = self.clone();
        let peer = peer(&req);
        Box::pin(async move { Ok(app.handle(req.map(ReqBody::new), peer).await) })
    }
}

/// The peer recorded in a request's extensions.
pub(crate) fn peer<B>(req: &Request<B>) -> Option<SocketAddr> {
    req.extensions().get::<PeerAddr>().map(|p| p.0)
}

type OnError = Arc<dyn Fn(BoxError) -> Response + Send + Sync>;

/// Wraps the app (with the layers added so far) in one more layer.
pub(crate) type AddLayer = Box<dyn FnOnce(PoringService) -> PoringService + Send + Sync>;

/// Code of the generated response for a failed layer.
pub(crate) const MIDDLEWARE_ERROR: &str = "middleware_error";

pub(crate) fn middleware_error(e: BoxError) -> Response {
    tracing::error!(error = %e, "tower middleware failed");
    ApiError::framework(
        StatusCode::INTERNAL_SERVER_ERROR,
        MIDDLEWARE_ERROR,
        "internal server error",
    )
    .into_response()
}

pub(crate) fn add_layer<L, B>(
    layer: L,
    on_error: impl Fn(BoxError) -> Response + Send + Sync + 'static,
) -> AddLayer
where
    L: Layer<PoringService> + Send + Sync + 'static,
    L::Service:
        Service<Request<ReqBody>, Response = http::Response<B>> + Clone + Send + Sync + 'static,
    <L::Service as Service<Request<ReqBody>>>::Error: Into<BoxError>,
    <L::Service as Service<Request<ReqBody>>>::Future: Send + 'static,
    B: http_body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    Box::new(move |inner| {
        PoringService(Arc::new(Layered {
            service: layer.layer(inner),
            on_error: Arc::new(on_error),
        }))
    })
}

struct Layered<T> {
    service: T,
    on_error: OnError,
}

impl<T, B> Dispatch for Layered<T>
where
    T: Service<Request<ReqBody>, Response = http::Response<B>> + Clone + Send + Sync + 'static,
    T::Error: Into<BoxError>,
    T::Future: Send + 'static,
    B: http_body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    fn dispatch(self: Arc<Self>, req: Request<ReqBody>) -> BoxFuture<'static, Response> {
        let service = self.service.clone();
        Box::pin(async move {
            match oneshot(service, req).await {
                Ok(res) => res.map(Body::wrap),
                Err(e) => (self.on_error)(e),
            }
        })
    }
}

/// Waits until `service` is ready, then calls it once.
async fn oneshot<T, B>(mut service: T, req: Request<ReqBody>) -> Result<http::Response<B>, BoxError>
where
    T: Service<Request<ReqBody>, Response = http::Response<B>>,
    T::Error: Into<BoxError>,
{
    poll_fn(|cx| service.poll_ready(cx))
        .await
        .map_err(Into::into)?;
    service.call(req).await.map_err(Into::into)
}

/// Name of the catch-all parameter of a nested service's route.
pub(crate) const REST: &str = "path";

/// Route handler calling a Tower service.
pub(crate) struct ServiceHandler<T> {
    pub(crate) service: T,
    /// Remove the mount prefix from the URI.
    pub(crate) nested: bool,
}

impl<S, T, B> ErasedHandler<S> for ServiceHandler<T>
where
    S: Send + Sync + 'static,
    T: Service<Request<ReqBody>, Response = http::Response<B>> + Clone + Send + Sync + 'static,
    T::Error: Into<BoxError>,
    T::Future: Send + 'static,
    B: http_body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    fn call<'a, 'c>(&'c self, cx: &'c mut Ctx<'a, S>) -> BoxFuture<'c, Response> {
        Box::pin(async move {
            cx.mark(Stage::Handler);
            let limit = cx.body_limit();
            let body = match cx.take_body() {
                Some(b) if !http_body::Body::is_end_stream(&b) => {
                    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
                    ReqBody::new(http_body_util::Limited::new(b, limit))
                }
                _ => ReqBody::empty(),
            };
            // After hooks still see the original request, so the parts are copied.
            let mut parts = cx.parts.clone();
            if self.nested {
                let start = cx
                    .params
                    .iter()
                    .find(|(name, _, _)| *name == REST)
                    .map(|(_, start, _)| start);
                match strip_prefix(&parts.uri, start) {
                    Some(uri) => parts.uri = uri,
                    None => {
                        cx.mark(Stage::Reject);
                        return crate::error::rejection::bad_request(
                            "invalid_path",
                            "the request path is not valid",
                        )
                        .into_response();
                    }
                }
            }
            let ext = &mut parts.extensions;
            ext.insert(OriginalUri(cx.parts.uri.clone()));
            ext.insert(cx.request_id.clone());
            if let Some(peer) = cx.peer {
                ext.insert(PeerAddr(peer));
            }
            // An outer app may have left its own identity: only this route's counts.
            ext.remove::<crate::policy::Identity>();
            if let Some(id) = &cx.identity {
                ext.insert(id.clone());
            }
            let seen = self.nested.then(|| parts.uri.clone());
            match oneshot(self.service.clone(), Request::from_parts(parts, body)).await {
                Ok(res) => {
                    let mut res = res.map(Body::wrap);
                    if let Some(seen) = seen {
                        fix_slash_redirect(&mut res, &seen, &cx.parts.uri);
                    }
                    res
                }
                Err(e) if is_length_limit(&*e) => {
                    crate::error::rejection::payload_too_large(limit).into_response()
                }
                Err(e) => {
                    tracing::error!(error = %e, route = %cx.route.id, "tower service failed");
                    ApiError::framework(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "service_error",
                        "internal server error",
                    )
                    .into_response()
                }
            }
        })
    }
}

/// Whether an error was caused by the request body exceeding its limit.
fn is_length_limit(e: &(dyn Error + 'static)) -> bool {
    let mut cause = Some(e);
    while let Some(e) = cause {
        if e.is::<http_body_util::LengthLimitError>() {
            return true;
        }
        cause = e.source();
    }
    false
}

/// `uri` with its path reduced to the part from the catch-all parameter on (`rest` is that
/// parameter's offset), or to `/` when the mount point itself was requested.
fn strip_prefix(uri: &Uri, rest: Option<usize>) -> Option<Uri> {
    // The byte before the parameter is the `/` that ends the prefix.
    let path = match rest {
        Some(start) => uri.path().get(start.checked_sub(1)?..)?,
        None => "/",
    };
    let path_and_query = match uri.query() {
        Some(q) => format!("{path}?{q}"),
        None => path.to_owned(),
    };
    let mut parts = uri.clone().into_parts();
    parts.path_and_query = Some(path_and_query.try_into().ok()?);
    Uri::from_parts(parts).ok()
}

/// File servers redirect a directory to the same path with a trailing `/`. A nested service
/// builds that from the URI it saw, without the mount prefix, so the prefix is put back.
/// Every other `Location` is left alone: the service may know where it is mounted.
fn fix_slash_redirect(res: &mut Response, seen: &Uri, original: &Uri) {
    if !res.status().is_redirection() {
        return;
    }
    let Some(location) = res.headers().get(http::header::LOCATION) else {
        return;
    };
    if with_slash(seen).is_some_and(|l| l.as_bytes() == location.as_bytes())
        && let Some(fixed) = with_slash(original)
        && let Ok(fixed) = fixed.try_into()
    {
        res.headers_mut().insert(http::header::LOCATION, fixed);
    }
}

/// `uri` with a `/` appended to its path.
fn with_slash(uri: &Uri) -> Option<String> {
    let query = uri.query().map(|q| format!("?{q}")).unwrap_or_default();
    let mut parts = uri.clone().into_parts();
    parts.path_and_query = Some(format!("{}/{query}", uri.path()).try_into().ok()?);
    Some(Uri::from_parts(parts).ok()?.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_are_stripped_and_queries_kept() {
        let strip = |uri: &str, rest| {
            strip_prefix(&uri.parse().unwrap(), rest)
                .unwrap()
                .to_string()
        };
        assert_eq!(strip("/static/a/b.css?v=1", Some(8)), "/a/b.css?v=1");
        assert_eq!(strip("/static/%2e%2e/x", Some(8)), "/%2e%2e/x");
        assert_eq!(strip("/static?v=1", None), "/?v=1");
        assert_eq!(strip("/a.css", Some(1)), "/a.css");
        assert_eq!(strip("http://h/static/a", Some(8)), "http://h/a");
    }
}

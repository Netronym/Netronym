//! Plain HTTP(S) downloads, for filter lists and similar files: `GET` with conditional
//! request headers (`If-None-Match`, `If-Modified-Since`), redirects and a size limit, over the
//! same TLS, proxy and name resolution as the DNS transports.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::{http1, http2};
use hyper::{Method, Request, StatusCode, Uri};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::address::NameServerAddress;
use crate::client::Ipv6Mode;
use crate::connection::TransportContext;
use crate::connection::stream::open_tcp;
use crate::error::ClientError;
use crate::proxy::Proxy;
use crate::resolve::HostResolver;
use crate::tls::{ALPN_H2, TlsSettings, server_name};

const MAX_REDIRECTS: usize = 5;

/// What shows in place of the credentials and the query of a URL.
pub const REDACTED: &str = "********";

/// `url` with its credentials and query replaced by [`REDACTED`] (`None` if it is no URL).
pub fn redact_url(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let host = match authority.rfind('@') {
        Some(i) => format!("{REDACTED}@{}", &authority[i + 1..]),
        None => authority.to_string(),
    };
    let (before, fragment) = match tail.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (tail, None),
    };
    let tail = match before.split_once('?') {
        Some((path, q)) if !q.is_empty() => format!("{path}?{REDACTED}"),
        _ => before.to_string(),
    };
    let fragment = fragment.map(|f| format!("#{f}")).unwrap_or_default();
    Some(format!("{scheme}://{host}{tail}{fragment}"))
}

/// `text` with the credentials and query of every URL in it replaced by [`REDACTED`].
pub fn redact_urls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("://") {
        let start = rest[..i]
            .char_indices()
            .rev()
            .find(|(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
            .map_or(0, |(p, c)| p + c.len_utf8());
        let end = rest[i + 3..]
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`'))
            .map_or(rest.len(), |e| i + 3 + e);
        let url = rest[start..end].trim_end_matches(['.', ',', ';', ':', ')', ']', '}']);
        out.push_str(&rest[..start]);
        out.push_str(&redact_url(url).unwrap_or_else(|| url.to_string()));
        out.push_str(&rest[start + url.len()..end]);
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

/// `url` for an error message: redacted, or a placeholder when it is no URL.
fn shown(url: impl std::fmt::Display) -> String {
    redact_url(&url.to_string()).unwrap_or_else(|| "<url>".into())
}

/// How downloads are made.
#[derive(Debug, Clone)]
pub struct HttpSettings {
    pub tls: Arc<TlsSettings>,
    pub resolver: Arc<dyn HostResolver>,
    pub ipv6_mode: Ipv6Mode,
    pub proxy: Option<Arc<Proxy>>,
    /// For the whole download, redirects included.
    pub timeout: Duration,
    /// Larger bodies fail.
    pub max_size: usize,
    pub user_agent: String,
}

/// Validators from an earlier download.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Validators {
    pub etag: Option<String>,
    pub last_modified: Option<String>,
}

/// The result of a download.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Download {
    /// The server says the content hasn't changed (304).
    NotModified,
    /// New content, with the validators for next time.
    Body {
        body: Vec<u8>,
        validators: Validators,
    },
}

fn http_err(e: impl std::fmt::Display) -> ClientError {
    ClientError::Http(e.to_string())
}

/// Downloads `url` (`http://` or `https://`).
pub async fn download(
    url: &str,
    previous: &Validators,
    settings: &HttpSettings,
) -> Result<Download, ClientError> {
    timeout(settings.timeout, download_inner(url, previous, settings))
        .await
        .map_err(|_| ClientError::NoResponse(shown(url)))?
}

async fn download_inner(
    url: &str,
    previous: &Validators,
    settings: &HttpSettings,
) -> Result<Download, ClientError> {
    let mut current = url::Url::parse(url).map_err(http_err)?;
    for _ in 0..=MAX_REDIRECTS {
        let response =
            request_once(&current, Method::GET, None, previous, None, &[], settings).await?;
        let status = response.status();
        if status.is_redirection() && status != StatusCode::NOT_MODIFIED {
            let location = response
                .headers()
                .get(hyper::header::LOCATION)
                .and_then(|l| l.to_str().ok())
                .ok_or_else(|| {
                    ClientError::Http(format!(
                        "{status} without a Location from {}",
                        shown(&current)
                    ))
                })?;
            current = current.join(location).map_err(http_err)?;
            continue;
        }
        if status == StatusCode::NOT_MODIFIED {
            return Ok(Download::NotModified);
        }
        if !status.is_success() {
            return Err(ClientError::HttpStatus {
                server: shown(&current),
                status: status.as_u16(),
            });
        }
        let header = |name| {
            response
                .headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(String::from)
        };
        let validators = Validators {
            etag: header(hyper::header::ETAG),
            last_modified: header(hyper::header::LAST_MODIFIED),
        };
        let body = http_body_util::Limited::new(response.into_body(), settings.max_size)
            .collect()
            .await
            .map_err(|e| {
                if e.is::<http_body_util::LengthLimitError>() {
                    ClientError::BodyTooLarge {
                        url: shown(&current),
                        limit: settings.max_size,
                    }
                } else {
                    ClientError::Http(format!("{}: {e}", shown(&current)))
                }
            })?
            .to_bytes();
        return Ok(Download::Body {
            body: body.to_vec(),
            validators,
        });
    }
    Err(ClientError::Http(format!(
        "more than {MAX_REDIRECTS} redirects from {}",
        shown(url)
    )))
}

/// One `GET` to `url` (no redirects), connecting to `connect` instead of resolving the host
/// (the host still names the server: `Host` header and TLS server name). Returns the status.
/// Health checks use this.
pub async fn probe(
    url: &str,
    connect: std::net::SocketAddr,
    settings: &HttpSettings,
) -> Result<u16, ClientError> {
    let url = url::Url::parse(url).map_err(http_err)?;
    timeout(settings.timeout, async {
        let r = request_once(
            &url,
            Method::GET,
            None,
            &Validators::default(),
            Some(connect),
            &[],
            settings,
        )
        .await?;
        Ok(r.status().as_u16())
    })
    .await
    .map_err(|_| ClientError::NoResponse(shown(url)))?
}

/// `POST`s `body` to `url` (no redirects) and returns the status and the answer's body (at
/// most `max_size` bytes), whatever the status (an OAuth token endpoint explains errors in it).
pub async fn post_for_body(
    url: &str,
    content_type: &str,
    body: Vec<u8>,
    headers: &[(String, String)],
    settings: &HttpSettings,
) -> Result<(u16, Vec<u8>), ClientError> {
    request("POST", url, content_type, body, headers, settings).await
}

/// Sends `body` with `method` (`POST`, `PUT`, ...), `content_type` and extra `headers` to `url`
/// (no redirects) and returns the status and the answer's body (at most `max_size` bytes),
/// whatever the status.
pub async fn request(
    method: &str,
    url: &str,
    content_type: &str,
    body: Vec<u8>,
    headers: &[(String, String)],
    settings: &HttpSettings,
) -> Result<(u16, Vec<u8>), ClientError> {
    let r = exchange(method, url, Some((content_type, body)), headers, settings).await?;
    Ok((r.status, r.body))
}

/// An answer with its headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    /// In the order received; names in lower case.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    /// The first value of header `name`.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Every value of header `name`.
    pub fn headers_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.headers
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Sends `method` to `url` (no redirects) with an optional body (content type and bytes) and
/// extra `headers`; returns the answer whatever its status, with its headers and body (at most
/// `max_size` bytes).
pub async fn exchange(
    method: &str,
    url: &str,
    body: Option<(&str, Vec<u8>)>,
    headers: &[(String, String)],
    settings: &HttpSettings,
) -> Result<Response, ClientError> {
    let method = Method::from_bytes(method.as_bytes()).map_err(http_err)?;
    let parsed = url::Url::parse(url).map_err(http_err)?;
    timeout(settings.timeout, async {
        let r = request_once(
            &parsed,
            method,
            body.map(|(ct, b)| (ct, Bytes::from(b))),
            &Validators::default(),
            None,
            headers,
            settings,
        )
        .await?;
        let status = r.status().as_u16();
        let headers = r
            .headers()
            .iter()
            .filter_map(|(k, v)| Some((k.as_str().to_string(), v.to_str().ok()?.to_string())))
            .collect();
        let body = http_body_util::Limited::new(r.into_body(), settings.max_size)
            .collect()
            .await
            .map_err(|e| ClientError::Http(format!("{}: {e}", shown(url))))?
            .to_bytes();
        Ok(Response {
            status,
            headers,
            body: body.to_vec(),
        })
    })
    .await
    .map_err(|_| ClientError::NoResponse(shown(url)))?
}

/// `POST`s a JSON body to `url` (no redirects); fails unless the answer is a success.
pub async fn post_json(
    url: &str,
    body: Vec<u8>,
    settings: &HttpSettings,
) -> Result<(), ClientError> {
    post(url, "application/json", body, &[], settings).await
}

/// `POST`s `body` with `content_type` and extra `headers` to `url` (no redirects); fails unless
/// the answer is a success.
pub async fn post(
    url: &str,
    content_type: &str,
    body: Vec<u8>,
    headers: &[(String, String)],
    settings: &HttpSettings,
) -> Result<(), ClientError> {
    let parsed = url::Url::parse(url).map_err(http_err)?;
    timeout(settings.timeout, async {
        let r = request_once(
            &parsed,
            Method::POST,
            Some((content_type, Bytes::from(body))),
            &Validators::default(),
            None,
            headers,
            settings,
        )
        .await?;
        if r.status().is_success() {
            Ok(())
        } else {
            Err(ClientError::HttpStatus {
                server: shown(url),
                status: r.status().as_u16(),
            })
        }
    })
    .await
    .map_err(|_| ClientError::NoResponse(shown(url)))?
}

async fn request_once(
    url: &url::Url,
    method: Method,
    body: Option<(&str, Bytes)>,
    previous: &Validators,
    connect: Option<std::net::SocketAddr>,
    headers: &[(String, String)],
    settings: &HttpSettings,
) -> Result<hyper::Response<hyper::body::Incoming>, ClientError> {
    let https = match url.scheme() {
        "https" => true,
        "http" => false,
        other => return Err(ClientError::Unsupported(format!("{other}:// downloads"))),
    };
    let host = url
        .host_str()
        .ok_or_else(|| ClientError::Http(format!("no host in {}", shown(url))))?;
    let port = url
        .port_or_known_default()
        .unwrap_or(if https { 443 } else { 80 });
    let connect_host = match connect {
        Some(a) if a.is_ipv6() => format!("[{}]", a.ip()),
        Some(a) => a.ip().to_string(),
        None => url.host_str().unwrap_or_default().to_string(),
    };
    let port = connect.map_or(port, |a| a.port());
    let target = NameServerAddress::parse(&format!("{}://{connect_host}:{port}/", url.scheme()))
        .map_err(|e| ClientError::Http(format!("{}: {e}", shown(url))))?;
    let ctx = TransportContext {
        tls: settings.tls.clone(),
        resolver: settings.resolver.clone(),
        ipv6: settings.ipv6_mode,
        source: Default::default(),
    };
    let tcp = open_tcp(&target, settings.proxy.as_ref(), &ctx).await?;
    let authority = match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };
    let path = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_string(),
    };
    let build = |absolute: bool| -> Result<Request<Full<Bytes>>, ClientError> {
        let uri: Uri = if absolute {
            format!("{}://{authority}{path}", url.scheme())
        } else {
            path.clone()
        }
        .parse()
        .map_err(http_err)?;
        let mut req = Request::builder()
            .method(method.clone())
            .uri(uri)
            .header(hyper::header::USER_AGENT, &settings.user_agent);
        if !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("accept"))
        {
            req = req.header(hyper::header::ACCEPT, "*/*");
        }
        if !absolute {
            req = req.header(hyper::header::HOST, &authority);
        }
        if let Some(etag) = &previous.etag {
            req = req.header(hyper::header::IF_NONE_MATCH, etag);
        }
        if let Some(lm) = &previous.last_modified {
            req = req.header(hyper::header::IF_MODIFIED_SINCE, lm);
        }
        if let Some((ct, _)) = &body {
            req = req.header(hyper::header::CONTENT_TYPE, *ct);
        }
        for (k, v) in headers {
            req = req.header(k.as_str(), v.as_str());
        }
        let content = body.as_ref().map(|(_, b)| b.clone()).unwrap_or_default();
        req.body(Full::new(content)).map_err(http_err)
    };
    if !https {
        let (mut send, conn) = http1::handshake(TokioIo::new(tcp))
            .await
            .map_err(http_err)?;
        tokio::spawn(conn);
        return send.send_request(build(false)?).await.map_err(http_err);
    }
    let connector = TlsConnector::from(settings.tls.doh());
    let tls = connector
        .connect(server_name(host)?, tcp)
        .await
        .map_err(|e| ClientError::Tls(format!("{host}: {e}")))?;
    if tls.get_ref().1.alpn_protocol() == Some(ALPN_H2) {
        let (mut send, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .map_err(http_err)?;
        tokio::spawn(conn);
        send.send_request(build(true)?).await.map_err(http_err)
    } else {
        let (mut send, conn) = http1::handshake(TokioIo::new(tls))
            .await
            .map_err(http_err)?;
        tokio::spawn(conn);
        send.send_request(build(false)?).await.map_err(http_err)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn redacts_credentials_and_queries() {
        assert_eq!(
            redact_url("https://u:pw@c.example/p?key=k#f").unwrap(),
            "https://********@c.example/p?********#f"
        );
        assert_eq!(
            redact_url("https://plain.example/p").unwrap(),
            "https://plain.example/p"
        );
        assert_eq!(redact_url("not a url"), None);
        assert_eq!(
            redact_urls("see https://a:b@h.example/p?x=1, and ftp://z.example/ ok"),
            "see https://********@h.example/p?********, and ftp://z.example/ ok"
        );
    }
}

//! Commands that act on the running server go through its HTTP API, on a loopback address,
//! with the token it writes to `<data_dir>/cli.token` at startup (readable by its user only).

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use netronym_client::tls::provider;
use netronym_server::Config;
use serde_json::Value;

const TIMEOUT: Duration = Duration::from_secs(30);

/// Where and how to reach the running server.
pub struct Server {
    addr: SocketAddr,
    tls: bool,
    token: String,
}

/// A loopback address for `a`: wildcards become loopback; others only when loopback already.
fn loopback(a: SocketAddr) -> Option<SocketAddr> {
    let ip = a.ip();
    if ip.is_loopback() {
        return Some(a);
    }
    ip.is_unspecified().then(|| {
        let lo = match ip {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        };
        SocketAddr::new(lo, a.port())
    })
}

/// The address to use: HTTPS when plain HTTP only redirects to it.
pub fn pick(config: &netronym_server::config::HttpConfig) -> Result<(SocketAddr, bool), String> {
    let http = config.listen.iter().find_map(|a| loopback(*a));
    let https = config.https_listen.iter().find_map(|a| loopback(*a));
    match (http, https) {
        (_, Some(s)) if config.redirect_to_https => Ok((s, true)),
        (Some(h), _) => Ok((h, false)),
        (None, Some(s)) => Ok((s, true)),
        (None, None) if config.listen.is_empty() && config.https_listen.is_empty() => {
            Err("the web service is off ([http] listen); these commands need it".into())
        }
        (None, None) => Err(
            "the web service does not listen on a loopback or wildcard address; these commands \
             reach it on 127.0.0.1 or ::1"
                .into(),
        ),
    }
}

impl Server {
    pub fn from_config(config: &Config) -> Result<Server, String> {
        let (addr, tls) = pick(&config.http)?;
        let path = config.data_dir.join(netronym_api::CLI_TOKEN_FILE);
        let token = std::fs::read_to_string(&path).map_err(|e| {
            format!(
                "{}: {e} (is the server running, and are you its user or root?)",
                path.display()
            )
        })?;
        Ok(Server {
            addr,
            tls,
            token: token.trim().to_string(),
        })
    }

    /// Sends a request; returns the JSON answer (null for an empty one) or the API's error.
    pub fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value, String> {
        let body = body.map(Value::to_string).unwrap_or_default();
        let r = self.request(method, path, &body, "application/json")?;
        let text = String::from_utf8_lossy(&r.body).into_owned();
        let json: Value = if text.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).unwrap_or(Value::String(text.clone()))
        };
        if (200..300).contains(&r.status) {
            Ok(json)
        } else {
            Err(error_message(&json, r.status))
        }
    }

    /// Sends a request for a file; returns its bytes and the file name the server suggests.
    pub fn download(&self, method: &str, path: &str) -> Result<(Vec<u8>, String), String> {
        let r = self.request(method, path, "", "*/*")?;
        if !(200..300).contains(&r.status) {
            let json: Value = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
            return Err(error_message(&json, r.status));
        }
        let name = r
            .header("content-disposition")
            .and_then(|d| d.split("filename=").nth(1))
            .map(|f| f.trim().trim_matches('"').to_string())
            .filter(|f| !f.is_empty() && !f.contains(['/', '\\']))
            .unwrap_or_else(|| "download".into());
        Ok((r.body, name))
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        body: &str,
        accept: &str,
    ) -> Result<Response, String> {
        let host = match self.addr.ip() {
            IpAddr::V6(ip) => format!("[{ip}]:{}", self.addr.port()),
            IpAddr::V4(ip) => format!("{ip}:{}", self.addr.port()),
        };
        let request = format!(
            "{method} /api/v1{path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {}\r\n\
             X-Netronym-Cli-User: {}\r\n\
             User-Agent: netronymd\r\nAccept: {accept}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.token,
            netronym_server::audit::os_user(),
            body.len()
        );
        let raw = self
            .exchange(request.as_bytes())
            .map_err(|e| format!("cannot reach the server at {}: {e}", self.addr))?;
        parse_response_bytes(&raw)
    }

    fn exchange(&self, request: &[u8]) -> std::io::Result<Vec<u8>> {
        let mut tcp = TcpStream::connect_timeout(&self.addr, TIMEOUT)?;
        tcp.set_read_timeout(Some(TIMEOUT))?;
        tcp.set_write_timeout(Some(TIMEOUT))?;
        let mut out = Vec::new();
        if self.tls {
            let config = rustls::ClientConfig::builder_with_provider(provider())
                .with_safe_default_protocol_versions()
                .map_err(std::io::Error::other)?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AnyCertificate))
                .with_no_client_auth();
            let name = rustls::pki_types::ServerName::IpAddress(self.addr.ip().into());
            let conn = rustls::ClientConnection::new(Arc::new(config), name)
                .map_err(std::io::Error::other)?;
            let mut s = rustls::StreamOwned::new(conn, tcp);
            s.write_all(request)?;
            match s.read_to_end(&mut out) {
                Ok(_) => {}
                // Servers often close without a TLS close_notify after Connection: close.
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !out.is_empty() => {}
                Err(e) => return Err(e),
            }
        } else {
            tcp.write_all(request)?;
            tcp.read_to_end(&mut out)?;
        }
        Ok(out)
    }
}

/// The server's own certificate is often self-signed; the connection never leaves this machine
/// and carries a token only this machine's server and root can read.
#[derive(Debug)]
struct AnyCertificate;

impl rustls::client::danger::ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// An HTTP/1.1 response read to the end.
struct Response {
    status: u16,
    /// Header names in lower case.
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Response {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

fn error_message(json: &Value, status: u16) -> String {
    json["error"]["message"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| format!("HTTP {status}"))
}

/// The status and body (as text) of an HTTP/1.1 response read to the end.
#[cfg(test)]
pub fn parse_response(raw: &[u8]) -> Result<(u16, String), String> {
    let r = parse_response_bytes(raw)?;
    Ok((r.status, String::from_utf8_lossy(&r.body).into_owned()))
}

fn parse_response_bytes(raw: &[u8]) -> Result<Response, String> {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("incomplete HTTP response")?;
    let head = String::from_utf8_lossy(&raw[..end]);
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or("malformed HTTP status line")?;
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let chunked = headers
        .iter()
        .any(|(k, v)| k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"));
    let mut body = &raw[end + 4..];
    let bytes = if chunked {
        let mut out = Vec::new();
        loop {
            let nl = body
                .windows(2)
                .position(|w| w == b"\r\n")
                .ok_or("malformed chunked body")?;
            let size_text = String::from_utf8_lossy(&body[..nl]);
            let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
                .map_err(|_| "malformed chunk size")?;
            body = &body[nl + 2..];
            if size == 0 {
                break;
            }
            if body.len() < size {
                return Err("truncated chunked body".into());
            }
            out.extend_from_slice(&body[..size]);
            body = body.get(size + 2..).unwrap_or_default();
        }
        out
    } else {
        body.to_vec()
    };
    Ok(Response {
        status,
        headers,
        body: bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn responses() {
        let r = b"HTTP/1.1 200 OK\r\ncontent-length: 7\r\n\r\n{\"a\":1}";
        assert_eq!(parse_response(r).unwrap(), (200, "{\"a\":1}".into()));
        let r = b"HTTP/1.1 404 Not Found\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nab\r\n\r\n3;x=y\r\ncde\r\n0\r\n\r\n";
        assert_eq!(parse_response(r).unwrap(), (404, "ab\r\ncde".into()));
        assert!(parse_response(b"HTTP/1.1 200").is_err());
        assert!(parse_response(b"nonsense\r\n\r\n").is_err());
    }

    #[test]
    fn a_chunked_binary_download_keeps_every_byte_and_its_file_name() {
        let payload: Vec<u8> = (0..=255u8)
            .chain([0x1f, 0x8b, b'\r', b'\n', 0, 0xff])
            .collect();
        let (a, b) = payload.split_at(100);
        let mut raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\n\
            Content-Disposition: attachment; filename=\"netronym-support-1.tar.gz\"\r\n\
            Transfer-Encoding: chunked\r\n\r\n"
            .to_vec();
        for part in [a, b] {
            raw.extend(format!("{:x}\r\n", part.len()).bytes());
            raw.extend_from_slice(part);
            raw.extend_from_slice(b"\r\n");
        }
        raw.extend_from_slice(b"0\r\n\r\n");
        let r = parse_response_bytes(&raw).unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, payload);
        assert_eq!(
            r.header("content-disposition"),
            Some("attachment; filename=\"netronym-support-1.tar.gz\"")
        );
        // A plain body is taken as is, and an error body gives the API's message.
        let r = parse_response_bytes(
            b"HTTP/1.1 403 Forbidden\r\ncontent-length: 5\r\n\r\n\x00\xff\x00\xff\x00",
        )
        .unwrap();
        assert_eq!((r.status, r.body.len()), (403, 5));
        let json = serde_json::json!({"error": {"message": "no"}});
        assert_eq!(error_message(&json, 403), "no");
        assert_eq!(error_message(&Value::Null, 502), "HTTP 502");
    }

    #[test]
    fn addresses() {
        let cfg =
            |listen: &[&str], https: &[&str], redirect: bool| netronym_server::config::HttpConfig {
                listen: listen.iter().map(|a| a.parse().unwrap()).collect(),
                https_listen: https.iter().map(|a| a.parse().unwrap()).collect(),
                redirect_to_https: redirect,
                ..Default::default()
            };
        let show = |r: Result<(SocketAddr, bool), String>| r.map(|(a, t)| (a.to_string(), t));
        assert_eq!(
            show(pick(&cfg(&["0.0.0.0:8053"], &[], false))),
            Ok(("127.0.0.1:8053".into(), false))
        );
        assert_eq!(
            show(pick(&cfg(&["[::]:80"], &["[::]:443"], true))),
            Ok(("[::1]:443".into(), true))
        );
        assert_eq!(
            show(pick(&cfg(&["192.0.2.1:80"], &["127.0.0.1:8443"], false))),
            Ok(("127.0.0.1:8443".into(), true))
        );
        assert!(pick(&cfg(&["192.0.2.1:80"], &[], false)).is_err());
        assert!(pick(&cfg(&[], &[], false)).unwrap_err().contains("off"));
    }
}

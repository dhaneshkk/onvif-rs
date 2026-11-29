use super::*;
use crate::soap::client::{is_safe_redirect, AuthType, ClientBuilder, Credentials};
use crate::utils::xml_eq::assert_xml_eq;
use schema::{
    soap_envelope::{FaultcodeEnum, Reasontext, Subcode},
    transport::{self, Transport},
};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use url::Url;

#[test]
fn test_soap() {
    let app_data = r#"
        <my:Book xmlns:my="http://www.example.my/schema">
            <my:Title>Such book</my:Title>
            <my:Pages>42</my:Pages>
        </my:Book>
        "#;

    let expected = r#"<?xml version="1.0" encoding="UTF-8"?>
        <s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
                    xmlns:my="http://www.example.my/schema">
            <s:Body>
                <my:Book>
                    <my:Title>Such book</my:Title>
                    <my:Pages>42</my:Pages>
                </my:Book>
            </s:Body>
        </s:Envelope>
        "#;

    let actual = soap(app_data, &None).unwrap();

    println!("{}", actual);
    println!("{}", expected);

    assert_xml_eq(actual.as_str(), expected);
}

#[test]
#[expect(non_local_definitions)]
fn test_unsoap() {
    #[derive(Default, Eq, PartialEq, Debug, YaDeserialize)]
    #[yaserde(prefix = "my", namespace = "my: http://www.example.my/schema")]
    pub struct Book {
        #[yaserde(prefix = "my", rename = "Title")]
        pub title: String,

        #[yaserde(prefix = "my", rename = "Pages")]
        pub pages: i32,
    }

    let input = r#"<?xml version="1.0" encoding="utf-8"?>
        <s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
                    xmlns:my="http://www.example.my/schema">
            <s:Body>
                <my:Book>
                    <my:Title>Such book</my:Title>
                    <my:Pages>42</my:Pages>
                </my:Book>
            </s:Body>
        </s:Envelope>
        "#;

    let actual = unsoap(input).unwrap();

    println!("{:?}", actual);

    let parsed: Book = yaserde::de::from_str(&actual).unwrap();

    assert_eq!(parsed.title, "Such book");
    assert_eq!(parsed.pages, 42);
}

#[test]
fn test_get_fault() {
    let response = r#"<?xml version="1.0" ?>
        <soapenv:Fault
            xmlns:soapenv="http://www.w3.org/2003/05/soap-envelope"
            xmlns:ter="http://www.onvif.org/ver10/error"
            xmlns:xs="http://www.w3.org/2000/10/XMLSchema">
            <soapenv:Code>
                <soapenv:Value>tns:DataEncodingUnknown</soapenv:Value>
                <soapenv:Subcode>
                    <soapenv:Value>ter:fault subcode</soapenv:Value>
                    <soapenv:Subcode>
                        <soapenv:Value>ter:fault subcode</soapenv:Value>
                    </soapenv:Subcode>
                </soapenv:Subcode>
            </soapenv:Code>
            <soapenv:Reason>
                <soapenv:Text xml:lang="en">fault reason 1</soapenv:Text>
                <soapenv:Text xml:lang="en">fault reason 2</soapenv:Text>
            </soapenv:Reason>
            <soapenv:Node>http://www.w3.org/2003/05/soap-envelope/node/ultimateReceiver</soapenv:Node>
            <soapenv:Role>http://www.w3.org/2003/05/soap-envelope/role/ultimateReceiver</soapenv:Role>
            <soapenv:Detail>
                <soapenv:Text>fault detail</soapenv:Text>
            </soapenv:Detail>
        </soapenv:Fault>
        "#;

    let envelope = xmltree::Element::parse(response.as_bytes()).unwrap();

    let fault = deserialize_fault(&envelope).unwrap();

    assert_eq!(
        fault.code.value,
        FaultcodeEnum("tns:DataEncodingUnknown".to_string())
    );
    assert_eq!(
        fault.code.subcode,
        Some(Subcode {
            value: "ter:fault subcode".to_string(),
            // subcode: Vec::new()
        })
    );
    assert_eq!(
        fault.reason.text,
        vec![
            Reasontext {
                lang: "en".to_string()
            },
            Reasontext {
                lang: "en".to_string()
            }
        ]
    );
}

#[tokio::test]
async fn error_does_not_restore_rejected_digest_attempts() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = device_uri(&listener);
    let logins = Arc::new(AtomicUsize::new(0));
    tokio::spawn(serve_rejecting_digest_with_one_503(
        listener,
        logins.clone(),
    ));

    let client = ClientBuilder::new(&uri)
        .credentials(Some(credentials()))
        .auth_type(AuthType::Digest)
        .build();

    let result = client.request("<Good/>").await;
    assert!(
        matches!(result, Err(transport::Error::Other(_))),
        "{:?}",
        result
    );
    assert_eq!(logins.load(Ordering::SeqCst), 2);

    client.request("<Good/>").await.unwrap_err();
    assert_eq!(logins.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn digest_auth_survives_requests_failing_with_400() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = device_uri(&listener);
    tokio::spawn(serve_digest_with_single_use_nonces(listener));

    let client = ClientBuilder::new(&uri)
        .credentials(Some(credentials()))
        .auth_type(AuthType::Digest)
        .build();

    for _ in 0..3 {
        let result = client.request("<Bad/>").await;
        assert!(
            matches!(result, Err(transport::Error::Other(_))),
            "{:?}",
            result
        );
    }

    let result = client.request("<Good/>").await;
    assert!(result.is_ok(), "{:?}", result);
}

#[tokio::test]
async fn authorization_error_reports_digest_and_username_token_results() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = device_uri(&listener);
    let challenge = "WWW-Authenticate: Digest realm=\"test\", qop=\"auth\", nonce=\"nonce\"\r\n";
    let response = http_response("401 Unauthorized", challenge, "");
    tokio::spawn(serve_fixed_response(listener, response));

    let client = ClientBuilder::new(&uri)
        .credentials(Some(credentials()))
        .allow_username_token_over_http(true)
        .build();

    let error = client.request("<Good/>").await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "Authorization failed: Digest: 401 Unauthorized, UsernameToken: 401 Unauthorized"
    );
}

#[tokio::test]
async fn any_auth_does_not_fall_back_to_username_token_over_http() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = device_uri(&listener);
    let username_tokens = Arc::new(AtomicUsize::new(0));
    tokio::spawn(serve_digest_rejecting_and_count_username_tokens(
        listener,
        username_tokens.clone(),
    ));

    let client = ClientBuilder::new(&uri)
        .credentials(Some(credentials()))
        .build();

    let error = client.request("<Good/>").await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "Authorization failed: Digest: 401 Unauthorized, UsernameToken: UsernameToken over plain \
         HTTP is disabled; use HTTPS or allow_username_token_over_http"
    );
    assert_eq!(username_tokens.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn username_token_over_http_needs_opt_in() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = device_uri(&listener);
    let username_tokens = Arc::new(AtomicUsize::new(0));
    tokio::spawn(serve_digest_rejecting_and_count_username_tokens(
        listener,
        username_tokens.clone(),
    ));

    let strict = ClientBuilder::new(&uri)
        .credentials(Some(credentials()))
        .auth_type(AuthType::UsernameToken)
        .build();
    strict.request("<Good/>").await.unwrap_err();
    assert_eq!(username_tokens.load(Ordering::SeqCst), 0);

    let allowed = ClientBuilder::new(&uri)
        .credentials(Some(credentials()))
        .auth_type(AuthType::UsernameToken)
        .allow_username_token_over_http(true)
        .build();
    allowed.request("<Good/>").await.unwrap();
    assert_eq!(username_tokens.load(Ordering::SeqCst), 1);
}

/// Answers UsernameToken requests with success and counts them; challenges everything else.
async fn serve_digest_rejecting_and_count_username_tokens(
    listener: TcpListener,
    username_tokens: Arc<AtomicUsize>,
) {
    loop {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = read_request(&mut stream).await;

        let response = if request.contains("UsernameToken") {
            username_tokens.fetch_add(1, Ordering::SeqCst);
            let envelope = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><Good/></s:Body></s:Envelope>"#;
            http_response("200 OK", "", envelope)
        } else {
            let challenge =
                "WWW-Authenticate: Digest realm=\"test\", qop=\"auth\", nonce=\"nonce\"\r\n";
            http_response("401 Unauthorized", challenge, "")
        };

        stream.write_all(response.as_bytes()).await.unwrap();
    }
}

#[tokio::test]
async fn http_error_reports_fault_subcode() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = device_uri(&listener);
    let fault = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:ter="http://www.onvif.org/ver10/error">
        <s:Body>
            <s:Fault>
                <s:Code>
                    <s:Value>s:Sender</s:Value>
                    <s:Subcode><s:Value>ter:InvalidArgVal</s:Value></s:Subcode>
                </s:Code>
                <s:Reason><s:Text xml:lang="en">No such profile</s:Text></s:Reason>
            </s:Fault>
        </s:Body>
    </s:Envelope>"#;
    let response = http_response("400 Bad Request", "", fault);
    tokio::spawn(serve_fixed_response(listener, response));

    let client = ClientBuilder::new(&uri).build();

    let error = client.request("<Good/>").await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "Other: 400 Bad Request (ter:InvalidArgVal)"
    );
}

#[tokio::test]
async fn connection_error_includes_the_cause() {
    // A bound socket that does not listen keeps the port taken, and connections to it are refused.
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let uri = format!(
        "http://{}/onvif/device_service",
        socket.local_addr().unwrap()
    )
    .parse()
    .unwrap();

    let client = ClientBuilder::new(&uri).build();

    let error = client.request("<Good/>").await.unwrap_err().to_string();
    assert!(error.contains("Connection refused"), "{}", error);
}

fn device_uri(listener: &TcpListener) -> Url {
    let address = listener.local_addr().unwrap();
    format!("http://{address}/onvif/device_service")
        .parse()
        .unwrap()
}

fn credentials() -> Credentials {
    Credentials {
        username: "admin".to_string(),
        password: "password".to_string(),
    }
}

async fn serve_fixed_response(listener: TcpListener, response: String) {
    loop {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_request(&mut stream).await;
        stream.write_all(response.as_bytes()).await.unwrap();
    }
}

/// Accepts each digest nonce once, like cameras that reject replayed nonces, and answers requests
/// for `<Bad/>` with 400 Bad Request.
async fn serve_digest_with_single_use_nonces(listener: TcpListener) {
    let mut issued_nonces = 0;
    let mut unused_nonce = None;

    loop {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = read_request(&mut stream).await;

        let response = match unused_nonce.take() {
            Some(nonce) if request.contains(&format!("nonce=\"{nonce}\"")) => {
                if request.contains("<Bad") {
                    http_response("400 Bad Request", "", "")
                } else {
                    let envelope = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><Good/></s:Body></s:Envelope>"#;
                    http_response("200 OK", "", envelope)
                }
            }
            _ => {
                issued_nonces += 1;
                let nonce = format!("nonce-{issued_nonces}");
                let challenge = format!(
                    "WWW-Authenticate: Digest realm=\"test\", qop=\"auth\", nonce=\"{nonce}\"\r\n"
                );
                unused_nonce = Some(nonce);
                http_response("401 Unauthorized", &challenge, "")
            }
        };

        stream.write_all(response.as_bytes()).await.unwrap();
    }
}

/// Rejects every digest login except the second, which gets 503 Service Unavailable.
async fn serve_rejecting_digest_with_one_503(listener: TcpListener, logins: Arc<AtomicUsize>) {
    loop {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = read_request(&mut stream).await;

        let is_second_login =
            has_digest_credentials(&request) && logins.fetch_add(1, Ordering::SeqCst) == 1;
        let response = if is_second_login {
            http_response("503 Service Unavailable", "", "")
        } else {
            let challenge =
                "WWW-Authenticate: Digest realm=\"test\", qop=\"auth\", nonce=\"nonce\"\r\n";
            http_response("401 Unauthorized", challenge, "")
        };

        stream.write_all(response.as_bytes()).await.unwrap();
    }
}

fn has_digest_credentials(request: &str) -> bool {
    request
        .to_ascii_lowercase()
        .contains("\r\nauthorization: digest ")
}

async fn read_request(stream: &mut TcpStream) -> String {
    let mut request = Vec::new();
    let mut buffer = [0; 4096];

    loop {
        let read = stream.read(&mut buffer).await.unwrap();
        assert_ne!(read, 0, "Connection closed before the request was complete");
        request.extend_from_slice(&buffer[..read]);

        let text = String::from_utf8_lossy(&request);
        let Some(headers_end) = text.find("\r\n\r\n") else {
            continue;
        };
        let content_length = text[..headers_end]
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .map_or(0, |(_, value)| value.trim().parse().unwrap());

        if request.len() >= headers_end + 4 + content_length {
            return text.into_owned();
        }
    }
}

fn http_response(status: &str, headers: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[cfg(any(feature = "tls", feature = "rustls"))]
mod tls {
    use super::*;
    use tokio_native_tls::{native_tls, TlsAcceptor};

    struct Server {
        uri: Url,
        certificate_pem: String,
    }

    /// Serves HTTPS on localhost with a fresh self-signed certificate for `names`.
    async fn serve_https(names: &[&str]) -> Server {
        let names = names
            .iter()
            .map(|name| name.to_string())
            .collect::<Vec<_>>();
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(names).unwrap();
        let certificate_pem = cert.pem();
        let identity = native_tls::Identity::from_pkcs8(
            certificate_pem.as_bytes(),
            key_pair.serialize_pem().as_bytes(),
        )
        .unwrap();
        let acceptor = TlsAcceptor::from(native_tls::TlsAcceptor::new(identity).unwrap());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    // A client that rejects the certificate closes the handshake.
                    let Ok(mut stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let mut request = Vec::new();
                    let mut buffer = [0; 4096];
                    while !String::from_utf8_lossy(&request).contains("</s:Envelope>") {
                        let read = stream.read(&mut buffer).await.unwrap();
                        if read == 0 {
                            return;
                        }
                        request.extend_from_slice(&buffer[..read]);
                    }
                    let envelope = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><Good/></s:Body></s:Envelope>"#;
                    let response = http_response("200 OK", "", envelope);
                    stream.write_all(response.as_bytes()).await.unwrap();
                    stream.shutdown().await.ok();
                });
            }
        });

        Server {
            uri: format!("https://localhost:{port}/onvif/device_service")
                .parse()
                .unwrap(),
            certificate_pem,
        }
    }

    fn certificate(server: &Server) -> reqwest::Certificate {
        reqwest::Certificate::from_pem(server.certificate_pem.as_bytes()).unwrap()
    }

    #[tokio::test]
    async fn rejects_an_untrusted_certificate_by_default() {
        let server = serve_https(&["localhost"]).await;
        let client = ClientBuilder::new(&server.uri).build();

        let error = client.request("<Good/>").await.unwrap_err();
        assert!(
            matches!(error, transport::Error::Connection(_)),
            "{:?}",
            error
        );
    }

    #[tokio::test]
    async fn accepts_a_pinned_certificate() {
        let server = serve_https(&["localhost"]).await;
        let client = ClientBuilder::new(&server.uri)
            .add_root_certificate(certificate(&server))
            .build();

        client.request("<Good/>").await.unwrap();
    }

    #[tokio::test]
    async fn pinned_certificate_for_another_name_needs_hostname_opt_in() {
        let server = serve_https(&["camera.example"]).await;

        let strict = ClientBuilder::new(&server.uri)
            .add_root_certificate(certificate(&server))
            .build();
        strict.request("<Good/>").await.unwrap_err();

        let relaxed = ClientBuilder::new(&server.uri)
            .add_root_certificate(certificate(&server))
            .danger_accept_invalid_hostnames(true)
            .build();
        relaxed.request("<Good/>").await.unwrap();
    }

    #[tokio::test]
    async fn accepts_any_certificate_only_when_asked() {
        let server = serve_https(&["localhost"]).await;
        let client = ClientBuilder::new(&server.uri)
            .danger_accept_invalid_certs(true)
            .build();

        client.request("<Good/>").await.unwrap();
    }
}

#[tokio::test]
async fn digest_after_redirect_signs_the_new_path() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = device_uri(&listener);
    tokio::spawn(serve_redirect_then_digest(listener));

    let client = ClientBuilder::new(&uri)
        .credentials(Some(credentials()))
        .auth_type(AuthType::Digest)
        .build();

    let result = client.request("<Good/>").await;
    assert!(result.is_ok(), "{:?}", result);
}

#[tokio::test]
async fn redirect_limit_is_configurable() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = device_uri(&listener);
    tokio::spawn(serve_redirect_chain(listener));

    // /onvif/device_service -> /hop1 -> /hop2 -> success
    let default = ClientBuilder::new(&uri).build();
    let error = default.request("<Good/>").await.unwrap_err();
    assert!(
        matches!(error, transport::Error::Redirection(_)),
        "{:?}",
        error
    );

    let two_hops = ClientBuilder::new(&uri).max_redirections(2).build();
    two_hops.request("<Good/>").await.unwrap();
}

#[tokio::test]
async fn redirect_to_another_host_is_refused() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = device_uri(&listener);
    let response = http_response(
        "307 Temporary Redirect",
        "Location: http://attacker.example/onvif/device_service\r\n",
        "",
    );
    tokio::spawn(serve_fixed_response(listener, response));

    let client = ClientBuilder::new(&uri)
        .credentials(Some(credentials()))
        .build();

    let error = client.request("<Good/>").await.unwrap_err();
    assert!(
        error.to_string().contains("Refusing to send credentials"),
        "{}",
        error
    );
}

#[tokio::test]
async fn redirect_without_location_is_an_error_not_a_panic() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = device_uri(&listener);
    tokio::spawn(serve_fixed_response(
        listener,
        http_response("302 Found", "", ""),
    ));

    let client = ClientBuilder::new(&uri).build();

    let error = client.request("<Good/>").await.unwrap_err();
    assert!(
        matches!(error, transport::Error::Redirection(_)),
        "{:?}",
        error
    );
}

#[test]
fn safe_redirects() {
    let url = |s: &str| s.parse::<Url>().unwrap();
    let from = url("http://10.0.0.5/onvif/device_service");

    assert!(is_safe_redirect(&from, &url("http://10.0.0.5/other")));
    assert!(is_safe_redirect(&from, &url("https://10.0.0.5:8443/x")));
    assert!(!is_safe_redirect(&from, &url("http://10.0.0.6/x")));
    assert!(!is_safe_redirect(&from, &url("ftp://10.0.0.5/x")));
    assert!(!is_safe_redirect(
        &url("https://10.0.0.5/x"),
        &url("http://10.0.0.5/x")
    ));
}

fn request_path(request: &str) -> &str {
    request.split_whitespace().nth(1).unwrap_or_default()
}

fn good_envelope() -> &'static str {
    r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><Good/></s:Body></s:Envelope>"#
}

/// Redirects the device service to `/moved` with a relative Location, where digest auth is
/// required and the answer must sign `/moved`.
async fn serve_redirect_then_digest(listener: TcpListener) {
    loop {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = read_request(&mut stream).await;

        let response = if request_path(&request) != "/moved" {
            http_response("307 Temporary Redirect", "Location: /moved\r\n", "")
        } else if !has_digest_credentials(&request) {
            let challenge =
                "WWW-Authenticate: Digest realm=\"test\", qop=\"auth\", nonce=\"nonce\"\r\n";
            http_response("401 Unauthorized", challenge, "")
        } else if request.contains("uri=\"/moved\"") {
            http_response("200 OK", "", good_envelope())
        } else {
            http_response("400 Bad Request", "", "")
        };

        stream.write_all(response.as_bytes()).await.unwrap();
    }
}

async fn serve_redirect_chain(listener: TcpListener) {
    loop {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = read_request(&mut stream).await;

        let response = match request_path(&request) {
            "/hop2" => http_response("200 OK", "", good_envelope()),
            "/hop1" => http_response("307 Temporary Redirect", "Location: /hop2\r\n", ""),
            _ => http_response("307 Temporary Redirect", "Location: /hop1\r\n", ""),
        };

        stream.write_all(response.as_bytes()).await.unwrap();
    }
}

#[tokio::test]
async fn oversized_response_is_rejected() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = device_uri(&listener);
    let padding = "x".repeat(4096);
    let envelope = format!(
        r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><Good>{padding}</Good></s:Body></s:Envelope>"#
    );
    tokio::spawn(serve_fixed_response(
        listener,
        http_response("200 OK", "", &envelope),
    ));

    let small = ClientBuilder::new(&uri).max_response_bytes(1024).build();
    let error = small.request("<Good/>").await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "Protocol error: Response body is larger than 1024 bytes"
    );

    let default = ClientBuilder::new(&uri).build();
    default.request("<Good/>").await.unwrap();
}

#[tokio::test]
async fn oversized_chunked_response_is_rejected() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = device_uri(&listener);

    // No Content-Length, so the limit has to apply while reading.
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_request(&mut stream).await;
            let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            if stream.write_all(head.as_bytes()).await.is_err() {
                continue;
            }
            let chunk = format!("400\r\n{}\r\n", "x".repeat(0x400));
            for _ in 0..8 {
                if stream.write_all(chunk.as_bytes()).await.is_err() {
                    break;
                }
            }
            stream.write_all(b"0\r\n\r\n").await.ok();
        }
    });

    let client = ClientBuilder::new(&uri).max_response_bytes(2048).build();
    let error = client.request("<Good/>").await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "Protocol error: Response body is larger than 2048 bytes"
    );
}

#[tokio::test]
async fn clones_take_turns_but_clients_with_own_auth_state_run_in_parallel() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = device_uri(&listener);
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));
    tokio::spawn(serve_slowly(
        listener,
        in_flight.clone(),
        max_in_flight.clone(),
    ));

    let client = ClientBuilder::new(&uri).build();

    let clone = client.clone();
    let (a, b) = tokio::join!(client.request("<Good/>"), clone.request("<Good/>"));
    a.unwrap();
    b.unwrap();
    assert_eq!(max_in_flight.swap(0, Ordering::SeqCst), 1);

    let own = client.with_own_auth_state();
    let (a, b) = tokio::join!(client.request("<Good/>"), own.request("<Good/>"));
    a.unwrap();
    b.unwrap();
    assert_eq!(max_in_flight.load(Ordering::SeqCst), 2);
}

/// Answers each request after 200 ms, recording how many were in flight at once.
async fn serve_slowly(
    listener: TcpListener,
    in_flight: Arc<AtomicUsize>,
    max_in_flight: Arc<AtomicUsize>,
) {
    loop {
        let (mut stream, _) = listener.accept().await.unwrap();
        let in_flight = in_flight.clone();
        let max_in_flight = max_in_flight.clone();
        tokio::spawn(async move {
            read_request(&mut stream).await;
            let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            max_in_flight.fetch_max(now, Ordering::SeqCst);
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            in_flight.fetch_sub(1, Ordering::SeqCst);
            let response = http_response("200 OK", "", good_envelope());
            stream.write_all(response.as_bytes()).await.unwrap();
        });
    }
}

#[tokio::test]
async fn unsubscribe_sends_a_ws_notification_unsubscribe() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = device_uri(&listener);
    let (request_sender, mut request_receiver) = tokio::sync::mpsc::channel(1);
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        request_sender
            .send(read_request(&mut stream).await)
            .await
            .unwrap();
        let envelope = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsnt="http://docs.oasis-open.org/wsn/b-2"><s:Body><wsnt:UnsubscribeResponse/></s:Body></s:Envelope>"#;
        let response = http_response("200 OK", "", envelope);
        stream.write_all(response.as_bytes()).await.unwrap();
    });

    let client = ClientBuilder::new(&uri).build();

    schema::event::unsubscribe(&client, &Default::default())
        .await
        .unwrap();

    let request = request_receiver.recv().await.unwrap();
    assert!(request.contains("Unsubscribe"), "{}", request);
    assert!(
        request.contains("http://docs.oasis-open.org/wsn/b-2"),
        "{}",
        request
    );
}

#[cfg(feature = "rustls")]
mod post_quantum {
    use super::*;
    use tokio_rustls::rustls::{
        self,
        crypto::aws_lc_rs::{self, kx_group},
        pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
        NamedGroup,
    };
    use tokio_rustls::TlsAcceptor;

    /// A rustls HTTPS server that supports both X25519 and X25519MLKEM768 and reports the group
    /// each handshake negotiated. It takes the group the client sent a key share for, so the
    /// result shows which group the client put first.
    async fn serve(
        groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    ) -> (Url, String, tokio::sync::mpsc::Receiver<NamedGroup>) {
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let certificate_pem = cert.pem();
        let provider = rustls::crypto::CryptoProvider {
            kx_groups: groups,
            ..aws_lc_rs::default_provider()
        };
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(certificate_pem.as_bytes()).unwrap()],
                PrivateKeyDer::from_pem_slice(key_pair.serialize_pem().as_bytes()).unwrap(),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::mpsc::channel(4);

        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                let tx = tx.clone();
                tokio::spawn(async move {
                    let Ok(mut stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    if let Some(group) = stream.get_ref().1.negotiated_key_exchange_group() {
                        tx.send(group.name()).await.ok();
                    }
                    let mut request = Vec::new();
                    let mut buffer = [0; 4096];
                    while !String::from_utf8_lossy(&request).contains("</s:Envelope>") {
                        let read = stream.read(&mut buffer).await.unwrap();
                        if read == 0 {
                            return;
                        }
                        request.extend_from_slice(&buffer[..read]);
                    }
                    let envelope = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><Good/></s:Body></s:Envelope>"#;
                    let response = http_response("200 OK", "", envelope);
                    stream.write_all(response.as_bytes()).await.unwrap();
                    stream.shutdown().await.ok();
                });
            }
        });

        let uri = format!("https://localhost:{port}/onvif/device_service")
            .parse()
            .unwrap();
        (uri, certificate_pem, rx)
    }

    async fn negotiated(groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>) -> NamedGroup {
        let (uri, pem, mut groups_seen) = serve(groups).await;
        let client = ClientBuilder::new(&uri)
            .add_root_certificate(reqwest::Certificate::from_pem(pem.as_bytes()).unwrap())
            .build();
        client.request("<Good/>").await.unwrap();
        groups_seen.recv().await.unwrap()
    }

    #[tokio::test]
    async fn prefers_the_hybrid_post_quantum_key_exchange() {
        // Server lists X25519 first; the client still gets X25519MLKEM768 because that is the
        // key share it leads with.
        let group = negotiated(vec![kx_group::X25519, kx_group::X25519MLKEM768]).await;
        assert_eq!(group, NamedGroup::X25519MLKEM768);
    }

    #[tokio::test]
    async fn falls_back_to_x25519_for_classical_only_servers() {
        let group = negotiated(vec![kx_group::X25519]).await;
        assert_eq!(group, NamedGroup::X25519);
    }
}

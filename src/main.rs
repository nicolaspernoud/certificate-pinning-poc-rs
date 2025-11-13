use anyhow::Result;
use axum::{Router, routing::post};
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use rcgen::generate_simple_self_signed;
use sha2::{Digest, Sha256};
use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::ClientConfig;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{
    CertificateError, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::ring::default_provider,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use x509_parser::nom::AsBytes;
use x509_parser::prelude::{FromDer, X509Certificate};

async fn echo(body: String) -> String {
    body
}

fn generate_cert_and_key() {
    let subject_alt_names = vec!["localhost".to_string(), "127.0.0.1".to_string()];

    let cert = generate_simple_self_signed(subject_alt_names).unwrap();

    let cert_pem = cert.cert.pem();
    let key_pem = cert.signing_key.serialize_pem();

    fs::create_dir_all("certs").unwrap();
    fs::write("certs/cert.pem", &cert_pem).unwrap();
    fs::write("certs/key.pem", &key_pem).unwrap();

    let x509_cert = X509Certificate::from_der(cert.cert.der().as_bytes()).expect("certificate");
    let spki_der = x509_cert.1.public_key().raw;
    let mut hasher = Sha256::new();
    hasher.update(&spki_der);
    let spki_hash = hasher.finalize();
    let spki_hash_hex = hex::encode(&spki_hash[..]);

    fs::write("certs/spki_hash.txt", &spki_hash_hex).unwrap();
    fs::write("certs/dummy_spki_hash.txt", "dummy_hash").unwrap();
}

async fn run_server() {
    let app = Router::new().route("/echo", post(echo));

    let addr = SocketAddr::from(([127, 0, 0, 1], 3000));
    println!("listening on {}", addr);

    let certs: Vec<CertificateDer> =
        rustls_pemfile::certs(&mut &*fs::read("certs/cert.pem").unwrap())
            .collect::<Result<_, _>>()
            .unwrap();
    let key = rustls_pemfile::private_key(&mut &*fs::read("certs/key.pem").unwrap())
        .unwrap()
        .unwrap();

    let config = tokio_rustls::rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();

    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind(addr).await.unwrap();

    loop {
        let (stream, _peer_addr) = listener.accept().await.unwrap();
        let acceptor = acceptor.clone();
        let app = app.clone();

        tokio::spawn(async move {
            let stream = acceptor.accept(stream).await.unwrap();
            let io = TokioIo::new(stream);
            let service = TowerToHyperService::new(app);

            if let Err(err) = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, service)
                .await
            {
                println!("Error serving connection: {:?}", err);
            }
        });
    }
}
#[derive(Debug)]
struct PinnedCertVerifier {
    expected_spki_hash: Vec<u8>,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let cert = x509_parser::parse_x509_certificate(end_entity.as_ref())
            .map_err(|_| RustlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        let spki_der = cert.1.public_key().raw;
        let mut hasher = Sha256::new();
        hasher.update(&spki_der);
        let spki_hash = hasher.finalize();

        if spki_hash[..] == self.expected_spki_hash {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(RustlsError::InvalidCertificate(
                CertificateError::BadEncoding,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
            SignatureScheme::ED448,
        ]
    }
}
async fn run_client(spki_hash_path: &str) -> Result<()> {
    let spki_hash_base64 = fs::read_to_string(spki_hash_path)?;
    let expected_spki_hash = hex::decode(spki_hash_base64.trim())?;

    let verifier = Arc::new(PinnedCertVerifier { expected_spki_hash });

    let mut root_store = RootCertStore::empty();
    let certs =
        rustls_pemfile::certs(&mut &*fs::read("certs/cert.pem")?).collect::<Result<Vec<_>, _>>()?;
    root_store.add_parsable_certificates(certs);

    let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS12])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    let connector = TlsConnector::from(Arc::new(config));
    let server_name = "localhost".try_into()?;

    let stream = TcpStream::connect("127.0.0.1:3000").await?;
    let stream = connector.connect(server_name, stream).await?;
    let io = TokioIo::new(stream);

    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            println!("Connection error: {}", e);
        }
    });

    let req = Request::builder()
        .uri("https://localhost:3000/echo")
        .method("POST")
        .body(Full::new(Bytes::from("hello")))?;

    let res = sender.send_request(req).await?;
    let body = res.into_body().collect().await?.to_bytes();

    println!("Response: {}", String::from_utf8_lossy(&body));
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("Failed to install rustls crypto provider");

    generate_cert_and_key();

    tokio::spawn(run_server());

    // Give the server a moment to start up
    tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;

    println!("\n--- Running client with dummy SPKI hash (should fail) ---");
    if let Err(e) = run_client("certs/dummy_spki_hash.txt").await {
        println!("Client error: {:?}", e);
    }

    println!("\n--- Running client with correct SPKI hash (should succeed) ---");
    if let Err(e) = run_client("certs/spki_hash.txt").await {
        println!("Client error: {:?}", e);
    }

    Ok(())
}

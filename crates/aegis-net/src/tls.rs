#![allow(deprecated)]
//! Mutual TLS 1.3 transport security bound to Ed25519 `NodeId` over QUIC.

use aegis_types::{AegisError, AegisResult, NodeId, SecretKeyProfile};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

/// ALPN protocol identifier for AegisTransit P2P QUIC streams.
pub const AEGIS_ALPN: &[u8] = b"aegis-transit/1";

/// Generic SNI used when dialing an endpoint by `SocketAddr` without prior `NodeId` pinning.
pub const AEGIS_DISCOVERY_SNI: &str = "aegis.p2p";

/// Standard RFC 8410 PKCS#8 v1 DER prefix for a 32-byte Ed25519 private seed (16 bytes).
const ED25519_PKCS8_V1_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// Standard RFC 8410 SubjectPublicKeyInfo DER prefix for a 32-byte Ed25519 public key (12 bytes).
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// OID 1.3.101.112 (id-Ed25519).
const OID_ED25519: [u8; 3] = [0x2b, 0x65, 0x70];

/// OID 2.5.29.17 (id-ce-subjectAltName).
const OID_SUBJECT_ALT_NAME: [u8; 3] = [0x55, 0x1d, 0x11];

/// Verified Ed25519 identity extracted from a peer's X.509 certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPeerCertIdentity {
    pub node_id: NodeId,
    pub ed25519_pub: [u8; 32],
    pub san_dns_names: Vec<String>,
}

/// Ensures the `rustls` ring crypto provider is installed as process default safely.
pub fn ensure_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Formats the canonical SAN DNS name bound to a `NodeId`.
pub fn node_san_dns_name(node_id: &NodeId) -> String {
    format!("node-{}.aegis.p2p", node_id.to_hex())
}

/// Formats the canonical SAN DNS name carrying the raw 32-byte Ed25519 public key hex.
pub fn pubkey_san_dns_name(ed25519_pub: &[u8; 32]) -> String {
    format!("ed25519-{}.aegis.p2p", hex::encode(ed25519_pub))
}

/// Computes `NodeId = BLAKE3("AEGIS_NODE_ID_V1" || ed25519_pub)`.
pub fn derive_node_id_from_ed25519(ed25519_pub: &[u8; 32]) -> NodeId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"AEGIS_NODE_ID_V1");
    hasher.update(ed25519_pub);
    NodeId(*hasher.finalize().as_bytes())
}

/// Builds a 48-byte RFC 8410 PKCS#8 v1 DER key from a 32-byte Ed25519 seed.
fn build_ed25519_pkcs8_der(seed: &[u8; 32]) -> Zeroizing<Vec<u8>> {
    let mut pkcs8 = Zeroizing::new(Vec::with_capacity(48));
    pkcs8.extend_from_slice(&ED25519_PKCS8_V1_PREFIX);
    pkcs8.extend_from_slice(seed);
    pkcs8
}

/// Generates a self-signed X.509 certificate signed directly by the node's `Ed25519` key.
pub fn generate_node_cert_and_key(
    profile: &SecretKeyProfile,
) -> AegisResult<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&profile.ed25519_seed);
    let derived_pub = signing_key.verifying_key().to_bytes();
    if derived_pub != profile.public_bundle.ed25519_pub {
        return Err(AegisError::Crypto(
            "SecretKeyProfile ed25519_seed does not match public_bundle.ed25519_pub".into(),
        ));
    }

    let node_id = profile.public_bundle.node_id();
    let node_dns = node_san_dns_name(&node_id);
    let pub_dns = pubkey_san_dns_name(&derived_pub);

    let pkcs8_bytes = build_ed25519_pkcs8_der(&profile.ed25519_seed);
    let key_pair = rcgen::KeyPair::try_from(pkcs8_bytes.as_slice())
        .map_err(|e| AegisError::Crypto(format!("failed to create rcgen Ed25519 KeyPair: {e}")))?;

    let mut params = rcgen::CertificateParams::new(vec![node_dns.clone(), pub_dns])
        .map_err(|e| AegisError::Crypto(format!("failed to construct CertificateParams: {e}")))?;
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, node_dns);
    params.distinguished_name = dn;

    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| AegisError::Crypto(format!("failed to self-sign X.509 cert: {e}")))?;

    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_bytes.to_vec()));
    Ok((cert_der, key_der))
}

/// Minimal ASN.1 DER TLV slice view.
struct DerTlv<'a> {
    tag: u8,
    full: &'a [u8],
    value: &'a [u8],
}

fn read_der_tlv(input: &[u8]) -> Result<(DerTlv<'_>, &[u8]), rustls::Error> {
    if input.len() < 2 {
        return Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::BadEncoding,
        ));
    }
    let tag = input[0];
    let len_byte = input[1];
    let (header_len, val_len) = if (len_byte & 0x80) == 0 {
        (2usize, len_byte as usize)
    } else {
        let num_octets = (len_byte & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        (2 + num_octets, len)
    };
    let end = header_len
        .checked_add(val_len)
        .ok_or(rustls::Error::InvalidCertificate(
            rustls::CertificateError::BadEncoding,
        ))?;
    if input.len() < end {
        return Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::BadEncoding,
        ));
    }
    Ok((
        DerTlv {
            tag,
            full: &input[..end],
            value: &input[header_len..end],
        },
        &input[end..],
    ))
}

fn parse_san_dns_names(extensions_seq_val: &[u8]) -> Result<Vec<String>, rustls::Error> {
    let mut dns_names = Vec::new();
    let mut cur = extensions_seq_val;
    while !cur.is_empty() {
        let (ext_tlv, rest) = read_der_tlv(cur)?;
        cur = rest;
        if ext_tlv.tag != 0x30 {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        let (oid_tlv, mut ext_rest) = read_der_tlv(ext_tlv.value)?;
        if oid_tlv.tag != 0x06 {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        if oid_tlv.value != OID_SUBJECT_ALT_NAME {
            continue;
        }
        // Optional critical BOOLEAN (tag 0x01)
        let (mut val_tlv, _) = read_der_tlv(ext_rest)?;
        if val_tlv.tag == 0x01 {
            let (_, after_bool) = read_der_tlv(ext_rest)?;
            ext_rest = after_bool;
            let (next_tlv, _) = read_der_tlv(ext_rest)?;
            val_tlv = next_tlv;
        }
        if val_tlv.tag != 0x04 {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        let (gen_names_tlv, _) = read_der_tlv(val_tlv.value)?;
        if gen_names_tlv.tag != 0x30 {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        let mut gn_cur = gen_names_tlv.value;
        while !gn_cur.is_empty() {
            let (gn_tlv, gn_rest) = read_der_tlv(gn_cur)?;
            gn_cur = gn_rest;
            // [2] IMPLICIT IA5String => dNSName (0x82)
            if gn_tlv.tag == 0x82 {
                let s = std::str::from_utf8(gn_tlv.value).map_err(|_| {
                    rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
                })?;
                dns_names.push(s.to_string());
            }
        }
    }
    Ok(dns_names)
}

/// Parses, verifies self-signature, and extracts the Ed25519 identity + SAN binding from an X.509 cert.
pub fn verify_and_extract_cert_identity(
    cert: &CertificateDer<'_>,
) -> Result<VerifiedPeerCertIdentity, rustls::Error> {
    let (cert_seq, trailing) = read_der_tlv(cert.as_ref())?;
    if cert_seq.tag != 0x30 || !trailing.is_empty() {
        return Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::BadEncoding,
        ));
    }

    let (tbs_tlv, after_tbs) = read_der_tlv(cert_seq.value)?;
    if tbs_tlv.tag != 0x30 {
        return Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::BadEncoding,
        ));
    }
    let (sig_alg_tlv, after_alg) = read_der_tlv(after_tbs)?;
    if sig_alg_tlv.tag != 0x30 {
        return Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::BadEncoding,
        ));
    }
    let (alg_oid_tlv, _) = read_der_tlv(sig_alg_tlv.value)?;
    if alg_oid_tlv.tag != 0x06 || alg_oid_tlv.value != OID_ED25519 {
        return Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnhandledCriticalExtension,
        ));
    }

    let (sig_val_tlv, after_sig) = read_der_tlv(after_alg)?;
    if sig_val_tlv.tag != 0x03 || !after_sig.is_empty() || sig_val_tlv.value.len() != 65 {
        return Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::BadSignature,
        ));
    }
    if sig_val_tlv.value[0] != 0 {
        return Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::BadSignature,
        ));
    }
    let mut cert_sig_bytes = [0u8; 64];
    cert_sig_bytes.copy_from_slice(&sig_val_tlv.value[1..65]);

    // Walk TBSCertificate fields: [0] version?, serial, sigAlg, issuer, validity, subject, SPKI, extensions...
    let mut cur = tbs_tlv.value;
    let (first, rest) = read_der_tlv(cur)?;
    cur = if first.tag == 0xa0 { rest } else { cur };

    // Skip serial(0x02), sigAlg(0x30), issuer(0x30), validity(0x30), subject(0x30)
    for expected_tag in [0x02u8, 0x30, 0x30, 0x30, 0x30] {
        let (field, next) = read_der_tlv(cur)?;
        if field.tag != expected_tag {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        cur = next;
    }

    let (spki_tlv, mut opt_cur) = read_der_tlv(cur)?;
    if spki_tlv.tag != 0x30
        || spki_tlv.full.len() != 44
        || spki_tlv.full[..12] != ED25519_SPKI_PREFIX
    {
        return Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::BadEncoding,
        ));
    }
    let mut ed25519_pub = [0u8; 32];
    ed25519_pub.copy_from_slice(&spki_tlv.full[12..44]);

    // Verify certificate self-signature over tbsCertificate using the extracted Ed25519 SPKI.
    let verifying_key = VerifyingKey::from_bytes(&ed25519_pub)
        .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
    let sig = Signature::from_bytes(&cert_sig_bytes);
    verifying_key
        .verify(tbs_tlv.full, &sig)
        .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature))?;

    let mut san_dns_names = Vec::new();
    while !opt_cur.is_empty() {
        let (opt_tlv, next) = read_der_tlv(opt_cur)?;
        opt_cur = next;
        // [3] EXPLICIT Extensions
        if opt_tlv.tag == 0xa3 {
            let (exts_seq, _) = read_der_tlv(opt_tlv.value)?;
            if exts_seq.tag != 0x30 {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::BadEncoding,
                ));
            }
            san_dns_names.extend(parse_san_dns_names(exts_seq.value)?);
        }
    }

    let node_id = derive_node_id_from_ed25519(&ed25519_pub);
    let expected_node_san = node_san_dns_name(&node_id);
    if !san_dns_names.iter().any(|s| s == &expected_node_san) {
        return Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::NotValidForName,
        ));
    }
    let expected_pub_san = pubkey_san_dns_name(&ed25519_pub);
    if san_dns_names.iter().any(|s| s.starts_with("ed25519-"))
        && !san_dns_names.iter().any(|s| s == &expected_pub_san)
    {
        return Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::NotValidForName,
        ));
    }

    Ok(VerifiedPeerCertIdentity {
        node_id,
        ed25519_pub,
        san_dns_names,
    })
}

/// Mutual TLS 1.3 peer certificate verifier bound to Ed25519 `NodeId` identity.
#[derive(Debug)]
pub struct P2pEd25519CertVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
    expected_peer_node_id: Option<NodeId>,
}

impl P2pEd25519CertVerifier {
    pub fn new(expected_peer_node_id: Option<NodeId>) -> Self {
        ensure_crypto_provider();
        Self {
            provider: Arc::new(rustls::crypto::ring::default_provider()),
            expected_peer_node_id,
        }
    }

    fn check_expected_node(
        &self,
        identity: &VerifiedPeerCertIdentity,
    ) -> Result<(), rustls::Error> {
        if let Some(expected) = self.expected_peer_node_id {
            if identity.node_id != expected {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::NotValidForName,
                ));
            }
        }
        Ok(())
    }
}

impl ServerCertVerifier for P2pEd25519CertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let identity = verify_and_extract_cert_identity(end_entity)?;
        self.check_expected_node(&identity)?;

        match server_name {
            ServerName::DnsName(dns) => {
                let s = dns.as_ref();
                if s != AEGIS_DISCOVERY_SNI {
                    let expected_san = node_san_dns_name(&identity.node_id);
                    if s != expected_san {
                        return Err(rustls::Error::InvalidCertificate(
                            rustls::CertificateError::NotValidForName,
                        ));
                    }
                }
            }
            _ => {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::NotValidForName,
                ));
            }
        }

        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadSignature,
            ));
        }
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

impl ClientCertVerifier for P2pEd25519CertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let identity = verify_and_extract_cert_identity(end_entity)?;
        self.check_expected_node(&identity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadSignature,
            ));
        }
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

/// Builds standard QUIC transport config with keep-alives and idle timeout.
pub fn build_quic_transport_config() -> Arc<quinn::TransportConfig> {
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(5)));
    if let Ok(idle) = quinn::IdleTimeout::try_from(Duration::from_secs(30)) {
        transport.max_idle_timeout(Some(idle));
    }
    Arc::new(transport)
}

/// Builds a mutual-TLS 1.3 `quinn::ServerConfig` bound to the node's Ed25519 identity.
pub fn build_quinn_server_config(profile: &SecretKeyProfile) -> AegisResult<quinn::ServerConfig> {
    ensure_crypto_provider();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let (cert_der, key_der) = generate_node_cert_and_key(profile)?;
    let verifier = Arc::new(P2pEd25519CertVerifier::new(None));

    let mut tls_server = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| AegisError::Crypto(format!("TLS 1.3 server config error: {e}")))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| AegisError::Crypto(format!("server cert/key setup error: {e}")))?;

    tls_server.alpn_protocols = vec![AEGIS_ALPN.to_vec()];

    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls_server)
        .map_err(|e| AegisError::Network(format!("QuicServerConfig error: {e}")))?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    server_config.transport_config(build_quic_transport_config());
    Ok(server_config)
}

/// Builds a mutual-TLS 1.3 `quinn::ClientConfig` bound to the node's Ed25519 identity.
pub fn build_quinn_client_config(
    profile: &SecretKeyProfile,
    expected_peer_node_id: Option<NodeId>,
) -> AegisResult<quinn::ClientConfig> {
    ensure_crypto_provider();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let (cert_der, key_der) = generate_node_cert_and_key(profile)?;
    let verifier = Arc::new(P2pEd25519CertVerifier::new(expected_peer_node_id));

    let mut tls_client = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| AegisError::Crypto(format!("TLS 1.3 client config error: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![cert_der], key_der)
        .map_err(|e| AegisError::Crypto(format!("client cert/key setup error: {e}")))?;

    tls_client.alpn_protocols = vec![AEGIS_ALPN.to_vec()];

    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_client)
        .map_err(|e| AegisError::Network(format!("QuicClientConfig error: {e}")))?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(quic_crypto));
    client_config.transport_config(build_quic_transport_config());
    Ok(client_config)
}

/// Extracts and verifies the authenticated `NodeId` and Ed25519 pubkey from an established QUIC connection.
pub fn extract_peer_identity(conn: &quinn::Connection) -> AegisResult<VerifiedPeerCertIdentity> {
    let any_identity = conn
        .peer_identity()
        .ok_or_else(|| AegisError::Network("QUIC connection missing peer TLS identity".into()))?;
    let certs = any_identity
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| AegisError::Network("unexpected peer_identity type from quinn".into()))?;
    let leaf = certs
        .first()
        .ok_or_else(|| AegisError::Network("peer sent empty certificate chain".into()))?;
    verify_and_extract_cert_identity(leaf).map_err(|e| {
        AegisError::Crypto(format!(
            "peer certificate identity verification failed: {e}"
        ))
    })
}

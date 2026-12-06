//! TLS certificate reading. The handshake uses a verifier that accepts any certificate.
//!
//! Why accepting everything is correct here: we *read* the certificate, we do not *trust* it.
//! Nothing secret is ever sent over these connections (only a plain `GET /` with no cookies or
//! credentials), so a man-in-the-middle could learn nothing and gain nothing. Rejecting invalid
//! certificates would hide exactly the self-signed/expired/weak certificates we want to report.
//! For the same reason the handshake signature is not checked: it would make the handshake fail on
//! the weak (e.g. RSA-1024) keys we are trying to observe.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, OnceLock};

use chrono::{DateTime, Utc};
use nc_model::TlsCertInfo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use x509_parser::extensions::GeneralName;
use x509_parser::public_key::PublicKey;
use x509_parser::x509::{SubjectPublicKeyInfo, X509Name};

#[derive(Debug)]
struct AcceptAnyCert {
    schemes: Vec<SignatureScheme>,
}

impl ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

/// Shared client config: aws-lc-rs provider, TLS 1.2 + 1.3, accept-any verifier, no client auth.
pub fn client_config() -> Result<Arc<ClientConfig>, String> {
    static CONFIG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let mut schemes = provider.signature_verification_algorithms.supported_schemes();
            for s in [SignatureScheme::RSA_PKCS1_SHA1, SignatureScheme::ECDSA_SHA1_Legacy] {
                if !schemes.contains(&s) {
                    schemes.push(s);
                }
            }
            let cfg = ClientConfig::builder_with_provider(Arc::clone(&provider) as Arc<CryptoProvider>)
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("tls config: {e}"))?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyCert { schemes }))
                .with_no_client_auth();
            Ok(Arc::new(cfg))
        })
        .clone()
}

fn attr_short_name(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "2.5.4.3" => "CN",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.9" => "STREET",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "2.5.4.5" => "serialNumber",
        "0.9.2342.19200300.100.1.25" => "DC",
        "0.9.2342.19200300.100.1.1" => "UID",
        "1.2.840.113549.1.9.1" => "emailAddress",
        _ => return None,
    })
}

/// RFC 4514 attribute value escaping.
fn escape_rfc4514(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    let n = v.chars().count();
    for (i, c) in v.chars().enumerate() {
        let special = matches!(c, ',' | '+' | '"' | '\\' | '<' | '>' | ';') || (i == 0 && (c == '#' || c == ' ')) || (i + 1 == n && c == ' ');
        if special {
            out.push('\\');
        }
        if c.is_control() {
            out.push_str(&format!("\\{:02X}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// RFC 4514 string: RDNs in reverse order, separated by ",", multi-valued RDNs joined by "+".
pub fn rfc4514(name: &X509Name<'_>) -> String {
    let rdns: Vec<String> = name
        .iter()
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(|rdn| {
            rdn.iter()
                .map(|atv| {
                    let oid = atv.attr_type().to_id_string();
                    let key = attr_short_name(&oid).map(str::to_string).unwrap_or(oid);
                    let value = match atv.as_str() {
                        Ok(s) => escape_rfc4514(s),
                        Err(_) => escape_rfc4514(&String::from_utf8_lossy(atv.attr_value().data)),
                    };
                    format!("{key}={value}")
                })
                .collect::<Vec<_>>()
                .join("+")
        })
        .collect();
    rdns.join(",")
}

/// Significant bits of a big-endian unsigned integer.
pub fn bit_length(be: &[u8]) -> usize {
    let mut s = be;
    while let [0, rest @ ..] = s {
        s = rest;
    }
    match s.first() {
        Some(b) => s.len() * 8 - b.leading_zeros() as usize,
        None => 0,
    }
}

/// "rsa-2048", "ec-p256", "ed25519", ... or `None` if unknown.
pub fn key_name(spki: &SubjectPublicKeyInfo<'_>) -> Option<String> {
    let alg = spki.algorithm.algorithm.to_id_string();
    match alg.as_str() {
        "1.3.101.112" => return Some("ed25519".into()),
        "1.3.101.113" => return Some("ed448".into()),
        _ => {}
    }
    match spki.parsed().ok()? {
        PublicKey::RSA(k) => Some(format!("rsa-{}", bit_length(k.modulus))),
        PublicKey::EC(p) => {
            // Named-curve OID content bytes from the AlgorithmIdentifier parameters.
            let curve = spki.algorithm.parameters.as_ref().map(|a| a.data);
            Some(match curve {
                Some([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]) => "ec-p256".into(),
                Some([0x2B, 0x81, 0x04, 0x00, 0x22]) => "ec-p384".into(),
                Some([0x2B, 0x81, 0x04, 0x00, 0x23]) => "ec-p521".into(),
                _ => format!("ec-{}", p.key_size()),
            })
        }
        PublicKey::DSA(y) => Some(format!("dsa-{}", bit_length(y))),
        _ => None,
    }
}

/// Readable signature algorithm name for an OID (falls back to the dotted OID).
pub fn signature_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.2" => "md2WithRSAEncryption",
        "1.2.840.113549.1.1.4" => "md5WithRSAEncryption",
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption",
        "1.2.840.113549.1.1.10" => "RSASSA-PSS",
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.10045.4.1" => "ecdsa-with-SHA1",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        "1.2.840.10040.4.3" => "dsa-with-SHA1",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        other => return other.to_string(),
    }
    .to_string()
}

/// Convert a DER leaf certificate into [`TlsCertInfo`]. No validation is performed.
///
/// `self_signed` is best effort: subject == issuer (byte-exact DER). The signature is not checked,
/// to avoid pulling in a second crypto backend for x509-parser's `verify` feature.
pub fn cert_info_from_der(der: &[u8]) -> Result<TlsCertInfo, String> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).map_err(|e| format!("x509: {e}"))?;
    let ts = |t: i64| DateTime::<Utc>::from_timestamp(t, 0).ok_or_else(|| "x509: validity out of range".to_string());
    let validity = cert.validity();
    let mut san = Vec::new();
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for gn in &ext.value.general_names {
            match gn {
                GeneralName::DNSName(d) => san.push(format!("DNS:{d}")),
                GeneralName::IPAddress(b) => match b.len() {
                    4 => san.push(format!("IP:{}", Ipv4Addr::new(b[0], b[1], b[2], b[3]))),
                    16 => {
                        let mut a = [0u8; 16];
                        a.copy_from_slice(b);
                        san.push(format!("IP:{}", Ipv6Addr::from(a)));
                    }
                    _ => {}
                },
                _ => {}
            }
        }
    }
    Ok(TlsCertInfo {
        subject: rfc4514(cert.subject()),
        issuer: rfc4514(cert.issuer()),
        not_before: ts(validity.not_before.timestamp())?,
        not_after: ts(validity.not_after.timestamp())?,
        self_signed: cert.subject().as_raw() == cert.issuer().as_raw(),
        san,
        key: key_name(cert.public_key()),
        signature_algorithm: Some(signature_name(&cert.signature_algorithm.algorithm.to_id_string())),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const RSA1024_SHA1_SELF: &[u8] = include_bytes!("testdata/rsa1024_sha1_selfsigned.der");
    const EC_P256_CA: &[u8] = include_bytes!("testdata/ec_p256_ca_signed.der");

    #[test]
    fn weak_self_signed_router_cert() {
        let i = cert_info_from_der(RSA1024_SHA1_SELF).unwrap();
        assert_eq!(i.subject, "CN=router.local,O=Test Router,C=IN");
        assert_eq!(i.issuer, i.subject);
        assert!(i.self_signed);
        assert_eq!(i.key.as_deref(), Some("rsa-1024"));
        assert_eq!(i.signature_algorithm.as_deref(), Some("sha1WithRSAEncryption"));
        assert_eq!(i.san, vec!["DNS:router.local".to_string(), "IP:192.168.1.1".to_string()]);
        assert!(i.not_after > i.not_before);
        assert_eq!((i.not_after - i.not_before).num_days(), 3650);
    }

    #[test]
    fn ca_signed_ec_cert() {
        let i = cert_info_from_der(EC_P256_CA).unwrap();
        assert_eq!(i.subject, "CN=nas.example.test");
        assert_eq!(i.issuer, "CN=Test CA");
        assert!(!i.self_signed);
        assert_eq!(i.key.as_deref(), Some("ec-p256"));
        assert_eq!(i.signature_algorithm.as_deref(), Some("ecdsa-with-SHA256"));
        assert_eq!(i.san, vec!["DNS:nas.example.test", "DNS:www.example.test", "IP:10.0.0.5"]);
        assert_eq!((i.not_after - i.not_before).num_days(), 365);
    }

    #[test]
    fn helpers() {
        assert_eq!(bit_length(&[0x00, 0x80, 0x00]), 16);
        assert_eq!(bit_length(&[0x01]), 1);
        assert_eq!(bit_length(&[0, 0]), 0);
        assert_eq!(escape_rfc4514(" a,b+c "), "\\ a\\,b\\+c\\ ");
        assert_eq!(signature_name("1.2.840.113549.1.1.4"), "md5WithRSAEncryption");
        assert_eq!(signature_name("1.2.3"), "1.2.3");
    }

    #[test]
    fn config_builds() {
        assert!(client_config().is_ok());
    }

    #[test]
    fn truncation_and_garbage_never_panic() {
        for der in [RSA1024_SHA1_SELF, EC_P256_CA] {
            for n in 0..der.len() {
                let _ = cert_info_from_der(&der[..n]);
            }
            let mut x: u64 = 0x0123_4567_89AB_CDEF;
            for _ in 0..500 {
                let mut m = der.to_vec();
                for _ in 0..4 {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    let idx = (x as usize >> 8) % m.len();
                    m[idx] = x as u8;
                }
                let _ = cert_info_from_der(&m);
            }
        }
    }
}

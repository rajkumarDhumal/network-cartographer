//! Security findings from service checks (Phase 6, agent C).
//!
//! Pure rules over `ServiceCheck` observations. Every fact used is something the service itself
//! presented (connect, greeting, landing page, certificate, SMB negotiate answer), so findings are
//! `Observed` with confidence 1.0. Nothing here was tested by logging in or exploiting anything.

use chrono::{DateTime, Duration, Utc};
use nc_model::{Epistemic, Finding, FindingCategory, ServiceCheck, Severity, TlsCertInfo};

pub const ALGORITHM: (&str, &str) = ("security-rules", "0.1.0");

/// Certificates expiring within this many days get a "cert-expiring" finding.
pub const EXPIRY_WARNING_DAYS: i64 = 30;

const ADMIN_TITLE_TOKENS: [&str; 7] = ["login", "admin", "router", "configuration", "setup", "management", "sign in"];

/// Whether the port accepted a TCP connection. Follows the `nc-observe::security` error convention:
/// errors starting with "connect:" or "skipped:" mean nothing was observed as open.
fn is_open(c: &ServiceCheck) -> bool {
    !c.error.as_deref().is_some_and(|e| e.starts_with("connect:") || e.starts_with("skipped:"))
}

fn opened_line(c: &ServiceCheck) -> String {
    format!("TCP port {} on {} accepted a connection at {}.", c.port, c.ip, c.at.format("%Y-%m-%d %H:%M:%S UTC"))
}

fn banner_line(c: &ServiceCheck) -> Option<String> {
    c.banner.as_ref().map(|b| format!("The service greeted with: \"{b}\"."))
}

#[allow(clippy::too_many_arguments)]
fn observed(
    key: String,
    cat: FindingCategory,
    sev: Severity,
    title: String,
    subject: String,
    evidence: Vec<String>,
    remediation: &str,
    at: DateTime<Utc>,
) -> Finding {
    Finding::new(key, cat, sev, title, subject, Epistemic::Observed, 1.0, evidence, remediation, at)
}

fn exposed(c: &ServiceCheck, sev: Severity, title: &str, extra: Vec<String>, remediation: &str, at: DateTime<Utc>) -> Finding {
    let mut evidence = vec![opened_line(c)];
    evidence.extend(banner_line(c));
    evidence.extend(extra);
    observed(
        format!("exposed-service:{}:{}:{}", c.service, c.ip, c.port),
        FindingCategory::ExposedService,
        sev,
        format!("{title} on {}:{}", c.ip, c.port),
        format!("{}:{}", c.ip, c.port),
        evidence,
        remediation,
        at,
    )
}

fn admin_hint(c: &ServiceCheck) -> Option<String> {
    if c.http_auth_required == Some(true) {
        return Some(match c.http_status {
            Some(s @ (401 | 403)) => format!("The landing page answered HTTP {s}, asking for credentials."),
            _ => "The landing page contains a password field (a login form).".to_string(),
        });
    }
    if let Some(title) = c.http_title.as_deref() {
        let lower = title.to_lowercase();
        if let Some(t) = ADMIN_TITLE_TOKENS.iter().find(|t| lower.contains(*t)) {
            return Some(format!("The page title \"{title}\" contains \"{t}\", which suggests an administration or login page."));
        }
    }
    // A redirect (not followed) whose target names a login/admin page, e.g. "/admin/login.asp".
    let target = c.banner.as_deref()?.strip_prefix("redirect: ")?;
    let lower = target.to_lowercase();
    if lower.starts_with("https://") {
        return None; // redirects to HTTPS: the login itself is encrypted
    }
    ["login", "admin", "setup", "signin"].iter().find(|t| lower.contains(*t)).map(|t| {
        format!("The landing page redirects to \"{target}\" (contains \"{t}\"), which suggests a login or administration page served over HTTP.")
    })
}

fn cert_findings(c: &ServiceCheck, t: &TlsCertInfo, at: DateTime<Utc>, out: &mut Vec<Finding>) {
    let subject = format!("{}:{}", c.ip, c.port);
    let who = format!("The certificate presented on {subject} has subject \"{}\" and issuer \"{}\".", t.subject, t.issuer);
    let mk = |kind: &str, sev: Severity, title: String, line: String, remediation: &str| {
        observed(
            format!("{kind}:{}:{}", c.ip, c.port),
            FindingCategory::Certificate,
            sev,
            title,
            subject.clone(),
            vec![who.clone(), line],
            remediation,
            at,
        )
    };
    let renew = "Renew or replace the certificate (most devices can generate a new one in their admin settings, or install one from your own certificate authority), then restart the service.";
    if t.not_after < at {
        out.push(mk(
            "cert-expired",
            Severity::Medium,
            format!("Expired TLS certificate on {subject}"),
            format!("It expired on {} ({} days ago).", t.not_after.format("%Y-%m-%d"), (at - t.not_after).num_days()),
            renew,
        ));
    } else if t.not_after - at <= Duration::days(EXPIRY_WARNING_DAYS) {
        out.push(mk(
            "cert-expiring",
            Severity::Low,
            format!("TLS certificate on {subject} expires soon"),
            format!("It expires on {} (in {} days).", t.not_after.format("%Y-%m-%d"), (t.not_after - at).num_days()),
            renew,
        ));
    }
    if t.self_signed {
        out.push(mk(
            "cert-self-signed",
            Severity::Info,
            format!("Self-signed TLS certificate on {subject}"),
            "The subject and issuer are identical: no certificate authority vouches for it, so browsers warn and cannot detect impersonation.".into(),
            "Common and usually acceptable on home devices. If you use this page often, install a certificate from a CA you control, and check that the certificate fingerprint does not change unexpectedly.",
        ));
    }
    if let Some(bits) = t.key.as_deref().and_then(|k| k.strip_prefix("rsa-")).and_then(|b| b.parse::<u32>().ok())
        && bits < 2048
    {
        out.push(mk(
            "cert-weak-key",
            Severity::Low,
            format!("Weak {bits}-bit RSA key on {subject}"),
            format!("The certificate's public key is RSA {bits} bits; 2048 bits is the current minimum."),
            "Generate a new certificate with an RSA key of at least 2048 bits (or an ECDSA P-256 key). Update the device firmware if it cannot.",
        ));
    }
    if let Some(sig) = t.signature_algorithm.as_deref() {
        let l = sig.to_ascii_lowercase();
        if l.contains("sha1") || l.contains("md5") || l.contains("md2") {
            out.push(mk(
                "cert-weak-signature",
                Severity::Low,
                format!("Certificate on {subject} uses a broken signature hash"),
                format!("The certificate is signed with {sig}; SHA-1 and MD5 signatures can be forged."),
                "Reissue the certificate with a SHA-256 (or stronger) signature. Update the device firmware if it cannot.",
            ));
        }
    }
}

/// Derive findings from service checks. Pure: same input, same output.
pub fn service_findings(checks: &[ServiceCheck], at: DateTime<Utc>) -> Vec<Finding> {
    let mut out = Vec::new();
    for c in checks {
        if !is_open(c) {
            continue;
        }
        match c.service.as_str() {
            "telnet" => out.push(exposed(
                c,
                Severity::High,
                "Telnet (unencrypted remote login) is open",
                vec!["Telnet sends user names, passwords and everything typed in clear text.".into()],
                "Disable Telnet on this device and use SSH or the web interface over HTTPS instead. If it cannot be disabled, block port 23 at the firewall and update the firmware.",
                at,
            )),
            "ftp" => {
                let mut extra = vec!["FTP sends credentials and files unencrypted.".to_string()];
                if c.banner.as_deref().is_some_and(|b| b.to_lowercase().contains("anonymous")) {
                    extra.push("The greeting mentions anonymous access; it was not tried.".into());
                }
                out.push(exposed(
                    c,
                    Severity::Medium,
                    "FTP file transfer is open",
                    extra,
                    "Turn off FTP if unused (common on routers with USB storage and on NAS devices). Otherwise use SFTP or FTPS and disable anonymous access.",
                    at,
                ));
            }
            "rdp" => out.push(exposed(
                c,
                Severity::Medium,
                "Remote Desktop is open",
                vec![],
                "If remote access is not needed, turn off Remote Desktop. Otherwise require Network Level Authentication, strong passwords, and never forward port 3389 from the Internet (use a VPN).",
                at,
            )),
            "vnc" => out.push(exposed(
                c,
                Severity::Medium,
                "VNC remote screen access is open",
                vec!["VNC often uses weak or no passwords and is usually unencrypted.".into()],
                "Turn off the VNC server if unused; otherwise set a strong password, restrict it to trusted addresses, and tunnel it over SSH or a VPN.",
                at,
            )),
            "rtsp" => {
                let extra = c.http_server.as_ref().map(|s| format!("The RTSP server identifies itself as \"{s}\".")).into_iter().collect();
                out.push(exposed(
                    c,
                    Severity::Info,
                    "Camera/media stream service (RTSP) is open",
                    extra,
                    "Cameras often serve RTSP streams without authentication (this was not tested). Make sure stream authentication is enabled with a non-default password, and do not forward port 554 from the Internet.",
                    at,
                ));
            }
            "smb" if c.smb1_accepted == Some(true) => out.push(observed(
                format!("smb1:{}", c.ip),
                FindingCategory::ExposedService,
                Severity::High,
                format!("{} still accepts the obsolete SMBv1 protocol", c.ip),
                c.ip.clone(),
                vec![opened_line(c), "An SMB1 NEGOTIATE request offering only the \"NT LM 0.12\" dialect was accepted (dialect index 0).".into()],
                "Disable SMBv1 (on Windows: `Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol`; on a NAS/router: set the minimum SMB version to SMB2). SMBv1 was exploited by WannaCry and NotPetya.",
                at,
            )),
            "http" => {
                if let Some(hint) = admin_hint(c) {
                    let mut evidence = vec![opened_line(c), hint];
                    if let Some(s) = &c.http_server {
                        evidence.push(format!("The web server identifies itself as \"{s}\"."));
                    }
                    evidence.push("The page was served over plain HTTP, so anything typed into it crosses the network unencrypted.".into());
                    out.push(observed(
                        format!("plaintext-admin:{}:{}", c.ip, c.port),
                        FindingCategory::ExposedService,
                        Severity::Low,
                        format!("Login or admin page over unencrypted HTTP on {}:{}", c.ip, c.port),
                        format!("{}:{}", c.ip, c.port),
                        evidence,
                        "Use the device's HTTPS interface if it has one and turn off HTTP administration (or have it redirect to HTTPS). Avoid logging in to it over shared or guest Wi-Fi.",
                        at,
                    ));
                }
            }
            _ => {}
        }
        if let Some(t) = &c.tls {
            cert_findings(c, t, at, &mut out);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 5, 12, 0, 0).unwrap()
    }

    fn check(service: &str, port: u16) -> ServiceCheck {
        ServiceCheck {
            ip: "192.168.1.20".into(),
            port,
            service: service.into(),
            at: now(),
            banner: None,
            http_status: None,
            http_title: None,
            http_server: None,
            http_auth_required: None,
            tls: None,
            smb1_accepted: None,
            error: None,
        }
    }

    fn good_cert() -> TlsCertInfo {
        TlsCertInfo {
            subject: "CN=nas.example.test".into(),
            issuer: "CN=Example CA".into(),
            not_before: now() - Duration::days(10),
            not_after: now() + Duration::days(365),
            self_signed: false,
            san: vec!["DNS:nas.example.test".into()],
            key: Some("ec-p256".into()),
            signature_algorithm: Some("ecdsa-with-SHA256".into()),
        }
    }

    fn keys(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|f| f.key.as_str()).collect()
    }

    fn one(c: ServiceCheck) -> Finding {
        let f = service_findings(&[c], now());
        assert_eq!(f.len(), 1, "{:?}", keys(&f));
        let f = f.into_iter().next().unwrap();
        assert_eq!(f.epistemic, Epistemic::Observed);
        assert_eq!(f.confidence, 1.0);
        assert!(!f.evidence.is_empty() && !f.remediation.is_empty() && !f.title.is_empty());
        f
    }

    #[test]
    fn telnet_high() {
        let mut c = check("telnet", 23);
        c.banner = Some("Router login:".into());
        let f = one(c);
        assert_eq!(f.key, "exposed-service:telnet:192.168.1.20:23");
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.category, FindingCategory::ExposedService);
        assert!(f.evidence.iter().any(|e| e.contains("Router login:")));
    }

    #[test]
    fn ftp_medium_with_anonymous_note() {
        let mut c = check("ftp", 21);
        c.banner = Some("220 Anonymous login allowed".into());
        let f = one(c);
        assert_eq!(f.key, "exposed-service:ftp:192.168.1.20:21");
        assert_eq!(f.severity, Severity::Medium);
        assert!(f.evidence.iter().any(|e| e.contains("not tried")));
        let f = one(check("ftp", 21));
        assert!(!f.evidence.iter().any(|e| e.contains("anonymous")));
    }

    #[test]
    fn smb1_high_only_when_accepted() {
        let mut c = check("smb", 445);
        c.smb1_accepted = Some(true);
        let f = one(c.clone());
        assert_eq!(f.key, "smb1:192.168.1.20");
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.subject, "192.168.1.20");
        c.smb1_accepted = Some(false);
        assert!(service_findings(&[c.clone()], now()).is_empty());
        c.smb1_accepted = None;
        assert!(service_findings(&[c], now()).is_empty());
    }

    #[test]
    fn rdp_vnc_medium_rtsp_info() {
        let f = one(check("rdp", 3389));
        assert_eq!((f.key.as_str(), f.severity), ("exposed-service:rdp:192.168.1.20:3389", Severity::Medium));
        let f = one(check("vnc", 5900));
        assert_eq!((f.key.as_str(), f.severity), ("exposed-service:vnc:192.168.1.20:5900", Severity::Medium));
        let mut c = check("rtsp", 554);
        c.http_server = Some("Hipcam RealServer/V1.0".into());
        let f = one(c);
        assert_eq!((f.key.as_str(), f.severity), ("exposed-service:rtsp:192.168.1.20:554", Severity::Info));
        assert!(f.evidence.iter().any(|e| e.contains("Hipcam")));
    }

    #[test]
    fn plaintext_admin_by_title_or_auth() {
        let mut c = check("http", 80);
        c.http_status = Some(200);
        c.http_title = Some("TP-Link Router Setup".into());
        c.http_auth_required = Some(false);
        let f = one(c);
        assert_eq!((f.key.as_str(), f.severity), ("plaintext-admin:192.168.1.20:80", Severity::Low));
        assert!(f.evidence.iter().any(|e| e.contains("TP-Link Router Setup")));

        let mut c = check("http", 8080);
        c.http_status = Some(401);
        c.http_auth_required = Some(true);
        assert!(one(c).evidence.iter().any(|e| e.contains("401")));

        let mut c = check("http", 80);
        c.http_title = Some("Please Sign In".into());
        assert_eq!(one(c).key, "plaintext-admin:192.168.1.20:80");
    }

    #[test]
    fn plaintext_admin_by_redirect_target() {
        let mut c = check("http", 80);
        c.http_status = Some(302);
        c.http_title = Some("302 Moved Temporarily".into());
        c.banner = Some("redirect: /admin/login.asp".into());
        let f = one(c.clone());
        assert_eq!(f.key, "plaintext-admin:192.168.1.20:80");
        assert!(f.evidence.iter().any(|e| e.contains("/admin/login.asp")));
        c.banner = Some("redirect: https://192.168.1.20/admin/login.asp".into());
        assert!(service_findings(&[c], now()).is_empty());
    }

    #[test]
    fn plain_http_without_admin_hints_is_fine() {
        let mut c = check("http", 80);
        c.http_status = Some(200);
        c.http_title = Some("Welcome to my blog".into());
        c.http_auth_required = Some(false);
        assert!(service_findings(&[c], now()).is_empty());
    }

    #[test]
    fn https_admin_page_is_not_plaintext() {
        let mut c = check("https", 443);
        c.http_title = Some("Router Login".into());
        c.http_auth_required = Some(true);
        c.tls = Some(good_cert());
        assert!(service_findings(&[c], now()).is_empty());
    }

    #[test]
    fn modern_cert_valid_for_a_year_no_finding() {
        let mut c = check("https", 443);
        c.tls = Some(good_cert());
        assert!(service_findings(&[c], now()).is_empty());
    }

    #[test]
    fn expired_cert_medium() {
        let mut c = check("https", 443);
        let mut t = good_cert();
        t.not_after = now() - Duration::days(3);
        c.tls = Some(t);
        let f = one(c);
        assert_eq!((f.key.as_str(), f.severity, f.category), ("cert-expired:192.168.1.20:443", Severity::Medium, FindingCategory::Certificate));
    }

    #[test]
    fn expiring_cert_low_boundary() {
        let mut c = check("https", 8443);
        let mut t = good_cert();
        t.not_after = now() + Duration::days(30);
        c.tls = Some(t.clone());
        let f = one(c.clone());
        assert_eq!((f.key.as_str(), f.severity), ("cert-expiring:192.168.1.20:8443", Severity::Low));
        t.not_after = now() + Duration::days(31);
        c.tls = Some(t);
        assert!(service_findings(&[c], now()).is_empty());
    }

    #[test]
    fn self_signed_weak_key_weak_sig() {
        let mut c = check("https", 443);
        let mut t = good_cert();
        t.issuer = t.subject.clone();
        t.self_signed = true;
        t.key = Some("rsa-1024".into());
        t.signature_algorithm = Some("sha1WithRSAEncryption".into());
        c.tls = Some(t);
        let f = service_findings(&[c], now());
        assert_eq!(keys(&f), vec!["cert-self-signed:192.168.1.20:443", "cert-weak-key:192.168.1.20:443", "cert-weak-signature:192.168.1.20:443"]);
        assert_eq!(f.iter().map(|f| f.severity).collect::<Vec<_>>(), vec![Severity::Info, Severity::Low, Severity::Low]);
        assert!(f.iter().all(|f| f.category == FindingCategory::Certificate));
    }

    #[test]
    fn rsa_2048_and_md5() {
        let mut c = check("https", 443);
        let mut t = good_cert();
        t.key = Some("rsa-2048".into());
        t.signature_algorithm = Some("md5WithRSAEncryption".into());
        c.tls = Some(t);
        assert_eq!(keys(&service_findings(&[c], now())), vec!["cert-weak-signature:192.168.1.20:443"]);
    }

    #[test]
    fn closed_or_skipped_ports_produce_nothing() {
        let mut a = check("telnet", 23);
        a.error = Some("connect: connection refused".into());
        let mut b = check("rdp", 3389);
        b.error = Some("skipped: cancelled or probe budget exhausted".into());
        assert!(service_findings(&[a, b], now()).is_empty());
        // Open port with a later read error still counts as open.
        let mut c = check("telnet", 23);
        c.error = Some("read: connection reset".into());
        assert_eq!(service_findings(&[c], now()).len(), 1);
    }

    #[test]
    fn ssh_and_other_are_not_findings() {
        let mut s = check("ssh", 22);
        s.banner = Some("SSH-2.0-OpenSSH_9.6".into());
        assert!(service_findings(&[s, check("other", 53)], now()).is_empty());
    }

    #[test]
    fn algorithm_id() {
        assert_eq!(ALGORITHM, ("security-rules", "0.1.0"));
    }
}

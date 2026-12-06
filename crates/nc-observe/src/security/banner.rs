//! Greeting/banner cleaning: telnet IAC stripping and control-character removal. Pure functions.

/// Maximum banner length kept, in characters.
pub const MAX_BANNER_CHARS: usize = 256;

const IAC: u8 = 0xFF;
const SE: u8 = 240;
const SB: u8 = 250;

/// Remove telnet IAC command sequences (RFC 854/855).
///
/// - `IAC IAC` is an escaped 0xFF data byte; it is dropped (never printable text).
/// - `IAC WILL|WONT|DO|DONT <option>` (251..=254) is three bytes.
/// - `IAC SB ... IAC SE` is a subnegotiation; everything up to and including `IAC SE` is skipped.
/// - Any other `IAC <cmd>` is two bytes.
pub fn strip_iac(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        let b = raw[i];
        if b != IAC {
            out.push(b);
            i += 1;
            continue;
        }
        match raw.get(i + 1).copied() {
            None => break,
            Some(SB) => {
                let mut j = i + 2;
                loop {
                    if j + 1 >= raw.len() {
                        j = raw.len();
                        break;
                    }
                    if raw[j] == IAC && raw[j + 1] == SE {
                        j += 2;
                        break;
                    }
                    j += 1;
                }
                i = j;
            }
            Some(251..=254) => i += 3,
            Some(_) => i += 2,
        }
    }
    out
}

/// Replace control characters (including CR/LF/TAB) and U+FFFD with spaces, collapse runs of
/// whitespace, trim, and truncate to `max_chars` characters.
pub fn clean_text(s: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_chars * 4));
    let mut count = 0usize;
    let mut pending_space = false;
    for c in s.chars() {
        let c = if c.is_control() || c == '\u{FFFD}' { ' ' } else { c };
        if c.is_whitespace() {
            pending_space = !out.is_empty();
            continue;
        }
        if pending_space {
            if count + 1 >= max_chars {
                break;
            }
            out.push(' ');
            count += 1;
            pending_space = false;
        }
        if count >= max_chars {
            break;
        }
        out.push(c);
        count += 1;
    }
    out
}

/// Turn raw greeting bytes into a printable banner (≤ 256 chars), or `None` if nothing printable remains.
pub fn clean_banner(raw: &[u8]) -> Option<String> {
    let stripped = strip_iac(raw);
    let text = String::from_utf8_lossy(&stripped);
    let cleaned = clean_text(&text, MAX_BANNER_CHARS);
    (!cleaned.is_empty()).then_some(cleaned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_banner_kept() {
        assert_eq!(clean_banner(b"SSH-2.0-dropbear_2022.83\r\n").as_deref(), Some("SSH-2.0-dropbear_2022.83"));
    }

    #[test]
    fn iac_negotiation_stripped() {
        // IAC DO ECHO, IAC WILL SGA, IAC SB TTYPE SEND IAC SE, then the prompt.
        let raw = [&[0xFF, 0xFD, 0x01, 0xFF, 0xFB, 0x03, 0xFF, 0xFA, 0x18, 0x01, 0xFF, 0xF0][..], b"\r\nRouter login: "].concat();
        assert_eq!(clean_banner(&raw).as_deref(), Some("Router login:"));
    }

    #[test]
    fn iac_escape_and_two_byte_commands() {
        let raw = [b"a".as_slice(), &[0xFF, 0xFF], b"b", &[0xFF, 0xF1], b"c"].concat();
        assert_eq!(strip_iac(&raw), b"abc");
    }

    #[test]
    fn unterminated_subnegotiation_consumes_rest() {
        assert_eq!(strip_iac(&[b'x', 0xFF, 0xFA, 0x18, 0x01]), b"x");
        assert_eq!(strip_iac(&[b'x', 0xFF]), b"x");
        assert_eq!(strip_iac(&[b'x', 0xFF, 0xFD]), b"x");
    }

    #[test]
    fn control_chars_and_whitespace_collapsed() {
        assert_eq!(clean_banner(b"\x00\x07 220  FTP\tserver\r\n\r\nready \x1b[0m").as_deref(), Some("220 FTP server ready [0m"));
        assert_eq!(clean_banner(b"\r\n\x00\x01"), None);
        assert_eq!(clean_banner(&[0xFF, 0xFD, 0x18]), None);
    }

    #[test]
    fn truncates_to_256_chars() {
        let long = "é".repeat(1000);
        let b = clean_banner(long.as_bytes()).unwrap();
        assert_eq!(b.chars().count(), MAX_BANNER_CHARS);
        let words = "ab ".repeat(500);
        assert!(clean_text(&words, MAX_BANNER_CHARS).chars().count() <= MAX_BANNER_CHARS);
    }

    #[test]
    fn garbage_never_panics() {
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        for len in 0..400usize {
            let buf: Vec<u8> = (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    // Bias toward 0xFF so IAC paths are exercised.
                    if x.is_multiple_of(4) { 0xFF } else { (x >> 8) as u8 }
                })
                .collect();
            if let Some(b) = clean_banner(&buf) {
                assert!(b.chars().count() <= MAX_BANNER_CHARS);
                assert!(!b.chars().any(char::is_control));
            }
        }
    }
}

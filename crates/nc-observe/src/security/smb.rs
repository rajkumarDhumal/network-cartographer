//! SMBv1 dialect detection: one SMB1 NEGOTIATE offering only "NT LM 0.12". Pure packet code.
//!
//! This is the same first packet any SMB1 client sends; no session setup, no authentication,
//! no tree connect follows. The server's answer tells us whether it still speaks SMBv1.

/// NetBIOS session header (4) + SMB1 header (32) + WordCount (1) + ByteCount (2) + dialects (12) = 51 bytes.
///
/// Layout (offsets from the start of the packet):
/// ```text
///  0      u8      NetBIOS session message type = 0x00 (RFC 1002 §4.3.1, "direct TCP" on 445)
///  1..4   u24 BE  NetBIOS length = 47 (bytes that follow)
///  -- SMB1 header (MS-CIFS 2.2.3.1); SMB offset = packet offset - 4 --
///  4..8   [u8;4]  Protocol = 0xFF 'S' 'M' 'B'
///  8      u8      Command = 0x72 (SMB_COM_NEGOTIATE)
///  9..13  u32 LE  Status = 0
///  13     u8      Flags = 0x18 (case-insensitive paths | canonicalized paths)
///  14..16 u16 LE  Flags2 = 0xC001 (Unicode | NT status codes | long names)
///  16..18 u16     PIDHigh = 0
///  18..26 [u8;8]  SecurityFeatures = 0
///  26..28 u16     Reserved = 0
///  28..30 u16     TID = 0
///  30..32 u16 LE  PIDLow = 0xFEFF
///  32..34 u16     UID = 0
///  34..36 u16     MID = 0
///  -- SMB_Parameters / SMB_Data --
///  36     u8      WordCount = 0
///  37..39 u16 LE  ByteCount = 12
///  39     u8      BufferFormat = 0x02 (dialect string)
///  40..51 [u8;11] "NT LM 0.12\0"
/// ```
pub const SMB1_NEGOTIATE: [u8; 51] = [
    0x00, 0x00, 0x00, 0x2F, // NetBIOS: type, length 47
    0xFF, b'S', b'M', b'B', // Protocol
    0x72, // Command: NEGOTIATE
    0x00, 0x00, 0x00, 0x00, // Status
    0x18, // Flags
    0x01, 0xC0, // Flags2 (LE 0xC001)
    0x00, 0x00, // PIDHigh
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // SecurityFeatures
    0x00, 0x00, // Reserved
    0x00, 0x00, // TID
    0xFF, 0xFE, // PIDLow
    0x00, 0x00, // UID
    0x00, 0x00, // MID
    0x00, // WordCount
    0x0C, 0x00, // ByteCount = 12
    0x02, b'N', b'T', b' ', b'L', b'M', b' ', b'0', b'.', b'1', b'2', 0x00, // dialect 0
];

/// What the server answered to the negotiate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmbNegotiate {
    /// An SMB1 NEGOTIATE response. `dialect_index` is the u16 after WordCount (0xFFFF = none acceptable).
    Smb1 { status: u32, dialect_index: Option<u16> },
    /// The server answered with an SMB2/3 header (0xFE 'SMB'): it refuses SMB1.
    Smb2,
    /// Not an SMB answer (or too short to tell).
    NotSmb,
}

/// True once a complete NetBIOS message is buffered.
pub fn nb_complete(buf: &[u8]) -> bool {
    match buf {
        [_, a, b, c, rest @ ..] => rest.len() >= u32::from_be_bytes([0, *a, *b, *c]) as usize,
        _ => false,
    }
}

/// Decode the response to [`SMB1_NEGOTIATE`].
///
/// Response layout after the 4-byte NetBIOS header (SMB offsets): 0..4 protocol, 4 command,
/// 5..9 NT status (LE), 32 WordCount, 33..35 DialectIndex (LE) when WordCount ≥ 1.
pub fn decode_negotiate_response(buf: &[u8]) -> SmbNegotiate {
    let Some(smb) = buf.get(4..) else { return SmbNegotiate::NotSmb };
    if smb.starts_with(&[0xFE, b'S', b'M', b'B']) {
        return SmbNegotiate::Smb2;
    }
    if !smb.starts_with(&[0xFF, b'S', b'M', b'B']) || smb.len() < 33 || smb[4] != 0x72 {
        return SmbNegotiate::NotSmb;
    }
    let status = u32::from_le_bytes([smb[5], smb[6], smb[7], smb[8]]);
    let word_count = smb[32];
    let dialect_index = match (word_count, smb.get(33..35)) {
        (1.., Some([lo, hi])) => Some(u16::from_le_bytes([*lo, *hi])),
        _ => None,
    };
    SmbNegotiate::Smb1 { status, dialect_index }
}

/// Map the decoded answer to `ServiceCheck::smb1_accepted`.
pub fn smb1_accepted(r: SmbNegotiate) -> Option<bool> {
    match r {
        SmbNegotiate::Smb1 { status: 0, dialect_index: Some(0) } => Some(true),
        SmbNegotiate::Smb1 { .. } | SmbNegotiate::Smb2 => Some(false),
        SmbNegotiate::NotSmb => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn smb1_response(status: u32, wc: u8, dialect: u16) -> Vec<u8> {
        let mut smb = vec![0xFF, b'S', b'M', b'B', 0x72];
        smb.extend_from_slice(&status.to_le_bytes());
        smb.extend_from_slice(&[0x98, 0x01, 0xC0]);
        smb.extend_from_slice(&[0; 20]);
        smb.push(wc);
        if wc > 0 {
            smb.extend_from_slice(&dialect.to_le_bytes());
            smb.extend_from_slice(&vec![0; usize::from(wc) * 2 - 2]);
        }
        smb.extend_from_slice(&[0, 0]);
        let len = smb.len() as u32;
        let mut out = len.to_be_bytes().to_vec();
        out[0] = 0;
        out.extend(smb);
        out
    }

    #[test]
    fn request_layout() {
        assert_eq!(SMB1_NEGOTIATE.len(), 51);
        assert_eq!(u32::from_be_bytes([0, SMB1_NEGOTIATE[1], SMB1_NEGOTIATE[2], SMB1_NEGOTIATE[3]]), 47);
        assert_eq!(&SMB1_NEGOTIATE[4..8], &[0xFF, b'S', b'M', b'B']);
        assert_eq!(SMB1_NEGOTIATE[8], 0x72);
        assert_eq!(SMB1_NEGOTIATE[36], 0); // WordCount
        assert_eq!(u16::from_le_bytes([SMB1_NEGOTIATE[37], SMB1_NEGOTIATE[38]]), 12);
        assert_eq!(&SMB1_NEGOTIATE[40..51], b"NT LM 0.12\0");
        assert!(nb_complete(&SMB1_NEGOTIATE));
        assert!(!nb_complete(&SMB1_NEGOTIATE[..50]));
    }

    #[test]
    fn smb1_accepted_dialect_zero() {
        let r = smb1_response(0, 17, 0);
        assert!(nb_complete(&r));
        assert_eq!(decode_negotiate_response(&r), SmbNegotiate::Smb1 { status: 0, dialect_index: Some(0) });
        assert_eq!(smb1_accepted(decode_negotiate_response(&r)), Some(true));
    }

    #[test]
    fn smb1_refusals() {
        assert_eq!(smb1_accepted(decode_negotiate_response(&smb1_response(0, 1, 0xFFFF))), Some(false));
        assert_eq!(smb1_accepted(decode_negotiate_response(&smb1_response(0xC000_0002, 0, 0))), Some(false));
        let smb2 = [&[0u8, 0, 0, 8][..], &[0xFE, b'S', b'M', b'B', 64, 0, 0, 0]].concat();
        assert_eq!(decode_negotiate_response(&smb2), SmbNegotiate::Smb2);
        assert_eq!(smb1_accepted(SmbNegotiate::Smb2), Some(false));
    }

    #[test]
    fn not_smb() {
        assert_eq!(decode_negotiate_response(b"HTTP/1.1 400 Bad Request\r\n"), SmbNegotiate::NotSmb);
        assert_eq!(decode_negotiate_response(&[]), SmbNegotiate::NotSmb);
        assert_eq!(smb1_accepted(SmbNegotiate::NotSmb), None);
    }

    #[test]
    fn truncation_and_garbage_never_panic() {
        let r = smb1_response(0, 17, 0);
        for n in 0..=r.len() {
            let _ = decode_negotiate_response(&r[..n]);
            let _ = nb_complete(&r[..n]);
        }
        let mut x: u64 = 0xDEAD_BEEF_CAFE_F00D;
        for len in 0..300usize {
            let mut buf: Vec<u8> = (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    x as u8
                })
                .collect();
            if buf.len() > 9 && x.is_multiple_of(2) {
                buf[4..9].copy_from_slice(&[0xFF, b'S', b'M', b'B', 0x72]);
            }
            let _ = decode_negotiate_response(&buf);
            let _ = nb_complete(&buf);
        }
    }
}

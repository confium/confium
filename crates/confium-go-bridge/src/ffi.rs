//! The `confium_*` C entry points consumed by the Go package.
//!
//! The driver below builds each scheme session directly
//! (`Cmp20DkgP256::build_session` etc.) instead of going through the
//! link-time scheme registry: a staticlib linked by the Go linker only
//! pulls referenced objects, so `inventory`-registered schemes would
//! not be present. Calling the scheme constructors directly keeps the
//! bridge free of registry state.

#![allow(unsafe_code)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::ffi::c_void;
use std::ptr;
use std::slice;

use confium_tc_core::error::{Error as TcError, RoundOverflowSnafu};
use confium_tc_core::message::Message;
use confium_tc_core::party::{Party, PartyList};
use confium_tc_core::registry::SessionImpl;
use confium_tc_core::session::SessionParams;
use confium_tc_core::share::Share;
use p256::elliptic_curve::sec1::ToSec1Point;

const ERR_THRESHOLD: i32 = -1;
const ERR_CORRUPT_SHARE: i32 = -2;
const ERR_PROTOCOL: i32 = -3;

const CMP20_BAD_SHARE: u32 = 0x6001;
const GG18_BAD_SHARE: u32 = 0x5001;
const MAX_ROUNDS: u32 = 8;

fn map_error(err: &TcError, bad_share_code: u32) -> i32 {
    match err {
        TcError::ThresholdTooLarge { .. }
        | TcError::ThresholdTooSmall { .. }
        | TcError::EmptyPartyList { .. } => ERR_THRESHOLD,
        TcError::SchemeInternalError { code, .. } if *code == bad_share_code => ERR_CORRUPT_SHARE,
        _ => ERR_PROTOCOL,
    }
}

fn roster(party_count: usize) -> (PartyList, Vec<String>) {
    let parties: Vec<Party> = (0..party_count)
        .map(|i| Party::inproc(format!("p{i}")))
        .collect();
    let list = PartyList::from_parties(parties);
    let ids = list.parties().iter().map(|p| p.id.clone()).collect();
    (list, ids)
}

fn drive_to_completion(
    mut sessions: Vec<Box<dyn SessionImpl>>,
    party_ids: &[String],
) -> Result<Vec<Vec<u8>>, TcError> {
    let n = sessions.len();
    let mut complete = vec![false; n];
    let mut outgoing: Vec<Vec<Message>> = Vec::new();
    for _round in 1..=MAX_ROUNDS {
        let mut incoming: Vec<Vec<Message>> = vec![Vec::new(); n];
        for (sender_pos, outs) in outgoing.iter().enumerate() {
            for m in outs {
                for (recv_pos, pid) in party_ids.iter().enumerate() {
                    if recv_pos != sender_pos && m.is_for(pid) {
                        incoming[recv_pos].push(m.clone());
                    }
                }
            }
        }
        let mut next: Vec<Vec<Message>> = Vec::with_capacity(n);
        for (i, sess) in sessions.iter_mut().enumerate() {
            let res = sess.round(&incoming[i])?;
            if res.complete {
                complete[i] = true;
            }
            next.push(res.outgoing);
        }
        outgoing = next;
        if complete.iter().all(|c| *c) {
            return sessions.iter().map(|s| s.result()).collect();
        }
    }
    Err(RoundOverflowSnafu { round: MAX_ROUNDS }.build())
}

fn cmp20_dkg(threshold: u32, party_count: usize) -> Result<(Vec<Vec<u8>>, Vec<u8>), TcError> {
    let (parties, ids) = roster(party_count);
    parties.validate(threshold)?;
    let sessions = (0..party_count)
        .map(|idx| {
            let params = SessionParams {
                scheme: confium_tc_cmp20::DKG_SCHEME_NAME.to_string(),
                parties: parties.clone(),
                threshold,
                this_party_idx: idx,
                local_share: None,
                message: None,
            };
            confium_tc_cmp20::Cmp20DkgP256::build_session(&params)
        })
        .collect::<Result<Vec<_>, TcError>>()?;
    let shares = drive_to_completion(sessions, &ids)?;
    let share = confium_tc_cmp20::Cmp20Share::<p256::NistP256>::from_bytes(&shares[0])?;
    let public_key = share.public_key.to_sec1_point(true).as_bytes().to_vec();
    Ok((shares, public_key))
}

fn cmp20_sign(shares: &[Vec<u8>], threshold: u32, message: &[u8]) -> Result<Vec<u8>, TcError> {
    let (parties, ids) = roster(shares.len());
    parties.validate(threshold)?;
    let sessions = shares
        .iter()
        .enumerate()
        .map(|(idx, blob)| {
            let params = SessionParams {
                scheme: confium_tc_cmp20::SIGN_SCHEME_NAME.to_string(),
                parties: parties.clone(),
                threshold,
                this_party_idx: idx,
                local_share: Some(Share::new(confium_tc_cmp20::SIGN_SCHEME_NAME, blob.clone())),
                message: Some(message.to_vec()),
            };
            confium_tc_cmp20::Cmp20SignP256::build_session(&params)
        })
        .collect::<Result<Vec<_>, TcError>>()?;
    let mut results = drive_to_completion(sessions, &ids)?;
    Ok(results.remove(0))
}

fn gg18_dkg(threshold: u32, party_count: usize) -> Result<(Vec<Vec<u8>>, Vec<u8>), TcError> {
    let (parties, ids) = roster(party_count);
    parties.validate(threshold)?;
    let sessions = (0..party_count)
        .map(|idx| {
            let params = SessionParams {
                scheme: confium_tc_gg18::DKG_SCHEME_NAME.to_string(),
                parties: parties.clone(),
                threshold,
                this_party_idx: idx,
                local_share: None,
                message: None,
            };
            confium_tc_gg18::keygen::Gg18DkgP256::build_session(&params)
        })
        .collect::<Result<Vec<_>, TcError>>()?;
    let shares = drive_to_completion(sessions, &ids)?;
    let share = confium_tc_gg18::Gg18Share::from_bytes(&shares[0])?;
    let public_key = share.public_key.to_sec1_point(true).as_bytes().to_vec();
    Ok((shares, public_key))
}

fn gg18_sign(shares: &[Vec<u8>], threshold: u32, message: &[u8]) -> Result<Vec<u8>, TcError> {
    let (parties, ids) = roster(shares.len());
    parties.validate(threshold)?;
    let sessions = shares
        .iter()
        .enumerate()
        .map(|(idx, blob)| {
            let params = SessionParams {
                scheme: confium_tc_gg18::SIGN_SCHEME_NAME.to_string(),
                parties: parties.clone(),
                threshold,
                this_party_idx: idx,
                local_share: Some(Share::new(confium_tc_gg18::SIGN_SCHEME_NAME, blob.clone())),
                message: Some(message.to_vec()),
            };
            confium_tc_gg18::sign::Gg18SignP256::build_session(&params)
        })
        .collect::<Result<Vec<_>, TcError>>()?;
    let mut results = drive_to_completion(sessions, &ids)?;
    Ok(results.remove(0))
}

fn encode_keygen(shares: &[Vec<u8>], public_key: &[u8]) -> Vec<u8> {
    let mut env = Vec::new();
    env.extend_from_slice(&(shares.len() as u32).to_be_bytes());
    for share in shares {
        env.extend_from_slice(&(share.len() as u32).to_be_bytes());
        env.extend_from_slice(share);
    }
    env.extend_from_slice(public_key);
    env
}

fn decode_shares(flat: &[u8], share_count: u32) -> Result<Vec<Vec<u8>>, i32> {
    let mut out = Vec::with_capacity(share_count as usize);
    let mut offset = 0usize;
    for _ in 0..share_count {
        if offset + 4 > flat.len() {
            return Err(ERR_CORRUPT_SHARE);
        }
        let len =
            u32::from_be_bytes(flat[offset..offset + 4].try_into().expect("4 bytes")) as usize;
        offset += 4;
        if offset.checked_add(len).is_none_or(|end| end > flat.len()) {
            return Err(ERR_CORRUPT_SHARE);
        }
        out.push(flat[offset..offset + len].to_vec());
        offset += len;
    }
    Ok(out)
}

/// Move `data` into a heap buffer with an 8-byte little-endian length
/// prefix so [`confium_free`] can reconstruct the allocation.
fn into_c_buffer(data: Vec<u8>) -> (*mut u8, usize) {
    let len = data.len();
    let mut buf = Vec::with_capacity(8 + len);
    buf.extend_from_slice(&(len as u64).to_le_bytes());
    buf.extend_from_slice(&data);
    let boxed = buf.into_boxed_slice();
    let raw = Box::into_raw(boxed) as *mut u8;
    let payload = unsafe { raw.add(8) };
    (payload, len)
}

unsafe fn free_c_buffer(payload: *mut u8) {
    let base = unsafe { payload.sub(8) };
    let len = unsafe { ptr::read(base as *const u64) } as usize;
    let slice = ptr::slice_from_raw_parts_mut(base, 8 + len);
    unsafe { drop(Box::from_raw(slice)) };
}

fn write_out(data: Vec<u8>, out_buf: *mut *mut u8, out_len: *mut usize) -> i32 {
    if out_buf.is_null() || out_len.is_null() {
        return ERR_PROTOCOL;
    }
    let (ptr_, len) = into_c_buffer(data);
    unsafe {
        *out_buf = ptr_;
        *out_len = len;
    }
    0
}

fn c_slice<'a>(data: *const u8, len: usize) -> &'a [u8] {
    if len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(data, len) }
    }
}

/// Run a CMP20 DKG for `threshold` of `party_count` parties.
///
/// On success writes a length-prefixed envelope to `out_buf`/`out_len`:
/// `[u32 BE share count]`, then per share `[u32 BE length][share bytes]`,
/// then the 33-byte SEC1 compressed joint public key. The caller must
/// free `out_buf` with [`confium_free`].
#[unsafe(no_mangle)]
pub extern "C" fn confium_cmp20_keygen(
    threshold: u32,
    party_count: u32,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    match cmp20_dkg(threshold, party_count as usize) {
        Ok((shares, pk)) => write_out(encode_keygen(&shares, &pk), out_buf, out_len),
        Err(err) => map_error(&err, CMP20_BAD_SHARE),
    }
}

/// Threshold-sign `message` with CMP20 using length-prefixed share blobs
/// concatenated in `shares_flat`.
///
/// On success writes the 64-byte `(r || s)` ECDSA-P256 signature to
/// `out_buf`/`out_len`; free with [`confium_free`].
#[unsafe(no_mangle)]
pub extern "C" fn confium_cmp20_sign(
    shares_flat: *const u8,
    shares_flat_len: usize,
    share_count: u32,
    threshold: u32,
    message: *const u8,
    message_len: usize,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if shares_flat.is_null() && shares_flat_len > 0 {
        return ERR_CORRUPT_SHARE;
    }
    if message.is_null() && message_len > 0 {
        return ERR_PROTOCOL;
    }
    let flat = c_slice(shares_flat, shares_flat_len);
    let msg = c_slice(message, message_len);
    let shares = match decode_shares(flat, share_count) {
        Ok(shares) => shares,
        Err(rc) => return rc,
    };
    match cmp20_sign(&shares, threshold, msg) {
        Ok(sig) => write_out(sig, out_buf, out_len),
        Err(err) => map_error(&err, CMP20_BAD_SHARE),
    }
}

/// Run a GG18 DKG for `threshold` of `party_count` parties.
///
/// Envelope layout is identical to [`confium_cmp20_keygen`].
#[unsafe(no_mangle)]
pub extern "C" fn confium_gg18_keygen(
    threshold: u32,
    party_count: u32,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    match gg18_dkg(threshold, party_count as usize) {
        Ok((shares, pk)) => write_out(encode_keygen(&shares, &pk), out_buf, out_len),
        Err(err) => map_error(&err, GG18_BAD_SHARE),
    }
}

/// Threshold-sign `message` with GG18 using length-prefixed share blobs
/// concatenated in `shares_flat`.
///
/// On success writes the 64-byte `(r || s)` ECDSA-P256 signature to
/// `out_buf`/`out_len`; free with [`confium_free`].
#[unsafe(no_mangle)]
pub extern "C" fn confium_gg18_sign(
    shares_flat: *const u8,
    shares_flat_len: usize,
    share_count: u32,
    threshold: u32,
    message: *const u8,
    message_len: usize,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if shares_flat.is_null() && shares_flat_len > 0 {
        return ERR_CORRUPT_SHARE;
    }
    if message.is_null() && message_len > 0 {
        return ERR_PROTOCOL;
    }
    let flat = c_slice(shares_flat, shares_flat_len);
    let msg = c_slice(message, message_len);
    let shares = match decode_shares(flat, share_count) {
        Ok(shares) => shares,
        Err(rc) => return rc,
    };
    match gg18_sign(&shares, threshold, msg) {
        Ok(sig) => write_out(sig, out_buf, out_len),
        Err(err) => map_error(&err, GG18_BAD_SHARE),
    }
}

/// Free a buffer allocated by any `confium_*` bridge function.
///
/// Passing a null pointer is a no-op.
///
/// # Safety
///
/// `ptr` must be a pointer previously returned by a bridge function, or null.
#[unsafe(no_mangle)]
pub extern "C" fn confium_free(ptr: *mut c_void) {
    if ptr.is_null() {
        return;
    }
    unsafe { free_c_buffer(ptr as *mut u8) };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_envelope(env: &[u8]) -> (Vec<Vec<u8>>, Vec<u8>) {
        let count = u32::from_be_bytes(env[0..4].try_into().unwrap()) as usize;
        let mut off = 4;
        let mut shares = Vec::new();
        for _ in 0..count {
            let len = u32::from_be_bytes(env[off..off + 4].try_into().unwrap()) as usize;
            off += 4;
            shares.push(env[off..off + len].to_vec());
            off += len;
        }
        (shares, env[off..].to_vec())
    }

    fn flatten(shares: &[Vec<u8>]) -> Vec<u8> {
        let mut flat = Vec::new();
        for s in shares {
            flat.extend_from_slice(&(s.len() as u32).to_be_bytes());
            flat.extend_from_slice(s);
        }
        flat
    }

    #[test]
    fn cmp20_keygen_envelope_and_sign() {
        let mut buf: *mut u8 = ptr::null_mut();
        let mut len = 0usize;
        assert_eq!(confium_cmp20_keygen(2, 3, &mut buf, &mut len), 0);
        let env = unsafe { slice::from_raw_parts(buf, len) }.to_vec();
        confium_free(buf as *mut c_void);
        let (shares, pk) = parse_envelope(&env);
        assert_eq!(shares.len(), 3);
        assert_eq!(pk.len(), 33);

        let flat = flatten(&shares[..2]);
        let msg = b"hello from the go bridge";
        let mut sig_buf: *mut u8 = ptr::null_mut();
        let mut sig_len = 0usize;
        assert_eq!(
            confium_cmp20_sign(
                flat.as_ptr(),
                flat.len(),
                2,
                2,
                msg.as_ptr(),
                msg.len(),
                &mut sig_buf,
                &mut sig_len,
            ),
            0
        );
        assert_eq!(sig_len, 64);
        confium_free(sig_buf as *mut c_void);
    }

    #[test]
    fn gg18_keygen_envelope_and_sign() {
        let mut buf: *mut u8 = ptr::null_mut();
        let mut len = 0usize;
        assert_eq!(confium_gg18_keygen(2, 3, &mut buf, &mut len), 0);
        let env = unsafe { slice::from_raw_parts(buf, len) }.to_vec();
        confium_free(buf as *mut c_void);
        let (shares, pk) = parse_envelope(&env);
        assert_eq!(shares.len(), 3);
        assert_eq!(pk.len(), 33);

        let flat = flatten(&shares[..2]);
        let msg = b"hello gg18";
        let mut sig_buf: *mut u8 = ptr::null_mut();
        let mut sig_len = 0usize;
        assert_eq!(
            confium_gg18_sign(
                flat.as_ptr(),
                flat.len(),
                2,
                2,
                msg.as_ptr(),
                msg.len(),
                &mut sig_buf,
                &mut sig_len,
            ),
            0
        );
        assert_eq!(sig_len, 64);
        confium_free(sig_buf as *mut c_void);
    }

    #[test]
    fn threshold_exceeding_party_count_maps_to_minus_one() {
        let mut buf: *mut u8 = ptr::null_mut();
        let mut len = 0usize;
        assert_eq!(
            confium_cmp20_keygen(4, 3, &mut buf, &mut len),
            ERR_THRESHOLD
        );
    }

    #[test]
    fn corrupt_share_blob_maps_to_minus_two() {
        let mut buf: *mut u8 = ptr::null_mut();
        let mut len = 0usize;
        assert_eq!(confium_cmp20_keygen(2, 3, &mut buf, &mut len), 0);
        let env = unsafe { slice::from_raw_parts(buf, len) }.to_vec();
        confium_free(buf as *mut c_void);
        let (mut shares, _) = parse_envelope(&env);
        shares[0].fill(0xAA);
        let flat = flatten(&shares[..2]);
        let msg = b"x";
        let mut sig_buf: *mut u8 = ptr::null_mut();
        let mut sig_len = 0usize;
        assert_eq!(
            confium_cmp20_sign(
                flat.as_ptr(),
                flat.len(),
                2,
                2,
                msg.as_ptr(),
                msg.len(),
                &mut sig_buf,
                &mut sig_len,
            ),
            ERR_CORRUPT_SHARE
        );
    }

    #[test]
    fn free_null_is_noop() {
        confium_free(ptr::null_mut());
    }
}

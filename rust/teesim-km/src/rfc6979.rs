// Deterministic ECDSA (RFC 6979) over P-256 / SHA-256, for patch-mode leaf signing.
//
// The reference implementation of this module's patch path (TrickyStoreOSS) signs the re-rooted
// leaf with `ECDSASigner` + `HMacDSAKCalculator`: the nonce is derived from the private scalar and
// the message, not drawn from the RNG, so re-attesting the same key twice yields the same
// signature. BoringSSL's ECDSA signs with a fresh random nonce every call, which makes a
// re-attested leaf's signature differ run to run and breaks the immutability check the detection
// suite runs over a key's chain (Honeypot A7 anchors the leaf and its signature).
//
// This module implements RFC 6979 §3.2 on the key the TA already holds: HMAC-DRBG over the same
// BoringSSL HMAC the crypto backend uses, scalar arithmetic on BoringSSL big numbers, and point
// multiplication on the P-256 group — all through `openssl-sys`, the FFI binding the backend is
// built against (the high-level `openssl` crate cannot be linked here: it wants the system libssl,
// and this static library resolves BoringSSL at runtime inside keystore2).
//
// The private key is the SEC1 `ECPrivateKey` the kmr-ta key wraps; the result is the DER
// `SEQUENCE { r, s }` a certificate's signature BIT STRING carries, low-S normalised so the
// encoding is unique.

// The casts below narrow to the `c_int` widths the openssl-sys FFI declares. Every value is a
// fixed 32-byte length or a pointer-sized count bounded by it, so none can lose bits; the crate's
// default `warn` would still flag them, and there is nothing to do about the FFI signature.
#![allow(clippy::cast_possible_truncation, clippy::cast_sign_loss, clippy::cast_possible_wrap)]

use crate::OpError;
use kmr_common::crypto::{hmac, Hmac, Sha256};
use kmr_crypto_boring::{hmac::BoringHmac, sha256::BoringSha256};
use kmr_wire::keymint::Digest;
use openssl_sys as ffi;
use sec1::EcPrivateKey;
use x509_cert::der::Decode;

/// Local (non-TA) failure code, matching `resign::ERR`.
const ERR: i32 = -1000;

fn err(msg: &str) -> OpError {
    OpError { code: ERR, msg: format!("rfc6979: {msg}") }
}

/// The 32 bytes every `int2octets` / `bits2octets` / HMAC block produces for P-256 + SHA-256.
const QLEN_BYTES: usize = 32;

// --- BoringSSL big-number and EC wrappers (openssl-sys, bindgen-generated) -------------------

/// A `BN_CTX`, the scratch space the BN mod operations and EC point arithmetic require.
struct Ctx(*mut ffi::BN_CTX);

impl Ctx {
    fn new() -> Result<Self, OpError> {
        let p = unsafe { ffi::BN_CTX_new() };
        if p.is_null() {
            Err(err("BN_CTX_new"))
        } else {
            Ok(Self(p))
        }
    }
}

impl Drop for Ctx {
    fn drop(&mut self) {
        // Safety: `self.0` came from BN_CTX_new and is owned.
        unsafe { ffi::BN_CTX_free(self.0) };
    }
}

/// A `BIGNUM`, owned.
struct Bn(*mut ffi::BIGNUM);

impl Bn {
    fn new() -> Result<Self, OpError> {
        let p = unsafe { ffi::BN_new() };
        if p.is_null() {
            Err(err("BN_new"))
        } else {
            Ok(Self(p))
        }
    }

    fn from_be(bytes: &[u8]) -> Result<Self, OpError> {
        let b = Self::new()?;
        // Safety: BN_bin2bn reads `bytes.len()` bytes from a valid slice and writes into the fresh
        // `b.0` (which it owns on failure too, so the Drop here is the single release).
        let rc = unsafe { ffi::BN_bin2bn(bytes.as_ptr(), bytes.len() as _, b.0) };
        if rc.is_null() {
            Err(err("BN_bin2bn"))
        } else {
            Ok(b)
        }
    }

    fn dup(&self) -> Result<Self, OpError> {
        let p = unsafe { ffi::BN_dup(self.0) };
        if p.is_null() {
            Err(err("BN_dup"))
        } else {
            Ok(Self(p))
        }
    }

    /// `self` as exactly `len` big-endian bytes. The value must fit; BN_bn2binpad reports -1 when
    /// it does not.
    fn to_be(&self, len: usize) -> Result<Vec<u8>, OpError> {
        let mut buf = vec![0u8; len];
        let n = unsafe { ffi::BN_bn2binpad(self.0, buf.as_mut_ptr(), len as _) };
        if n < 0 || n as usize != len {
            Err(err("BN_bn2binpad: value does not fit"))
        } else {
            Ok(buf)
        }
    }

    fn nnmod(&self, m: &Bn, ctx: &Ctx) -> Result<Bn, OpError> {
        let r = Bn::new()?;
        // Safety: all four pointers are owned live BNs / BN_CTX; the result lands in `r`.
        if unsafe { ffi::BN_nnmod(r.0, self.0, m.0, ctx.0) } != 1 {
            return Err(err("BN_nnmod"));
        }
        Ok(r)
    }

    fn mod_add(&self, other: &Bn, m: &Bn, ctx: &Ctx) -> Result<Bn, OpError> {
        let r = Bn::new()?;
        if unsafe { ffi::BN_mod_add(r.0, self.0, other.0, m.0, ctx.0) } != 1 {
            return Err(err("BN_mod_add"));
        }
        Ok(r)
    }

    fn mod_sub(&self, other: &Bn, m: &Bn, ctx: &Ctx) -> Result<Bn, OpError> {
        let r = Bn::new()?;
        if unsafe { ffi::BN_mod_sub(r.0, self.0, other.0, m.0, ctx.0) } != 1 {
            return Err(err("BN_mod_sub"));
        }
        Ok(r)
    }

    fn mod_mul(&self, other: &Bn, m: &Bn, ctx: &Ctx) -> Result<Bn, OpError> {
        let r = Bn::new()?;
        if unsafe { ffi::BN_mod_mul(r.0, self.0, other.0, m.0, ctx.0) } != 1 {
            return Err(err("BN_mod_mul"));
        }
        Ok(r)
    }

    /// The multiplicative inverse of `self` mod `m`, or an error when none exists (`self` not
    /// coprime with `m` — the nonce loop rejects `k` sharing a factor with the order).
    fn mod_inverse(&self, m: &Bn, ctx: &Ctx) -> Result<Bn, OpError> {
        let r = Bn::new()?;
        // Safety: as above; BN_mod_inverse writes into `r` and returns `r` on success.
        let rc = unsafe { ffi::BN_mod_inverse(r.0, self.0, m.0, ctx.0) };
        if rc.is_null() {
            Err(err("BN_mod_inverse"))
        } else {
            Ok(r)
        }
    }

    /// `self >> 1`, for the low-S half-order.
    fn rshift1(&self) -> Result<Bn, OpError> {
        let r = Bn::new()?;
        if unsafe { ffi::BN_rshift1(r.0, self.0) } != 1 {
            return Err(err("BN_rshift1"));
        }
        Ok(r)
    }

    fn cmp(&self, other: &Bn) -> core::cmp::Ordering {
        // Safety: BN_cmp reads both operands; the sign is the ordering.
        let rc = unsafe { ffi::BN_cmp(self.0, other.0) };
        rc.cmp(&0)
    }

    fn is_zero(&self) -> bool {
        // Safety: BN_is_zero reads the operand.
        let rc = unsafe { ffi::BN_is_zero(self.0) };
        rc == 1
    }
}

impl Drop for Bn {
    fn drop(&mut self) {
        // Safety: `self.0` came from BN_new / BN_bin2bn / BN_dup and is owned.
        unsafe { ffi::BN_free(self.0) };
    }
}

/// P-256 domain parameters (SEC 2 §2.4.2 / FIPS 186-4 D.1.2.3), hard-coded so the group does not
/// depend on the curve being registered by name in the backend (which would need a NID constant
/// from a header the bindgen build does not promise to surface).
const P256_P: &str = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff";
const P256_A: &str = "ffffffff00000001000000000000000000000000fffffffffffffffffffffffc";
const P256_B: &str = "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b";
const P256_N: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
const P256_GX: &str = "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";
const P256_GY: &str = "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";

/// A big number from its hex digits (the constants above).
fn bn_from_hex(s: &str) -> Result<Bn, OpError> {
    if s.len() % 2 != 0 {
        return Err(err("odd-length hex constant"));
    }
    let bytes: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16))
        .collect::<Result<Vec<u8>, _>>()
        .map_err(|_| err("bad hex constant"))?;
    Bn::from_be(&bytes)
}

/// The P-256 group, owned, with its order and generator installed.
struct Group(*mut ffi::EC_GROUP);

impl Group {
    fn p256(ctx: &Ctx) -> Result<(Self, Bn), OpError> {
        let p = bn_from_hex(P256_P)?;
        let a = bn_from_hex(P256_A)?;
        let b = bn_from_hex(P256_B)?;
        let n = bn_from_hex(P256_N)?;
        let gx = bn_from_hex(P256_GX)?;
        let gy = bn_from_hex(P256_GY)?;
        // Safety: the four scalars are live BNs and `ctx` a live BN_CTX; BoringSSL copies what it
        // keeps and returns a new group (or null).
        let raw = unsafe { ffi::EC_GROUP_new_curve_GFp(p.0, a.0, b.0, ctx.0) };
        if raw.is_null() {
            return Err(err("EC_GROUP_new_curve_GFp"));
        }
        let group = Self(raw);
        // Install the generator so EC_POINT_mul's k·G path has one: a group built from the curve
        // equation alone carries no base point or order.
        let gen = Point::new(&group)?;
        if unsafe { ffi::EC_POINT_set_affine_coordinates_GFp(group.0, gen.0, gx.0, gy.0, ctx.0) }
            != 1
        {
            return Err(err("EC_POINT_set_affine_coordinates_GFp"));
        }
        let one = Bn::from_be(&[1u8])?;
        // Safety: `gen` is on the group and verified; BoringSSL takes its own references.
        if unsafe { ffi::EC_GROUP_set_generator(group.0, gen.0, n.0, one.0) } != 1 {
            return Err(err("EC_GROUP_set_generator"));
        }
        Ok((group, n))
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        // Safety: `self.0` came from EC_GROUP_new_curve_GFp and is owned.
        unsafe { ffi::EC_GROUP_free(self.0) };
    }
}

/// An `EC_POINT`, owned.
struct Point(*mut ffi::EC_POINT);

impl Point {
    fn new(group: &Group) -> Result<Self, OpError> {
        let p = unsafe { ffi::EC_POINT_new(group.0) };
        if p.is_null() {
            Err(err("EC_POINT_new"))
        } else {
            Ok(Self(p))
        }
    }

    /// `self = k · G` on `group`.
    fn mul_generator(&mut self, group: &Group, k: &Bn, ctx: &Ctx) -> Result<(), OpError> {
        // Safety: `self.0` is a point on `group`, `k.0` a scalar, the generator a borrowed point of
        // `group`, and `ctx.0` the scratch context; BoringSSL writes only into `self.0`.
        let rc = unsafe {
            ffi::EC_POINT_mul(
                group.0,
                self.0,
                k.0,
                ffi::EC_GROUP_get0_generator(group.0),
                core::ptr::null_mut(),
                ctx.0,
            )
        };
        if rc != 1 {
            return Err(err("EC_POINT_mul"));
        }
        Ok(())
    }

    /// The affine x coordinate, for `r = x mod n`.
    fn affine_x(&self, group: &Group, ctx: &Ctx) -> Result<Bn, OpError> {
        let x = Bn::new()?;
        let y = Bn::new()?;
        // Safety: x and y are fresh output slots; BoringSSL writes the affine coordinates there.
        if unsafe { ffi::EC_POINT_get_affine_coordinates_GFp(group.0, self.0, x.0, y.0, ctx.0) } != 1 {
            return Err(err("EC_POINT_get_affine_coordinates_GFp"));
        }
        Ok(x)
    }
}

impl Drop for Point {
    fn drop(&mut self) {
        // Safety: `self.0` came from EC_POINT_new and is owned.
        unsafe { ffi::EC_POINT_free(self.0) };
    }
}

// --- HMAC-SHA-256 and SHA-256 through the crypto backend -------------------------------------

fn sha256(msg: &[u8]) -> Result<[u8; QLEN_BYTES], OpError> {
    BoringSha256.hash(msg).map_err(|e| err(&format!("sha256: {e:?}")))
}

/// HMAC-SHA-256 over the concatenation of `parts`, keyed by `key`.
fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Result<Vec<u8>, OpError> {
    let mut op = BoringHmac
        .begin(hmac::Key(key.to_vec()).into(), Digest::Sha256)
        .map_err(|e| err(&format!("hmac begin: {e:?}")))?;
    for p in parts {
        op.update(*p).map_err(|e| err(&format!("hmac update: {e:?}")))?;
    }
    op.finish().map_err(|e| err(&format!("hmac finish: {e:?}")))
}

// --- the signature ---------------------------------------------------------------------------

/// One parsed DER TLV: its tag bytes, its value bytes, and the total encoded length.
struct Tlv<'a> {
    tag: &'a [u8],
    value: &'a [u8],
    total: usize,
}

/// Parse the leading DER TLV of `input`, supporting multi-byte tags and long-form lengths.
fn tlv_read(input: &[u8]) -> Option<Tlv<'_>> {
    if input.is_empty() {
        return None;
    }
    let mut i = 1;
    if input[0] & 0x1f == 0x1f {
        loop {
            let b = *input.get(i)?;
            i += 1;
            if b & 0x80 == 0 {
                break;
            }
        }
    }
    let tag = &input[..i];
    let l0 = *input.get(i)?;
    i += 1;
    let len = if l0 & 0x80 == 0 {
        l0 as usize
    } else {
        let n = (l0 & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let mut v = 0usize;
        for _ in 0..n {
            v = (v << 8) | *input.get(i)? as usize;
            i += 1;
        }
        v
    };
    let end = i.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some(Tlv { tag, value: &input[i..end], total: end })
}

/// The SEC1 `ECPrivateKey` inside a PKCS#8 `PrivateKeyInfo` wrapper when `der` is one.
///
/// `PrivateKeyInfo ::= SEQUENCE { version INTEGER, privateKeyAlgorithm AlgorithmIdentifier,
/// privateKey OCTET STRING, … }` — the SEC1 key is the content of that OCTET STRING. The two
/// fields before it are skipped by position; a keybox whose EC key is wrapped this way (the WebUI
/// inspector flags it as PKCS#8) must still sign deterministically, or a re-attested leaf's
/// signature would be a fresh random one and A7's anchor would move.
fn pkcs8_inner_sec1(der: &[u8]) -> Option<Vec<u8>> {
    let top = tlv_read(der)?;
    if top.tag != [0x30] {
        return None;
    }
    let mut rest = top.value;
    for _ in 0..2 {
        let e = tlv_read(rest)?;
        rest = &rest[e.total..];
    }
    let key = tlv_read(rest)?;
    if key.tag != [0x04] {
        return None;
    }
    Some(key.value.to_vec())
}

/// The raw private scalar bytes for `der`, which may be SEC1 DER, PKCS#8 DER wrapping one, or — as a
/// last resort — a bare 32-byte scalar with no DER at all. `None` when none of the three read.
fn private_scalar_bytes(der: &[u8]) -> Option<Vec<u8>> {
    if let Ok(k) = EcPrivateKey::from_der(der) {
        return Some(k.private_key.to_vec());
    }
    if let Some(inner) = pkcs8_inner_sec1(der) {
        if let Ok(k) = EcPrivateKey::from_der(&inner) {
            return Some(k.private_key.to_vec());
        }
    }
    if der.len() == QLEN_BYTES {
        return Some(der.to_vec());
    }
    None
}

/// The raw private scalar from the SEC1 `ECPrivateKey`, normalised to exactly 32 bytes: SEC1 gives
/// the scalar's big-endian bytes with no padding guarantee (a leading zero byte may be present or
/// absent), and a key that carries its public point sometimes prefixes that point with `0x04`.
fn normalize_scalar(raw: &[u8]) -> Result<[u8; QLEN_BYTES], OpError> {
    let mut b = raw;
    if b.len() == QLEN_BYTES + 1 && b[0] == 0x04 {
        b = &b[1..];
    }
    let first_nonzero = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    let body = &b[first_nonzero..];
    if body.len() > QLEN_BYTES {
        return Err(err("EC private scalar is wider than 256 bits"));
    }
    let mut out = [0u8; QLEN_BYTES];
    out[QLEN_BYTES - body.len()..].copy_from_slice(body);
    Ok(out)
}

/// A positive `INTEGER` in DER, minimally encoded from a 32-byte value.
fn der_int(v: &Bn) -> Result<Vec<u8>, OpError> {
    let fixed = v.to_be(QLEN_BYTES)?;
    let mut i = 0;
    // Minimal encoding: strip the leading zeros the fixed width added, keeping at least one byte.
    while i + 1 < fixed.len() && fixed[i] == 0 {
        i += 1;
    }
    let body = &fixed[i..];
    let mut out = Vec::with_capacity(body.len() + 3);
    out.push(0x02); // INTEGER
    // A leading 0x00 keeps the value positive when the top bit is set.
    let len = body.len() + usize::from(body[0] & 0x80 != 0);
    out.push(u8::try_from(len).map_err(|_| err("DER integer length"))?);
    if body[0] & 0x80 != 0 {
        out.push(0x00);
    }
    out.extend_from_slice(body);
    Ok(out)
}

/// The low-S normalisation plus DER `SEQUENCE { r, s }` encoding.
fn encode_sig(r: &Bn, s: &Bn, n: &Bn, ctx: &Ctx) -> Result<Vec<u8>, OpError> {
    // ECDSA signatures are malleable — (r, s) and (r, n − s) both verify — so normalising to the
    // lower half is what makes the signature unique for a given nonce and message. The Java
    // reference signer does the same, and a byte-stable signature is the point of all this.
    let half = n.rshift1()?;
    let s = if s.cmp(&half) == core::cmp::Ordering::Greater {
        n.mod_sub(s, n, ctx)?
    } else {
        s.dup()?
    };
    let r_der = der_int(r)?;
    let s_der = der_int(&s)?;
    let body_len = r_der.len() + s_der.len();
    let mut out = Vec::with_capacity(body_len + 2);
    out.push(0x30); // SEQUENCE
    out.push(u8::try_from(body_len).map_err(|_| err("DER sequence length"))?);
    out.extend_from_slice(&r_der);
    out.extend_from_slice(&s_der);
    Ok(out)
}

/// Deterministic ECDSA (RFC 6979, §3.2) over P-256/SHA-256 of `msg` with the SEC1 `ECPrivateKey` in
/// `d_pkcs8`; returns the DER-encoded signature.
///
/// `qlen = 256` (the P-256 order) and `hlen = 256` (SHA-256), so every `int2octets` / `bits2octets`
/// is exactly 32 bytes and one HMAC block yields a whole candidate `k` — the general case's loop
/// over blocks collapses to a single step here.
pub(crate) fn ecdsa_p256_sha256_der(d_pkcs8: &[u8], msg: &[u8]) -> Result<Vec<u8>, OpError> {
    let key = private_scalar_bytes(d_pkcs8).ok_or_else(|| {
        err("parse EC private key: not SEC1 DER, PKCS#8 DER, or a 32-byte scalar")
    })?;
    let ctx = Ctx::new()?;
    let (group, n) = Group::p256(&ctx)?;

    let d = Bn::from_be(&normalize_scalar(&key)?)?;

    // h1 = H(m); RFC 6979 uses it reduced mod q (bits2octets).
    let h = sha256(msg)?;
    let h1 = Bn::from_be(&h)?.nnmod(&n, &ctx)?;
    let h1_octets = h1.to_be(QLEN_BYTES)?;
    let d_octets = d.to_be(QLEN_BYTES)?;

    // HMAC-DRBG: K = 0x00…00, V = 0x01…01, then the two seedings of §3.2 steps a–c.
    let mut k_bytes = [0u8; QLEN_BYTES];
    let mut v_bytes = [0x01u8; QLEN_BYTES];

    let seeded = hmac_sha256(&k_bytes, &[&v_bytes, &[0x00], &d_octets, &h1_octets])?;
    k_bytes.copy_from_slice(&seeded);
    let next_v = hmac_sha256(&k_bytes, &[&v_bytes])?;
    v_bytes.copy_from_slice(&next_v);
    let seeded = hmac_sha256(&k_bytes, &[&v_bytes, &[0x01], &d_octets, &h1_octets])?;
    k_bytes.copy_from_slice(&seeded);
    let next_v = hmac_sha256(&k_bytes, &[&v_bytes])?;
    v_bytes.copy_from_slice(&next_v);

    // The candidate loop of §3.2 step h: a candidate `k` is rejected when it is 0 or ≥ q, and a
    // signature is rejected when r or s is 0; either advances the DRBG and tries again.
    loop {
        // T = the leftmost qlen bits of the DRBG's output; with qlen = 256 one block is enough.
        let mut t = Vec::with_capacity(QLEN_BYTES);
        while t.len() < QLEN_BYTES {
            let next_v = hmac_sha256(&k_bytes, &[&v_bytes])?;
            v_bytes.copy_from_slice(&next_v);
            t.extend_from_slice(&v_bytes);
        }
        let k = Bn::from_be(&t[..QLEN_BYTES])?;
        if !k.is_zero() && k.cmp(&n) == core::cmp::Ordering::Less {
            // R = k · G; r = R.x mod n.
            let mut point = Point::new(&group)?;
            point.mul_generator(&group, &k, &ctx)?;
            let r = point.affine_x(&group, &ctx)?.nnmod(&n, &ctx)?;
            // s = k⁻¹ (h1 + r · d) mod n.
            let rd = r.mod_mul(&d, &n, &ctx)?;
            let sum = h1.mod_add(&rd, &n, &ctx)?;
            let k_inv = k.mod_inverse(&n, &ctx)?;
            let s = k_inv.mod_mul(&sum, &n, &ctx)?;
            if !r.is_zero() && !s.is_zero() {
                return encode_sig(&r, &s, &n, &ctx);
            }
        }
        // §3.2 step h.3: K = HMAC_K(V || 0x00); V = HMAC_K(V).
        let next_k = hmac_sha256(&k_bytes, &[&v_bytes, &[0x00]])?;
        k_bytes.copy_from_slice(&next_k);
        let next_v = hmac_sha256(&k_bytes, &[&v_bytes])?;
        v_bytes.copy_from_slice(&next_v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `OpError` has no Debug impl, so `Result::unwrap`/`expect` cannot name it: a test helper
    /// that panics with the message instead.
    fn ok<T>(r: Result<T, OpError>) -> T {
        match r {
            Ok(v) => v,
            Err(e) => panic!("rfc6979 test: {}", e.msg),
        }
    }

    fn from_hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    // RFC 6979, A.2.5: P-256, SHA-256, private key C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721,
    // message "sample".
    #[test]
    fn rfc6979_a2_5_sample() {
        // Build the SEC1 ECPrivateKey DER for that scalar: SEQUENCE { INTEGER 1, OCTET STRING (32) }.
        let d = from_hex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
        // SEQUENCE { INTEGER 1, OCTET STRING (32 bytes) }: 3 + 34 = 37 (0x25) bytes of content.
        let mut sec1 = vec![0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20];
        sec1.extend_from_slice(&d);
        let sig = ok(ecdsa_p256_sha256_der(&sec1, b"sample"));
        // Expected r, s (RFC 6979 A.2.5).
        let r = from_hex("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716");
        let s = from_hex("f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8");
        // r starts with 0xef, so the DER INTEGER carries a 0x00 pad and is 33 bytes.
        assert_eq!(ok(der_int(&ok(Bn::from_be(&r)))).len(), 33);
        // The signature must verify against the expected (r, s) up to low-S: compare the decoded
        // values by re-encoding.
        let (sig_r, sig_s) = decode_seq(&sig);
        let mut expect_s = s.clone();
        if &sig_s != &expect_s {
            // low-S may have flipped s to n − s.
            expect_s = n_minus(&expect_s);
            assert_eq!(sig_s, expect_s, "s neither s nor n−s");
        }
        assert_eq!(sig_r, r);
    }

    fn n_minus(v: &[u8]) -> Vec<u8> {
        // P-256 order minus v.
        let n = from_hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
        // Left-pad the minimally-encoded value back to 32 bytes.
        let mut padded = vec![0u8; 32];
        padded[32 - v.len()..].copy_from_slice(v);
        let v = &padded[..];
        let mut out = vec![0u8; 32];
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let mut d = i16::from(n[i]) - i16::from(v[i]) - borrow;
            if d < 0 {
                d += 256;
                borrow = 1;
            } else {
                borrow = 0;
            }
            out[i] = d as u8;
        }
        out
    }

    fn decode_seq(sig: &[u8]) -> (Vec<u8>, Vec<u8>) {
        // Minimal DER reader for SEQUENCE { INTEGER, INTEGER }.
        assert_eq!(sig[0], 0x30);
        let mut i = 2;
        let read_int = |i: &mut usize| -> Vec<u8> {
            assert_eq!(sig[*i], 0x02);
            *i += 1;
            let len = sig[*i] as usize;
            *i += 1;
            let v = sig[*i..*i + len].to_vec();
            *i += len;
            let mut j = 0;
            while j + 1 < v.len() && v[j] == 0 {
                j += 1;
            }
            v[j..].to_vec()
        };
        let r = read_int(&mut i);
        let s = read_int(&mut i);
        (r, s)
    }
}
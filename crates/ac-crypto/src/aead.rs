//! XChaCha20-Poly1305（§4.5）
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::RngCore;

pub fn seal(key: &[u8; 32], aad: &[u8], pt: &[u8]) -> crate::Result<([u8; 24], Vec<u8>)> {
    let mut nonce = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let ct = XChaCha20Poly1305::new(key.into())
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: &pad(pt), aad })
        .map_err(|_| crate::CryptoError::Aead)?;
    Ok((nonce, ct))
}

pub fn open(
    key: &[u8; 32],
    aad: &[u8],
    nonce: &[u8; 24],
    ct: &[u8],
) -> crate::Result<zeroize::Zeroizing<Vec<u8>>> {
    let pt = XChaCha20Poly1305::new(key.into())
        .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad })
        .map_err(|_| crate::CryptoError::Aead)?;
    unpad(pt).map(zeroize::Zeroizing::new)
}

/// 补齐到 256B 倍数：[len:u32 BE][data][0..]
fn pad(pt: &[u8]) -> Vec<u8> {
    let n = 4 + pt.len();
    let mut v = Vec::with_capacity(n.div_ceil(256) * 256);
    v.extend_from_slice(&(pt.len() as u32).to_be_bytes());
    v.extend_from_slice(pt);
    v.resize(n.div_ceil(256) * 256, 0);
    v
}
fn unpad(mut v: Vec<u8>) -> crate::Result<Vec<u8>> {
    if v.len() < 4 {
        return Err(crate::CryptoError::Aead);
    }
    let n = u32::from_be_bytes(v[..4].try_into().unwrap()) as usize;
    if 4 + n > v.len() {
        return Err(crate::CryptoError::Aead);
    }
    v.drain(..4);
    v.truncate(n);
    Ok(v)
}

#[cfg(test)]
mod tests {
    #[test]
    fn roundtrip() {
        let k = [7u8; 32];
        let (n, c) = super::seal(&k, b"hdr", b"hello").unwrap();
        assert_eq!(&*super::open(&k, b"hdr", &n, &c).unwrap(), b"hello");
        assert!(super::open(&k, b"bad", &n, &c).is_err());
    }
}

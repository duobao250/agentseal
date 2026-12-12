//! 两两握手 Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s（§4.3）
use snow::{Builder, HandshakeState, TransportState};

pub const NOISE_PATTERN: &str = "Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s";

pub struct Handshake {
    hs: HandshakeState,
}

impl Handshake {
    fn builder<'a>(static_key: &'a [u8], psk: &'a [u8; 32]) -> crate::Result<Builder<'a>> {
        let b = Builder::new(
            NOISE_PATTERN
                .parse()
                .map_err(|e: snow::Error| crate::CryptoError::Handshake(e.to_string()))?,
        );
        Ok(b.local_private_key(static_key).psk(3, psk))
    }
    pub fn initiator(static_key: &[u8], psk: &[u8; 32]) -> crate::Result<Self> {
        Ok(Self {
            hs: Self::builder(static_key, psk)?
                .build_initiator()
                .map_err(|e| crate::CryptoError::Handshake(e.to_string()))?,
        })
    }
    pub fn responder(static_key: &[u8], psk: &[u8; 32]) -> crate::Result<Self> {
        Ok(Self {
            hs: Self::builder(static_key, psk)?
                .build_responder()
                .map_err(|e| crate::CryptoError::Handshake(e.to_string()))?,
        })
    }
    pub fn write(&mut self, payload: &[u8]) -> crate::Result<Vec<u8>> {
        let mut buf = vec![0u8; 65535];
        let n = self
            .hs
            .write_message(payload, &mut buf)
            .map_err(|e| crate::CryptoError::Handshake(e.to_string()))?;
        buf.truncate(n);
        Ok(buf)
    }
    pub fn read(&mut self, msg: &[u8]) -> crate::Result<Vec<u8>> {
        let mut buf = vec![0u8; 65535];
        let n = self
            .hs
            .read_message(msg, &mut buf)
            .map_err(|e| crate::CryptoError::Handshake(e.to_string()))?;
        buf.truncate(n);
        Ok(buf)
    }
    /// 握手哈希，用于 Ed25519 身份签名绑定
    pub fn handshake_hash(&self) -> Vec<u8> {
        self.hs.get_handshake_hash().to_vec()
    }
    /// 对端 Noise 静态公钥（身份绑定校验用）
    pub fn remote_static(&self) -> Option<Vec<u8>> {
        self.hs.get_remote_static().map(|s| s.to_vec())
    }
    pub fn is_finished(&self) -> bool {
        self.hs.is_handshake_finished()
    }
    pub fn into_transport(self) -> crate::Result<TransportState> {
        self.hs
            .into_transport_mode()
            .map_err(|e| crate::CryptoError::Handshake(e.to_string()))
    }
}

pub fn generate_static_key() -> zeroize::Zeroizing<Vec<u8>> {
    let kp = Builder::new(NOISE_PATTERN.parse().unwrap())
        .generate_keypair()
        .unwrap();
    zeroize::Zeroizing::new(kp.private)
}

//! 信任库（§8）：记住见过的对端，重启后保留 verified 标记。
//! AgentID 由公钥哈希得出，同一 AgentID 不可能换公钥；这里仍保存指纹，读取时校验文件未被改动。
use ac_crypto::identity::TrustLevel;
use ac_proto::AgentId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Record {
    pub fingerprint: String,
    pub verified: bool,
    pub first_seen: i64,
}

#[derive(Default, Serialize, Deserialize)]
struct Data {
    peers: BTreeMap<String, Record>,
}

pub struct TrustStore {
    path: PathBuf,
    data: Data,
}

impl TrustStore {
    pub fn open(path: impl Into<PathBuf>) -> std::io::Result<Self> {
        let path = path.into();
        let data = match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Data::default(),
            Err(e) => return Err(e),
        };
        Ok(Self { path, data })
    }

    /// 首次见到 → 记录为 Tofu；之前已核验 → Verified；指纹对不上 → Unknown（交给上层告警）
    pub fn observe(&mut self, id: &AgentId, fingerprint: &str) -> TrustLevel {
        match self.data.peers.get(&id.0) {
            Some(r) if r.fingerprint != fingerprint => TrustLevel::Unknown,
            Some(r) if r.verified => TrustLevel::Verified,
            Some(_) => TrustLevel::Tofu,
            None => {
                self.data.peers.insert(
                    id.0.clone(),
                    Record {
                        fingerprint: fingerprint.to_string(),
                        verified: false,
                        first_seen: crate::envelope::unix_now(),
                    },
                );
                let _ = self.save();
                TrustLevel::Tofu
            }
        }
    }

    pub fn set_verified(&mut self, id: &AgentId, fingerprint: &str) -> std::io::Result<()> {
        let r = self
            .data
            .peers
            .entry(id.0.clone())
            .or_insert_with(|| Record {
                fingerprint: fingerprint.to_string(),
                verified: false,
                first_seen: crate::envelope::unix_now(),
            });
        r.fingerprint = fingerprint.to_string();
        r.verified = true;
        self.save()
    }

    pub fn get(&self, id: &AgentId) -> Option<&Record> {
        self.data.peers.get(&id.0)
    }

    fn save(&self) -> std::io::Result<()> {
        if let Some(d) = self.path.parent() {
            std::fs::create_dir_all(d)?;
        }
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(&self.data)?)?;
        std::fs::rename(&tmp, &self.path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tofu_then_verified_persists() {
        let p = std::env::temp_dir().join(format!("ac-trust-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let id = AgentId("peer1".into());
        let mut t = TrustStore::open(&p).unwrap();
        assert_eq!(t.observe(&id, "fp-a"), TrustLevel::Tofu);
        t.set_verified(&id, "fp-a").unwrap();
        let mut t2 = TrustStore::open(&p).unwrap();
        assert_eq!(t2.observe(&id, "fp-a"), TrustLevel::Verified);
        assert_eq!(t2.observe(&id, "fp-b"), TrustLevel::Unknown);
        let _ = std::fs::remove_file(&p);
    }
}

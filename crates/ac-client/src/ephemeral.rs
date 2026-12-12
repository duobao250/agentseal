//! 阅后即焚（§9）：明文仅驻内存，到期清零
use ac_proto::{Ephemeral, EphemeralStart, Payload};
use std::collections::HashMap;
use std::time::{Duration, Instant};
use uuid::Uuid;
use zeroize::Zeroizing;

struct Entry {
    data: Zeroizing<Vec<u8>>,
    policy: Ephemeral,
    reads: u32,
    deadline: Option<Instant>,
}

#[derive(Default)]
pub struct Vault {
    items: HashMap<Uuid, Entry>,
}

impl Vault {
    pub fn insert(&mut self, p: &Payload, plaintext: Zeroizing<Vec<u8>>) {
        let Some(pol) = p.ephemeral.clone() else {
            return;
        };
        let deadline = matches!(pol.start, EphemeralStart::OnSend)
            .then(|| Instant::now() + Duration::from_secs(pol.ttl_s as u64));
        self.items.insert(
            p.id,
            Entry {
                data: plaintext,
                policy: pol,
                reads: 0,
                deadline,
            },
        );
    }

    /// 读取一次；超过 max_reads 或过期返回 None
    pub fn read(&mut self, id: &Uuid) -> Option<Zeroizing<Vec<u8>>> {
        self.sweep();
        let e = self.items.get_mut(id)?;
        if e.deadline.is_none() {
            e.deadline = Some(Instant::now() + Duration::from_secs(e.policy.ttl_s as u64));
        }
        e.reads += 1;
        let out = Zeroizing::new(e.data.to_vec());
        if e.reads >= e.policy.max_reads {
            self.items.remove(id);
        }
        Some(out)
    }

    /// 清理过期项，返回被销毁的 ID（用于发送 Destroyed 回执）
    pub fn sweep(&mut self) -> Vec<Uuid> {
        let now = Instant::now();
        let dead: Vec<Uuid> = self
            .items
            .iter()
            .filter(|(_, e)| e.deadline.is_some_and(|d| d <= now))
            .map(|(k, _)| *k)
            .collect();
        for k in &dead {
            self.items.remove(k);
        } // Zeroizing 在 drop 时清零
        dead
    }
}

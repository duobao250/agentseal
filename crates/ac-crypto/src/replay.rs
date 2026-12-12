//! 防重放：序号 + 64 位滑动窗口 + 时间窗（§4.6）
pub const MAX_SKEW_S: i64 = 300;

#[derive(Default)]
pub struct ReplayWindow {
    epoch: u32,
    max: Option<u64>,
    bitmap: u64,
}

impl ReplayWindow {
    pub fn check(&mut self, epoch: u32, seq: u64, ts: i64, now: i64) -> crate::Result<()> {
        if (now - ts).abs() > MAX_SKEW_S {
            return Err(crate::CryptoError::Replay);
        }
        if epoch > self.epoch {
            *self = Self {
                epoch,
                ..Default::default()
            };
        }
        if epoch < self.epoch {
            return Err(crate::CryptoError::Replay);
        }
        match self.max {
            None => {
                self.max = Some(seq);
                self.bitmap = 1;
            }
            Some(m) if seq > m => {
                let sh = seq - m;
                self.bitmap = if sh >= 64 { 1 } else { (self.bitmap << sh) | 1 };
                self.max = Some(seq);
            }
            Some(m) => {
                let d = m - seq;
                if d >= 64 || self.bitmap & (1 << d) != 0 {
                    return Err(crate::CryptoError::Replay);
                }
                self.bitmap |= 1 << d;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn rejects_dup() {
        let mut w = super::ReplayWindow::default();
        w.check(0, 1, 0, 0).unwrap();
        w.check(0, 3, 0, 0).unwrap();
        w.check(0, 2, 0, 0).unwrap();
        assert!(w.check(0, 2, 0, 0).is_err());
    }
}

//! Flipper Zero (STM32WB55RG CM4) hardware peer helpers moved into the engine
//! so any standalone `stm32-periph-wasm` consumer can boot Flipper Zero
//! without duplicating device logic in JS/TS.
//!
//! Includes:
//! - `Bq27220Gauge`: stateful I2C fuel gauge model @ `0x55`
//! - `patch_flipper_crypto_verify`: in-memory Thumb patch for Core2-absent
//!   `furi_hal_crypto_enclave_verify_key`
//! - `FLIPPER_KEYPINS`: active-low/active-high GPIO pin map

/// Canonical Flipper Zero keypad mapping: `(port_letter, pin_num, idle_level)`.
pub const FLIPPER_KEYPINS: &[(&str, u8, u8, bool)] = &[
    ("UP", b'B', 10, true),
    ("DOWN", b'C', 6, true),
    ("LEFT", b'B', 11, true),
    ("RIGHT", b'B', 12, true),
    ("OK", b'H', 3, false),
    ("BACK", b'C', 13, true),
];

/// Patch `furi_hal_crypto_enclave_verify_key` in memory to `movs r0, #0; bx lr`
/// for Flipper Zero 1.4/1.5-family firmwares running without Core2 M0+ crypto.
/// Returns `true` if the signature was found and patched.
pub fn patch_flipper_crypto_verify(firmware: &mut [u8]) -> bool {
    if firmware.len() <= 0x05000 {
        return false;
    }
    const LOAD_SIG: [u8; 16] = [
        0x06, 0x46, 0x30, 0xb3, 0x16, 0x4b, 0x1c, 0x70,
        0x16, 0x4c, 0x23, 0x68, 0x23, 0xf0, 0x01, 0x03,
    ];
    const VERIFY_SIG: [u8; 14] = [
        0x2d, 0xe9, 0xf0, 0x4f, 0x0e, 0x46, 0x85, 0xb0,
        0x07, 0x46, 0x18, 0xb9, 0x4f, 0xf0,
    ];
    let find_sig = |buf: &[u8], sig: &[u8], start: usize, end: usize| -> Option<usize> {
        if buf.len() < sig.len() || start >= buf.len() {
            return None;
        }
        let lim = end.min(buf.len() - sig.len());
        if start > lim {
            return None;
        }
        for i in start..=lim {
            if &buf[i..i + sig.len()] == sig {
                return Some(i);
            }
        }
        None
    };

    let Some(load_off) = find_sig(firmware, &LOAD_SIG, 0x03000, 0x09000) else {
        return false;
    };
    let Some(verify_off) = find_sig(firmware, &VERIFY_SIG, load_off, load_off + 0x400) else {
        return false;
    };
    firmware[verify_off] = 0x00;
    firmware[verify_off + 1] = 0x20; // movs r0, #0
    firmware[verify_off + 2] = 0x70;
    firmware[verify_off + 3] = 0x47; // bx lr
    true
}

/// Stateful BQ27220 I2C fuel gauge model @ `0x55`.
pub struct Bq27220Gauge {
    sec: u8,
    initcomp: bool,
    cfgupdate: bool,
    batt_id_byte: u8,
    last_control: u16,
    unseal_stage: u8,
    full_key_count: u8,
    df_addr: u16,
    df_selected: bool,
    pending_write: Option<(u16, Vec<u8>, u8, u8)>,
    df: Vec<u8>,
    regs: [u8; 128],
    ptr: u8,
}

impl Default for Bq27220Gauge {
    fn default() -> Self {
        let mut g = Self {
            sec: 3,
            initcomp: false,
            cfgupdate: false,
            batt_id_byte: 0x04,
            last_control: 0,
            unseal_stage: 0,
            full_key_count: 0,
            df_addr: 0,
            df_selected: false,
            pending_write: None,
            df: vec![0xff; 0x10000],
            regs: [0u8; 128],
            ptr: 0,
        };
        g.set16(0x06, 2981);   // 25.0 °C in 0.1 K
        g.set16(0x08, 3840);   // 3840 mV
        g.set16(0x0a, 0x0028); // Battery status
        g.set16(0x0c, 0);      // 0 mA
        g.set16(0x10, 1300);   // Remaining capacity mAh
        g.set16(0x12, 1300);   // Full charge capacity mAh
        g.set16(0x3c, 1300);   // Design capacity mAh
        g.set16(0x2a, 12);
        g.set16(0x2c, 75);     // 75% SOC
        g.set16(0x2e, 100);    // 100% SOH
        g
    }
}

impl Bq27220Gauge {
    pub fn new() -> Self {
        Self::default()
    }

    fn set16(&mut self, r: usize, v: u16) {
        self.regs[r & 0x7f] = (v & 0xff) as u8;
        self.regs[(r + 1) & 0x7f] = (v >> 8) as u8;
    }

    fn op_status(&self) -> u16 {
        ((self.sec & 3) as u16) << 1
            | if self.initcomp { 0x20 } else { 0 }
            | if self.cfgupdate { 0x0400 } else { 0 }
    }

    fn mac_data_byte(&self, off: usize) -> u8 {
        if self.last_control == 0x0001 {
            return match off {
                0 => 0x20,
                1 => 0x02,
                _ => 0xff,
            };
        }
        if self.df_selected {
            return self.df[(self.df_addr as usize + off) & 0xffff];
        }
        0xff
    }

    pub fn read_byte_at(&self, p: usize) -> u8 {
        let p = p & 0x7f;
        match p {
            0x3a => (self.op_status() & 0xff) as u8,
            0x3b => (self.op_status() >> 8) as u8,
            0x00 => self.batt_id_byte,
            0x01 => 0,
            0x40..=0x5f => self.mac_data_byte(p - 0x40),
            0x60 => self.pending_write.as_ref().map(|w| w.2).unwrap_or(0xff),
            0x61 => self.pending_write.as_ref().map(|w| w.3).unwrap_or(0xff),
            _ => self.regs[p],
        }
    }

    pub fn on_control(&mut self, v: u16) {
        self.last_control = v;
        if v != 0xffff {
            self.full_key_count = 0;
        }
        match v {
            0x0001 => {}
            0x0041 => {
                self.initcomp = true;
                self.batt_id_byte = 0;
                self.df_selected = false;
            }
            0x0030 => self.sec = 3,
            0x0091 => self.cfgupdate = false,
            0x0414 => self.unseal_stage = 1,
            0x3672 => {
                if self.unseal_stage == 1 {
                    self.sec = 2;
                }
                self.unseal_stage = 0;
            }
            0xffff => {
                self.full_key_count = self.full_key_count.saturating_add(1);
                if self.full_key_count >= 2 {
                    self.sec = 1;
                }
            }
            _ => {}
        }
    }

    pub fn write_bytes(&mut self, start_reg: u8, bytes: &[u8]) {
        self.ptr = start_reg & 0x7f;
        if start_reg == 0x00 && bytes.len() >= 2 {
            let v = (bytes[0] as u16) | ((bytes[1] as u16) << 8);
            self.on_control(v);
            return;
        }
        if start_reg == 0x3e || start_reg == 0x3f {
            let mut stream = Vec::new();
            for r in 0x3e..start_reg {
                stream.push(self.regs[r as usize]);
            }
            stream.extend_from_slice(bytes);
            if stream.len() >= 2 {
                let addr = (stream[0] as u16) | ((stream[1] as u16) << 8);
                if stream.len() == 2 && addr == 0x0090 && !self.cfgupdate {
                    self.cfgupdate = true;
                    return;
                }
                if stream.len() == 2 {
                    self.df_addr = addr;
                    self.df_selected = true;
                    return;
                }
                let data = stream[2..].to_vec();
                let sum = stream.iter().fold(0u8, |a, &b| a.wrapping_add(b));
                let cksum = 0xffu8.wrapping_sub(sum);
                let len = (stream.len() + 2) as u8;
                self.pending_write = Some((addr, data, cksum, len));
            }
            return;
        }
        if start_reg == 0x60 {
            if let Some((addr, data, _, _)) = self.pending_write.take() {
                for (i, b) in data.into_iter().enumerate() {
                    self.df[(addr as usize + i) & 0xffff] = b;
                }
            }
            return;
        }
        for (i, &b) in bytes.iter().enumerate() {
            self.regs[(start_reg as usize + i) & 0x7f] = b;
        }
    }

    pub fn read_slice(&self, start_reg: u8, count: usize) -> Vec<u8> {
        (0..count).map(|i| self.read_byte_at(start_reg as usize + i)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bq27220_unseal_initcomp_and_df_commit() {
        let mut g = Bq27220Gauge::new();
        assert_eq!(g.read_byte_at(0x00), 0x04);
        assert_eq!(g.read_byte_at(0x2c), 75);
        g.write_bytes(0x00, &[0x41, 0x00]); // INITCOMP
        assert_eq!(g.read_byte_at(0x00), 0x00);
        assert_ne!(g.read_byte_at(0x3a) & 0x20, 0);
        g.write_bytes(0x00, &[0x14, 0x04]); // unseal 1
        g.write_bytes(0x00, &[0x72, 0x36]); // unseal 2
        assert_eq!((g.read_byte_at(0x3a) >> 1) & 3, 2);
        g.write_bytes(0x3e, &[0x90, 0x00]); // enter cfgupdate
        assert_ne!(g.read_byte_at(0x3b) & 0x04, 0);
        g.write_bytes(0x3e, &[0x00, 0x92, 0xaa, 0x55]);
        g.write_bytes(0x60, &[0x00]); // commit
        g.write_bytes(0x3e, &[0x00, 0x92]); // select df addr
        assert_eq!(g.read_byte_at(0x40), 0xaa);
        assert_eq!(g.read_byte_at(0x41), 0x55);
    }

    #[test]
    fn patches_enclave_verify_signature() {
        let mut fw = vec![0u8; 0x6000];
        let load = [
            0x06, 0x46, 0x30, 0xb3, 0x16, 0x4b, 0x1c, 0x70,
            0x16, 0x4c, 0x23, 0x68, 0x23, 0xf0, 0x01, 0x03,
        ];
        let verify = [
            0x2d, 0xe9, 0xf0, 0x4f, 0x0e, 0x46, 0x85, 0xb0,
            0x07, 0x46, 0x18, 0xb9, 0x4f, 0xf0,
        ];
        fw[0x3100..0x3110].copy_from_slice(&load);
        fw[0x3180..0x318e].copy_from_slice(&verify);
        assert!(patch_flipper_crypto_verify(&mut fw));
        assert_eq!(&fw[0x3180..0x3184], &[0x00, 0x20, 0x70, 0x47]);
    }
}

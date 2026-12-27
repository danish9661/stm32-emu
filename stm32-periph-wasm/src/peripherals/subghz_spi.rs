//! Minimal STM32WL55 `SUBGHZSPI` / SX126x command-framing skeleton.
//!
//! Models the core SX126x opcode state machine used by STM32WL55 Sub-GHz / LoRa
//! firmware:
//! - `GetStatus` (`0xC0`)
//! - `SetStandby` (`0x80`)
//! - `SetRfFrequency` (`0x86`)
//! - `SetPacketType` (`0x8A`) / `GetPacketType` (`0x11`)
//! - `GetIrqStatus` (`0x12`) / `ClearIrqStatus` (`0x02`)
//!
//! Kept standalone (no impact on STM32WB55 BLE or Flipper Zero).

pub const CMD_CLEAR_IRQ_STATUS: u8 = 0x02;
pub const CMD_GET_PACKET_TYPE: u8 = 0x11;
pub const CMD_GET_IRQ_STATUS: u8 = 0x12;
pub const CMD_SET_STANDBY: u8 = 0x80;
pub const CMD_SET_RF_FREQUENCY: u8 = 0x86;
pub const CMD_SET_PACKET_TYPE: u8 = 0x8A;
pub const CMD_GET_STATUS: u8 = 0xC0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChipMode {
    StandbyRc = 0x2,
    StandbyXosc = 0x3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketType {
    Gfsk = 0x00,
    Lora = 0x01,
}

/// Stateful SX126x / STM32WL55 SubGHz SPI command engine.
#[derive(Clone, Debug)]
pub struct SubGhzSpi {
    pub mode: ChipMode,
    pub packet_type: PacketType,
    /// Raw 32-bit SX126x RF frequency register (`freq_hz * 2^25 / 32_000_000`).
    pub rf_frequency: u32,
    pub irq_status: u16,
    /// Last command status code encoded in status byte bits [3:1].
    pub cmd_status: u8,
}

impl Default for SubGhzSpi {
    fn default() -> Self {
        Self {
            mode: ChipMode::StandbyRc,
            packet_type: PacketType::Gfsk,
            rf_frequency: 0,
            irq_status: 0,
            cmd_status: 0x01, // RFU / data available
        }
    }
}

impl SubGhzSpi {
    pub fn new() -> Self {
        Self::default()
    }

    /// Encode the SX126x status byte:
    /// - bits [6:4]: chip mode (2 = STDBY_RC, 3 = STDBY_XOSC)
    /// - bits [3:1]: command status
    pub fn status_byte(&self) -> u8 {
        (((self.mode as u8) & 0x07) << 4) | ((self.cmd_status & 0x07) << 1)
    }

    /// Raise one or more IRQ status bits (e.g. TX_DONE = 0x0001, RX_DONE = 0x0002).
    pub fn raise_irq(&mut self, mask: u16) {
        self.irq_status |= mask;
    }

    /// Process a full CS-framed SPI command and return the MISO response bytes
    /// (same length as `tx`).
    pub fn tx_frame(&mut self, tx: &[u8]) -> Vec<u8> {
        let mut rx = vec![0u8; tx.len()];
        if tx.is_empty() {
            return rx;
        }
        let status = self.status_byte();
        let op = tx[0];
        // Per SX126x datasheet, the first returned byte is always status (or RFU).
        rx[0] = status;

        match op {
            CMD_GET_STATUS => {
                if rx.len() >= 2 {
                    rx[1] = status;
                }
            }
            CMD_SET_STANDBY => {
                if let Some(&cfg) = tx.get(1) {
                    self.mode = if cfg & 0x01 != 0 {
                        ChipMode::StandbyXosc
                    } else {
                        ChipMode::StandbyRc
                    };
                }
                self.cmd_status = 0x02; // data available / OK
            }
            CMD_SET_RF_FREQUENCY => {
                if tx.len() >= 5 {
                    self.rf_frequency = u32::from_be_bytes([tx[1], tx[2], tx[3], tx[4]]);
                }
                self.cmd_status = 0x02;
            }
            CMD_SET_PACKET_TYPE => {
                if let Some(&pt) = tx.get(1) {
                    self.packet_type = if pt == PacketType::Lora as u8 {
                        PacketType::Lora
                    } else {
                        PacketType::Gfsk
                    };
                }
                self.cmd_status = 0x02;
            }
            CMD_GET_PACKET_TYPE => {
                if rx.len() >= 3 {
                    rx[1] = status;
                    rx[2] = self.packet_type as u8;
                }
            }
            CMD_GET_IRQ_STATUS => {
                if rx.len() >= 4 {
                    rx[1] = status;
                    let be = self.irq_status.to_be_bytes();
                    rx[2] = be[0];
                    rx[3] = be[1];
                }
            }
            CMD_CLEAR_IRQ_STATUS => {
                if tx.len() >= 3 {
                    let mask = u16::from_be_bytes([tx[1], tx[2]]);
                    self.irq_status &= !mask;
                }
                self.cmd_status = 0x02;
            }
            _ => {
                self.cmd_status = 0x03; // command timeout / unknown
            }
        }
        rx
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subghz_spi_basic_commands_and_irq_framing() {
        let mut dev = SubGhzSpi::new();

        // Default status is StandbyRc (mode = 2).
        let r = dev.tx_frame(&[CMD_GET_STATUS, 0x00]);
        assert_eq!((r[1] >> 4) & 0x07, ChipMode::StandbyRc as u8);

        // SetStandby(STDBY_XOSC = 0x01)
        dev.tx_frame(&[CMD_SET_STANDBY, 0x01]);
        assert_eq!(dev.mode, ChipMode::StandbyXosc);
        let r = dev.tx_frame(&[CMD_GET_STATUS, 0x00]);
        assert_eq!((r[1] >> 4) & 0x07, ChipMode::StandbyXosc as u8);

        // SetRfFrequency(868 MHz register value 0x3640_0000)
        dev.tx_frame(&[CMD_SET_RF_FREQUENCY, 0x36, 0x40, 0x00, 0x00]);
        assert_eq!(dev.rf_frequency, 0x3640_0000);

        // SetPacketType(LoRa) + GetPacketType
        dev.tx_frame(&[CMD_SET_PACKET_TYPE, PacketType::Lora as u8]);
        let r = dev.tx_frame(&[CMD_GET_PACKET_TYPE, 0x00, 0x00]);
        assert_eq!(r[2], PacketType::Lora as u8);

        // Raise IRQ, read via GetIrqStatus, clear partial mask via ClearIrqStatus
        dev.raise_irq(0x0003); // TX_DONE | RX_DONE
        let r = dev.tx_frame(&[CMD_GET_IRQ_STATUS, 0x00, 0x00, 0x00]);
        assert_eq!(u16::from_be_bytes([r[2], r[3]]), 0x0003);

        dev.tx_frame(&[CMD_CLEAR_IRQ_STATUS, 0x00, 0x01]);
        let r = dev.tx_frame(&[CMD_GET_IRQ_STATUS, 0x00, 0x00, 0x00]);
        assert_eq!(u16::from_be_bytes([r[2], r[3]]), 0x0002);
    }
}

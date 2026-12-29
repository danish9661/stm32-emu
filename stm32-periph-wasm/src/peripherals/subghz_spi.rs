//! STM32WL55 `SUBGHZSPI` / SX126x LoRa & Sub-GHz transceiver model.
//!
//! Models the core SX126x opcode state machine used by STM32WL55 Sub-GHz / LoRa
//! firmware:
//! - Mode control: `SetSleep` (`0x84`), `SetStandby` (`0x80`), `SetFs` (`0xC1`),
//!   `SetTx` (`0x83`), `SetRx` (`0x82`), `GetStatus` (`0xC0`)
//! - Radio config: `SetRfFrequency` (`0x86`), `SetPacketType` (`0x8A`) /
//!   `GetPacketType` (`0x11`), `SetModulationParams` (`0x8B`),
//!   `SetPacketParams` (`0x8C`), `SetBufferBaseAddress` (`0x8F`)
//! - Buffer & packets: `WriteBuffer` (`0x0E`), `ReadBuffer` (`0x1E`),
//!   `GetRxBufferStatus` (`0x13`), `GetPacketStatus` (`0x14`)
//! - IRQs & stats: `SetDioIrqParams` (`0x08`), `GetIrqStatus` (`0x12`),
//!   `ClearIrqStatus` (`0x02`), `ResetStats` (`0x00`), `GetStats` (`0x10`)
//!
//! Includes in-memory air TX/RX helpers (`take_tx_packet`, `inject_rx_packet`)
//! for standalone loopback / peer testing without touching the gateway server.

use std::collections::{HashMap, VecDeque};

pub const CMD_RESET_STATS: u8 = 0x00;
pub const CMD_CLEAR_IRQ_STATUS: u8 = 0x02;
pub const CMD_SET_DIO_IRQ_PARAMS: u8 = 0x08;
pub const CMD_WRITE_REGISTER: u8 = 0x0D;
pub const CMD_WRITE_BUFFER: u8 = 0x0E;
pub const CMD_GET_STATS: u8 = 0x10;
pub const CMD_GET_PACKET_TYPE: u8 = 0x11;
pub const CMD_GET_IRQ_STATUS: u8 = 0x12;
pub const CMD_GET_RX_BUFFER_STATUS: u8 = 0x13;
pub const CMD_GET_PACKET_STATUS: u8 = 0x14;
pub const CMD_READ_REGISTER: u8 = 0x1D;
pub const CMD_READ_BUFFER: u8 = 0x1E;
pub const CMD_SET_STANDBY: u8 = 0x80;
pub const CMD_SET_RX: u8 = 0x82;
pub const CMD_SET_TX: u8 = 0x83;
pub const CMD_SET_SLEEP: u8 = 0x84;
pub const CMD_SET_RF_FREQUENCY: u8 = 0x86;
pub const CMD_SET_CAD_PARAMS: u8 = 0x88;
pub const CMD_SET_PACKET_TYPE: u8 = 0x8A;
pub const CMD_SET_MODULATION_PARAMS: u8 = 0x8B;
pub const CMD_SET_PACKET_PARAMS: u8 = 0x8C;
pub const CMD_SET_TX_PARAMS: u8 = 0x8E;
pub const CMD_SET_BUFFER_BASE_ADDRESS: u8 = 0x8F;
pub const CMD_SET_PA_CONFIG: u8 = 0x95;
pub const CMD_SET_LORA_SYMB_NUM_TIMEOUT: u8 = 0xA0;
pub const CMD_GET_STATUS: u8 = 0xC0;
pub const CMD_SET_FS: u8 = 0xC1;
pub const CMD_SET_CAD: u8 = 0xC5;

pub const REG_LORA_SYNC_WORD_MSB: u16 = 0x0740;
pub const REG_LORA_SYNC_WORD_LSB: u16 = 0x0741;
pub const REG_OCP_CONFIG: u16 = 0x08E7;

pub const IRQ_TX_DONE: u16 = 0x0001;
pub const IRQ_RX_DONE: u16 = 0x0002;
pub const IRQ_HEADER_VALID: u16 = 0x0010;
pub const IRQ_CRC_ERR: u16 = 0x0040;
pub const IRQ_CAD_DONE: u16 = 0x0080;
pub const IRQ_TIMEOUT: u16 = 0x0200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChipMode {
    Sleep = 0x0,
    StandbyRc = 0x2,
    StandbyXosc = 0x3,
    Fs = 0x4,
    Rx = 0x5,
    Tx = 0x6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketType {
    Gfsk = 0x00,
    Lora = 0x01,
}

#[derive(Clone, Debug)]
struct QueuedRxPacket {
    payload: Vec<u8>,
    rssi_dbm: i8,
    snr_db: i8,
}

/// Stateful SX126x / STM32WL55 SubGHz SPI command engine.
#[derive(Clone, Debug)]
pub struct SubGhzSpi {
    pub mode: ChipMode,
    pub packet_type: PacketType,
    /// Raw 32-bit SX126x RF frequency register (`freq_hz * 2^25 / 32_000_000`).
    pub rf_frequency: u32,
    pub irq_status: u16,
    pub irq_mask: u16,
    pub dio1_mask: u16,
    pub dio2_mask: u16,
    pub dio3_mask: u16,
    /// Last command status code encoded in status byte bits [3:1].
    pub cmd_status: u8,
    pub tx_base_addr: u8,
    pub rx_base_addr: u8,
    pub rx_payload_len: u8,
    pub rx_start_ptr: u8,
    pub modulation_params: [u8; 8],
    pub packet_params: [u8; 9],
    pub pa_config: [u8; 4],
    pub tx_power_dbm: i8,
    pub tx_ramp_time: u8,
    pub lora_symb_num_timeout: u8,
    /// LoRa packet status readback (SX126x encoding: RssiPkt = -dBm*2, SnrPkt = dB*4).
    pub last_rssi_pkt: u8,
    pub last_snr_pkt: i8,
    pub nb_pkt_received: u16,
    pub nb_pkt_crc_error: u16,
    pub nb_pkt_header_err: u16,
    pub buffer: [u8; 256],
    regs: HashMap<u16, u8>,
    tx_queue: VecDeque<Vec<u8>>,
    rx_queue: VecDeque<QueuedRxPacket>,
}

impl Default for SubGhzSpi {
    fn default() -> Self {
        let mut regs = HashMap::new();
        // SX126x reset defaults: private LoRa sync word 0x1424, OCP 0x18 (60 mA).
        regs.insert(REG_LORA_SYNC_WORD_MSB, 0x14);
        regs.insert(REG_LORA_SYNC_WORD_LSB, 0x24);
        regs.insert(REG_OCP_CONFIG, 0x18);
        Self {
            mode: ChipMode::StandbyRc,
            packet_type: PacketType::Gfsk,
            rf_frequency: 0,
            irq_status: 0,
            irq_mask: 0xFFFF,
            dio1_mask: 0,
            dio2_mask: 0,
            dio3_mask: 0,
            cmd_status: 0x01, // RFU / data available
            tx_base_addr: 0,
            rx_base_addr: 0,
            rx_payload_len: 0,
            rx_start_ptr: 0,
            modulation_params: [0u8; 8],
            packet_params: [0u8; 9],
            pa_config: [0x04, 0x07, 0x00, 0x01],
            tx_power_dbm: 14,
            tx_ramp_time: 0x04,
            lora_symb_num_timeout: 0,
            last_rssi_pkt: 140, // -70 dBm
            last_snr_pkt: 28,   // +7 dB
            nb_pkt_received: 0,
            nb_pkt_crc_error: 0,
            nb_pkt_header_err: 0,
            buffer: [0u8; 256],
            regs,
            tx_queue: VecDeque::new(),
            rx_queue: VecDeque::new(),
        }
    }
}

impl SubGhzSpi {
    pub fn new() -> Self {
        Self::default()
    }

    /// Encode the SX126x status byte:
    /// - bits [6:4]: chip mode (2 = STDBY_RC, 3 = STDBY_XOSC, 4 = FS, 5 = RX, 6 = TX)
    /// - bits [3:1]: command status
    pub fn status_byte(&self) -> u8 {
        (((self.mode as u8) & 0x07) << 4) | ((self.cmd_status & 0x07) << 1)
    }

    /// Raise one or more IRQ status bits (e.g. `IRQ_TX_DONE`, `IRQ_RX_DONE`).
    pub fn raise_irq(&mut self, mask: u16) {
        self.irq_status |= mask & self.irq_mask;
    }

    /// Returns `true` when any enabled IRQ bit mapped to DIO1 is currently set.
    pub fn dio1_asserted(&self) -> bool {
        (self.irq_status & self.dio1_mask) != 0
    }

    /// Current 16-bit LoRa sync word from registers `0x0740..=0x0741` (default `0x1424`).
    pub fn sync_word(&self) -> u16 {
        let msb = *self.regs.get(&REG_LORA_SYNC_WORD_MSB).unwrap_or(&0x14);
        let lsb = *self.regs.get(&REG_LORA_SYNC_WORD_LSB).unwrap_or(&0x24);
        u16::from_be_bytes([msb, lsb])
    }

    /// Returns `true` if `other` is tuned to the same RF frequency, packet type,
    /// and (for LoRa) sync word.
    pub fn matches_air(&self, other: &Self) -> bool {
        if self.rf_frequency != other.rf_frequency || self.packet_type != other.packet_type {
            return false;
        }
        if self.packet_type == PacketType::Lora {
            return self.sync_word() == other.sync_word();
        }
        true
    }

    /// Pop the next transmitted packet queued by `SetTx`.
    pub fn take_tx_packet(&mut self) -> Option<Vec<u8>> {
        self.tx_queue.pop_front()
    }

    /// Queue an incoming over-the-air packet. If the radio is already in RX mode,
    /// deliver it immediately into `buffer[rx_base_addr..]` and assert `IRQ_RX_DONE`.
    pub fn inject_rx_packet(&mut self, payload: &[u8], rssi_dbm: i8, snr_db: i8) {
        let pkt = QueuedRxPacket {
            payload: payload[..payload.len().min(255)].to_vec(),
            rssi_dbm,
            snr_db,
        };
        if self.mode == ChipMode::Rx {
            self.deliver_rx_packet(pkt);
        } else {
            self.rx_queue.push_back(pkt);
        }
    }

    fn deliver_rx_packet(&mut self, pkt: QueuedRxPacket) {
        let start = self.rx_base_addr as usize;
        let len = pkt.payload.len().min(255);
        for (i, &b) in pkt.payload[..len].iter().enumerate() {
            self.buffer[(start + i) & 0xFF] = b;
        }
        self.rx_start_ptr = self.rx_base_addr;
        self.rx_payload_len = len as u8;
        self.last_rssi_pkt = ((-pkt.rssi_dbm as i16).clamp(0, 127) * 2) as u8;
        self.last_snr_pkt = (pkt.snr_db as i16).saturating_mul(4).clamp(-128, 127) as i8;
        self.nb_pkt_received = self.nb_pkt_received.saturating_add(1);
        self.raise_irq(IRQ_RX_DONE | IRQ_HEADER_VALID);
        self.mode = ChipMode::StandbyRc;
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
            CMD_RESET_STATS => {
                self.nb_pkt_received = 0;
                self.nb_pkt_crc_error = 0;
                self.nb_pkt_header_err = 0;
                self.cmd_status = 0x02;
            }
            CMD_GET_STATS => {
                if rx.len() >= 8 {
                    rx[1] = status;
                    let r = self.nb_pkt_received.to_be_bytes();
                    let c = self.nb_pkt_crc_error.to_be_bytes();
                    let h = self.nb_pkt_header_err.to_be_bytes();
                    rx[2] = r[0]; rx[3] = r[1];
                    rx[4] = c[0]; rx[5] = c[1];
                    rx[6] = h[0]; rx[7] = h[1];
                }
            }
            CMD_GET_STATUS => {
                if rx.len() >= 2 {
                    rx[1] = status;
                }
            }
            CMD_SET_SLEEP => {
                self.mode = ChipMode::Sleep;
                self.cmd_status = 0x02;
            }
            CMD_SET_FS => {
                self.mode = ChipMode::Fs;
                self.cmd_status = 0x02;
            }
            CMD_SET_STANDBY => {
                if let Some(&cfg) = tx.get(1) {
                    self.mode = if cfg & 0x01 != 0 {
                        ChipMode::StandbyXosc
                    } else {
                        ChipMode::StandbyRc
                    };
                }
                self.cmd_status = 0x02;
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
            CMD_SET_MODULATION_PARAMS => {
                let n = (tx.len() - 1).min(self.modulation_params.len());
                self.modulation_params[..n].copy_from_slice(&tx[1..1 + n]);
                self.cmd_status = 0x02;
            }
            CMD_SET_PACKET_PARAMS => {
                let n = (tx.len() - 1).min(self.packet_params.len());
                self.packet_params[..n].copy_from_slice(&tx[1..1 + n]);
                self.cmd_status = 0x02;
            }
            CMD_SET_BUFFER_BASE_ADDRESS => {
                if tx.len() >= 3 {
                    self.tx_base_addr = tx[1];
                    self.rx_base_addr = tx[2];
                }
                self.cmd_status = 0x02;
            }
            CMD_WRITE_BUFFER => {
                if tx.len() >= 2 {
                    let off = tx[1] as usize;
                    for (i, &b) in tx[2..].iter().enumerate() {
                        self.buffer[(off + i) & 0xFF] = b;
                    }
                }
                self.cmd_status = 0x02;
            }
            CMD_READ_BUFFER => {
                if tx.len() >= 3 {
                    rx[1] = status;
                    let off = tx[1] as usize;
                    // tx[2] is NOP status byte; data starts at rx[3]
                    for i in 3..rx.len() {
                        rx[i] = self.buffer[(off + (i - 3)) & 0xFF];
                    }
                }
            }
            CMD_WRITE_REGISTER => {
                if tx.len() >= 3 {
                    let base = u16::from_be_bytes([tx[1], tx[2]]);
                    for (i, &b) in tx[3..].iter().enumerate() {
                        self.regs.insert(base.wrapping_add(i as u16), b);
                    }
                }
                self.cmd_status = 0x02;
            }
            CMD_READ_REGISTER => {
                if tx.len() >= 4 {
                    rx[1] = status;
                    rx[2] = status;
                    let base = u16::from_be_bytes([tx[1], tx[2]]);
                    // tx[3] is NOP status byte; register bytes start at rx[4]
                    for i in 4..rx.len() {
                        let addr = base.wrapping_add((i - 4) as u16);
                        rx[i] = *self.regs.get(&addr).unwrap_or(&0);
                    }
                }
            }
            CMD_SET_PA_CONFIG => {
                let n = (tx.len() - 1).min(4);
                self.pa_config[..n].copy_from_slice(&tx[1..1 + n]);
                self.cmd_status = 0x02;
            }
            CMD_SET_TX_PARAMS => {
                if tx.len() >= 3 {
                    self.tx_power_dbm = tx[1] as i8;
                    self.tx_ramp_time = tx[2];
                }
                self.cmd_status = 0x02;
            }
            CMD_SET_CAD_PARAMS => {
                self.cmd_status = 0x02;
            }
            CMD_SET_CAD => {
                self.mode = ChipMode::StandbyRc;
                self.cmd_status = 0x02;
                self.raise_irq(IRQ_CAD_DONE);
            }
            CMD_SET_LORA_SYMB_NUM_TIMEOUT => {
                if let Some(&n) = tx.get(1) {
                    self.lora_symb_num_timeout = n;
                }
                self.cmd_status = 0x02;
            }
            CMD_SET_DIO_IRQ_PARAMS => {
                if tx.len() >= 9 {
                    self.irq_mask = u16::from_be_bytes([tx[1], tx[2]]);
                    self.dio1_mask = u16::from_be_bytes([tx[3], tx[4]]);
                    self.dio2_mask = u16::from_be_bytes([tx[5], tx[6]]);
                    self.dio3_mask = u16::from_be_bytes([tx[7], tx[8]]);
                }
                self.cmd_status = 0x02;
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
            CMD_SET_TX => {
                // LoRa payload length sits at packet_params[3]; GFSK at packet_params[6].
                let plen = if self.packet_type == PacketType::Lora {
                    self.packet_params[3] as usize
                } else {
                    self.packet_params[6] as usize
                };
                let start = self.tx_base_addr as usize;
                let mut payload = Vec::with_capacity(plen);
                for i in 0..plen {
                    payload.push(self.buffer[(start + i) & 0xFF]);
                }
                self.tx_queue.push_back(payload);
                self.mode = ChipMode::StandbyRc;
                self.cmd_status = 0x02;
                self.raise_irq(IRQ_TX_DONE);
            }
            CMD_SET_RX => {
                self.mode = ChipMode::Rx;
                self.cmd_status = 0x02;
                if let Some(pkt) = self.rx_queue.pop_front() {
                    self.deliver_rx_packet(pkt);
                }
            }
            CMD_GET_RX_BUFFER_STATUS => {
                if rx.len() >= 4 {
                    rx[1] = status;
                    rx[2] = self.rx_payload_len;
                    rx[3] = self.rx_start_ptr;
                }
            }
            CMD_GET_PACKET_STATUS => {
                if rx.len() >= 5 {
                    rx[1] = status;
                    rx[2] = self.last_rssi_pkt;
                    rx[3] = self.last_snr_pkt as u8;
                    rx[4] = self.last_rssi_pkt;
                }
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
        dev.raise_irq(IRQ_TX_DONE | IRQ_RX_DONE);
        let r = dev.tx_frame(&[CMD_GET_IRQ_STATUS, 0x00, 0x00, 0x00]);
        assert_eq!(u16::from_be_bytes([r[2], r[3]]), 0x0003);

        dev.tx_frame(&[CMD_CLEAR_IRQ_STATUS, 0x00, 0x01]);
        let r = dev.tx_frame(&[CMD_GET_IRQ_STATUS, 0x00, 0x00, 0x00]);
        assert_eq!(u16::from_be_bytes([r[2], r[3]]), 0x0002);
    }

    #[test]
    fn subghz_spi_lora_tx_rx_buffer_and_stats_roundtrip() {
        let mut tx = SubGhzSpi::new();
        let mut rx = SubGhzSpi::new();

        // Configure TX node: LoRa, SF7/BW125/CR4_5, 5-byte payload, TX base 0x00, DIO1 = TX_DONE
        tx.tx_frame(&[CMD_SET_PACKET_TYPE, PacketType::Lora as u8]);
        tx.tx_frame(&[CMD_SET_MODULATION_PARAMS, 0x07, 0x04, 0x01, 0x00]);
        tx.tx_frame(&[CMD_SET_PACKET_PARAMS, 0x00, 0x08, 0x00, 0x05, 0x01, 0x00]);
        tx.tx_frame(&[CMD_SET_BUFFER_BASE_ADDRESS, 0x00, 0x80]);
        tx.tx_frame(&[CMD_SET_DIO_IRQ_PARAMS, 0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
        tx.tx_frame(&[CMD_WRITE_BUFFER, 0x00, b'H', b'e', b'l', b'l', b'o']);
        tx.tx_frame(&[CMD_SET_TX, 0x00, 0x00, 0x00]);

        assert!(tx.dio1_asserted());
        let air = tx.take_tx_packet().expect("expected TX packet");
        assert_eq!(air, b"Hello");

        // Configure RX node: RX base 0x80, DIO1 = RX_DONE
        rx.tx_frame(&[CMD_SET_PACKET_TYPE, PacketType::Lora as u8]);
        rx.tx_frame(&[CMD_SET_BUFFER_BASE_ADDRESS, 0x00, 0x80]);
        rx.tx_frame(&[CMD_SET_DIO_IRQ_PARAMS, 0x00, 0x12, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00]);
        rx.inject_rx_packet(&air, -65, 9);
        assert!(!rx.dio1_asserted()); // still in standby until SetRx

        rx.tx_frame(&[CMD_SET_RX, 0x00, 0x00, 0x00]);
        assert!(rx.dio1_asserted());

        let rbs = rx.tx_frame(&[CMD_GET_RX_BUFFER_STATUS, 0, 0, 0]);
        assert_eq!((rbs[2], rbs[3]), (5, 0x80));

        let buf = rx.tx_frame(&[CMD_READ_BUFFER, 0x80, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&buf[3..8], b"Hello");

        let ps = rx.tx_frame(&[CMD_GET_PACKET_STATUS, 0, 0, 0, 0]);
        assert_eq!(ps[2], 130); // 65 * 2
        assert_eq!(ps[3] as i8, 36); // 9 * 4

        let st = rx.tx_frame(&[CMD_GET_STATS, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(u16::from_be_bytes([st[2], st[3]]), 1);
    }

    #[test]
    fn subghz_spi_registers_sync_word_air_match_and_cad() {
        let mut a = SubGhzSpi::new();
        let mut b = SubGhzSpi::new();

        // Default private LoRa sync word = 0x1424
        assert_eq!(a.sync_word(), 0x1424);
        a.tx_frame(&[CMD_SET_PACKET_TYPE, PacketType::Lora as u8]);
        b.tx_frame(&[CMD_SET_PACKET_TYPE, PacketType::Lora as u8]);
        a.tx_frame(&[CMD_SET_RF_FREQUENCY, 0x36, 0x40, 0x00, 0x00]);
        b.tx_frame(&[CMD_SET_RF_FREQUENCY, 0x36, 0x40, 0x00, 0x00]);
        assert!(a.matches_air(&b));

        // Switch node A to public LoRaWAN sync word 0x3444 -> mismatch until B updates
        a.tx_frame(&[CMD_WRITE_REGISTER, 0x07, 0x40, 0x34, 0x44]);
        let rd = a.tx_frame(&[CMD_READ_REGISTER, 0x07, 0x40, 0x00, 0x00, 0x00]);
        assert_eq!(&rd[4..6], &[0x34, 0x44]);
        assert!(!a.matches_air(&b));

        b.tx_frame(&[CMD_WRITE_REGISTER, 0x07, 0x40, 0x34, 0x44]);
        assert!(a.matches_air(&b));

        // PA config + TX params + CAD
        a.tx_frame(&[CMD_SET_PA_CONFIG, 0x04, 0x07, 0x00, 0x01]);
        a.tx_frame(&[CMD_SET_TX_PARAMS, 22, 0x04]);
        assert_eq!(a.tx_power_dbm, 22);
        a.tx_frame(&[CMD_SET_DIO_IRQ_PARAMS, 0x00, 0x80, 0x00, 0x80, 0, 0, 0, 0]);
        a.tx_frame(&[CMD_SET_CAD]);
        assert!(a.dio1_asserted());
        assert_eq!(a.irq_status & IRQ_CAD_DONE, IRQ_CAD_DONE);
    }
}

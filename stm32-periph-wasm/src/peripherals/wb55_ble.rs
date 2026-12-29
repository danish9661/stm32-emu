//! Native STM32WB55 virtual Core2 BLE/SHCI coprocessor inside `stm32-periph-wasm`.
//!
//! Implements ST's documented `MB_RefTable` / `MB_DeviceInfoTable_t` / IPCC /
//! SHCI / HCI 5.0 LE / ST ACI / ACL transport directly in Rust so the engine
//! itself can boot STM32WB55 BLE guests (Flipper Zero, CubeWB, etc.) with
//! zero JS dependency. External transports (ble-air, Bumble, unified gateway,
//! real HCI bridge) simply drain/inject raw H4 frames via `take_h4_tx()` and
//! `push_h4_rx()`.

use std::collections::{HashMap, HashSet, VecDeque};

pub const MB_REF_TABLE_ADDR: u32 = 0x2003_0000;
const RCC_BASE_WB55: u32 = 0x5800_0000;
const RCC_CR_OFFSET: u32 = 0x00;
const RCC_CFGR_OFFSET: u32 = 0x08;

// IPCC channel bits (0-based indices of CH1..CH6)
const IPCC_CH_BLE_BIT: u32 = 1 << 0; // CH1: BLE CMD/EVT
const IPCC_CH_SYS_BIT: u32 = 1 << 1; // CH2: SHCI SYS CMD/EVT
const IPCC_CH_MM_BIT: u32 = 1 << 3;  // CH4: Memory Manager free-buffer release
const IPCC_CH_ACL_BIT: u32 = 1 << 5; // CH6: BLE ACL data

// TL / H4 packet types
const TL_BLECMD_PKT_TYPE: u8 = 0x01;
const TL_ACL_DATA_PKT_TYPE: u8 = 0x02;
const TL_BLEEVT_PKT_TYPE: u8 = 0x04;
const TL_SYSRSP_PKT_TYPE: u8 = 0x11;
const TL_SYSEVT_PKT_TYPE: u8 = 0x12;

// HCI / SHCI event codes
const HCI_EVT_DISCONN_COMPLETE: u8 = 0x05;
const HCI_EVT_ENCRYPTION_CHANGE: u8 = 0x08;
const HCI_EVT_CMD_COMPLETE: u8 = 0x0e;
const HCI_EVT_CMD_STATUS: u8 = 0x0f;
const HCI_EVT_NUM_COMPLETED_PACKETS: u8 = 0x13;
const HCI_EVT_LE_META: u8 = 0x3e;
const HCI_EVT_VENDOR_SPECIFIC: u8 = 0xff;
const SHCI_SUB_EVT_CODE_READY: u16 = 0x9200;

// SHCI opcodes
const SHCI_OPCODE_C2_FUS_GET_STATE: u16 = 0xfc52;
const SHCI_OPCODE_C2_FUS_GET_FW_VERSION: u16 = 0xfc54;
const SHCI_OPCODE_C2_SET_FLASH_ACTIVITY: u16 = 0xfc5f;
const SHCI_OPCODE_C2_BLE_INIT: u16 = 0xfc66;
const SHCI_OPCODE_C2_DEBUG_INIT: u16 = 0xfc68;
const SHCI_OPCODE_C2_FLASH_ERASE_ACTIVITY: u16 = 0xfc69;
const SHCI_OPCODE_C2_CONCURRENT_SET_MODE: u16 = 0xfc6a;
const SHCI_OPCODE_C2_SYSTEM_CONFIG: u16 = 0xfc6c;
const SHCI_OPCODE_C2_EXTPA_CONFIG: u16 = 0xfc6d;
const SHCI_OPCODE_C2_REINIT: u16 = 0xfc6f;
const SHCI_OPCODE_C2_CONFIG: u16 = 0xfc75;
const SHCI_OPCODE_C2_SET_SYSTEM_CLOCK: u16 = 0xfc79;

// Core BLE HCI opcodes
const HCI_DISCONNECT: u16 = 0x0406;
const HCI_SET_EVENT_MASK: u16 = 0x0c01;
const HCI_RESET: u16 = 0x0c03;
const HCI_READ_LOCAL_VERSION: u16 = 0x1001;
const HCI_READ_LOCAL_COMMANDS: u16 = 0x1002;
const HCI_READ_LOCAL_FEATURES: u16 = 0x1003;
const HCI_READ_BD_ADDR: u16 = 0x1009;
const HCI_READ_RSSI: u16 = 0x1405;
const HCI_LE_SET_EVENT_MASK: u16 = 0x2001;
const HCI_LE_READ_BUFFER_SIZE: u16 = 0x2002;
const HCI_LE_READ_LOCAL_FEATURES: u16 = 0x2003;
const HCI_LE_SET_RANDOM_ADDR: u16 = 0x2005;
const HCI_LE_SET_ADV_PARAMS: u16 = 0x2006;
const HCI_LE_READ_ADV_TX_POWER: u16 = 0x2007;
const HCI_LE_SET_ADV_DATA: u16 = 0x2008;
const HCI_LE_SET_SCAN_RSP_DATA: u16 = 0x2009;
const HCI_LE_SET_ADV_ENABLE: u16 = 0x200a;
const HCI_LE_SET_SCAN_PARAMS: u16 = 0x200b;
const HCI_LE_SET_SCAN_ENABLE: u16 = 0x200c;
const HCI_LE_CREATE_CONNECTION: u16 = 0x200d;
const HCI_LE_CREATE_CONNECTION_CANCEL: u16 = 0x200e;
const HCI_LE_READ_WHITE_LIST_SIZE: u16 = 0x200f;
const HCI_LE_CLEAR_WHITE_LIST: u16 = 0x2010;
const HCI_LE_ADD_DEVICE_TO_WHITE_LIST: u16 = 0x2011;
const HCI_LE_REMOVE_DEVICE_FROM_WHITE_LIST: u16 = 0x2012;
const HCI_LE_CONNECTION_UPDATE: u16 = 0x2013;
const HCI_LE_READ_REMOTE_FEATURES: u16 = 0x2016;
const HCI_LE_RAND: u16 = 0x2018;
const HCI_LE_START_ENCRYPTION: u16 = 0x2019;
const HCI_LE_READ_SUPPORTED_STATES: u16 = 0x201c;
const HCI_LE_SET_DATA_LENGTH: u16 = 0x2022;
const HCI_LE_READ_SUGGESTED_DEFAULT_DATA_LEN: u16 = 0x2023;
const HCI_LE_WRITE_SUGGESTED_DEFAULT_DATA_LEN: u16 = 0x2024;
const HCI_LE_READ_MAX_DATA_LENGTH: u16 = 0x202f;
const HCI_LE_READ_PHY: u16 = 0x2030;
const HCI_LE_SET_DEFAULT_PHY: u16 = 0x2031;
const HCI_LE_SET_PHY: u16 = 0x2032;

// LE Meta subevents
const LE_META_CONN_COMPLETE: u8 = 0x01;
const LE_META_ADV_REPORT: u8 = 0x02;
const LE_META_CONN_UPDATE_COMPLETE: u8 = 0x03;
const LE_META_READ_REMOTE_FEATURES_COMPLETE: u8 = 0x04;
const LE_META_DATA_LENGTH_CHANGE: u8 = 0x07;
const LE_META_PHY_UPDATE_COMPLETE: u8 = 0x0c;

// ST ACI Vendor opcodes
const ACI_HAL_WRITE_CONFIG_DATA: u16 = 0xfc0c;
const ACI_HAL_READ_CONFIG_DATA: u16 = 0xfc0d;
const ACI_HAL_SET_TX_POWER_LEVEL: u16 = 0xfc0f;
const ACI_HAL_GET_LINK_STATUS: u16 = 0xfc17;
const ACI_GAP_SET_NON_DISCOVERABLE: u16 = 0xfc81;
const ACI_GAP_SET_DISCOVERABLE: u16 = 0xfc83;
const ACI_GAP_SET_IO_CAPABILITY: u16 = 0xfc85;
const ACI_GAP_SET_AUTH_REQUIREMENT: u16 = 0xfc86;
const ACI_GAP_TERMINATE: u16 = 0xfc88;
const ACI_GAP_INIT: u16 = 0xfc8a;
const ACI_GAP_UPDATE_ADV_DATA: u16 = 0xfc8e;
const ACI_GAP_CONFIGURE_WHITELIST: u16 = 0xfc92;
const ACI_GATT_INIT: u16 = 0xfd01;
const ACI_GATT_ADD_SERVICE: u16 = 0xfd02;
const ACI_GATT_ADD_CHAR: u16 = 0xfd04;
const ACI_GATT_ADD_CHAR_DESC: u16 = 0xfd05;
const ACI_GATT_UPDATE_CHAR_VALUE: u16 = 0xfd06;
const ACI_GATT_READ_HANDLE_VALUE: u16 = 0xfd18;

const MAX_H4_TX_QUEUE: usize = 64;

#[derive(Clone, Debug, Default)]
pub struct GattChar {
    pub handle: u16,
    pub max_len: usize,
    pub value: Vec<u8>,
}

/// Memory + IPCC transport abstraction so `Wb55BleCore` is testable standalone.
pub trait Wb55Bus {
    fn read32(&mut self, addr: u32) -> u32;
    fn write32(&mut self, addr: u32, val: u32);
    fn ipcc_status(&self) -> u32;
    fn ipcc_take_c1_tx(&mut self) -> u32;
    fn ipcc_c2_raise(&mut self, ch_mask: u32);
    fn ipcc_c2_clear(&mut self, ch_mask: u32);
}

#[derive(Debug)]
pub struct Wb55BleCore {
    pub enabled: bool,
    pub alive: bool,
    pub ble_init_done: bool,
    pub advertising: bool,
    pub scanning: bool,
    ready_sent: bool,
    reinit_count: u32,
    waiting_reinit_rearm: bool,
    reinit_low_seen: bool,
    reinit_polls: u32,
    reinit_ready_at_ms: f64,
    reinit_pulses_left: u8,
    bd_addr: [u8; 6], // LE byte order
    pub random_addr: [u8; 6],
    pub adv_interval_min: u16,
    pub adv_interval_max: u16,
    pub adv_type: u8,
    pub own_addr_type: u8,
    pub scan_type: u8,
    pub scan_interval: u16,
    pub scan_window: u16,
    adv_data: Vec<u8>,
    scan_rsp_data: Vec<u8>,
    config_data: HashMap<u8, Vec<u8>>,
    white_list: HashSet<(u8, [u8; 6])>,
    connected_handles: HashSet<u16>,
    gatt_services: Vec<u16>,
    gatt_chars: HashMap<u16, GattChar>,
    next_conn_handle: u16,
    next_gatt_handle: u16,
    suggested_max_tx_octets: u16,
    suggested_max_tx_time: u16,
    default_tx_phys: u8,
    default_rx_phys: u8,
    rand_state: u32,
    pub sys_cmds: u32,
    pub hci_cmds: u32,
    pub acl_tx: u32,
    pub acl_rx: u32,
    pub adv_reports: u32,
    pub h4_tx_queue: VecDeque<Vec<u8>>,
    pending_ble_events: VecDeque<(Vec<u8>, bool)>,
}

impl Default for Wb55BleCore {
    fn default() -> Self {
        Self {
            enabled: false,
            alive: false,
            ble_init_done: false,
            advertising: false,
            scanning: false,
            ready_sent: false,
            reinit_count: 0,
            waiting_reinit_rearm: false,
            reinit_low_seen: false,
            reinit_polls: 0,
            reinit_ready_at_ms: 0.0,
            reinit_pulses_left: 0,
            bd_addr: [0x21, 0x7a, 0x3f, 0x42, 0xe1, 0x80], // 80:E1:42:3F:7A:21 (ST OUI)
            random_addr: [0u8; 6],
            adv_interval_min: 0x0800,
            adv_interval_max: 0x0800,
            adv_type: 0x00,
            own_addr_type: 0x00,
            scan_type: 0x00,
            scan_interval: 0x0010,
            scan_window: 0x0010,
            adv_data: Vec::new(),
            scan_rsp_data: Vec::new(),
            config_data: HashMap::new(),
            white_list: HashSet::new(),
            connected_handles: HashSet::new(),
            gatt_services: Vec::new(),
            gatt_chars: HashMap::new(),
            next_conn_handle: 0x0040,
            next_gatt_handle: 0x0010,
            suggested_max_tx_octets: 251,
            suggested_max_tx_time: 2120,
            default_tx_phys: 0x03,
            default_rx_phys: 0x03,
            rand_state: 0x8a5c_d789,
            sys_cmds: 0,
            hci_cmds: 0,
            acl_tx: 0,
            acl_rx: 0,
            adv_reports: 0,
            h4_tx_queue: VecDeque::new(),
            pending_ble_events: VecDeque::new(),
        }
    }
}

impl Wb55BleCore {
    /// Packed status bitfield:
    /// bit 0 = enabled, bit 1 = alive, bit 2 = ble_init_done, bit 3 = advertising,
    /// bit 4 = scanning, bit 5 = ready_sent, bits 8..15 = connected_handles.len(),
    /// bits 16..31 = hci_cmds (low 16).
    pub fn status_word(&self) -> u32 {
        (self.enabled as u32)
            | ((self.alive as u32) << 1)
            | ((self.ble_init_done as u32) << 2)
            | ((self.advertising as u32) << 3)
            | ((self.scanning as u32) << 4)
            | ((self.ready_sent as u32) << 5)
            | (((self.connected_handles.len().min(0xff)) as u32) << 8)
            | ((self.hci_cmds & 0xffff) << 16)
    }

    pub fn take_h4_tx(&mut self) -> Vec<u8> {
        self.h4_tx_queue.pop_front().unwrap_or_default()
    }

    /// Read the stored value of a GATT characteristic by attribute handle.
    pub fn gatt_read_char_value(&self, handle: u16) -> Option<&[u8]> {
        self.gatt_chars.get(&handle).map(|c| c.value.as_slice())
    }

    /// Inject a structured BLE LE Advertising Report event into Core1 via H4 RX.
    /// Returns `true` if accepted (note: dropped cleanly if not scanning).
    pub fn inject_adv_report(
        &mut self,
        bus: &mut dyn Wb55Bus,
        addr_type: u8,
        addr_le: [u8; 6],
        rssi_dbm: i8,
        adv_data: &[u8],
    ) -> bool {
        let dlen = adv_data.len().min(31);
        let payload_len = 1 + 1 + 1 + 6 + 1 + dlen + 1;
        let mut h4 = Vec::with_capacity(3 + payload_len);
        h4.push(TL_BLEEVT_PKT_TYPE);
        h4.push(HCI_EVT_LE_META);
        h4.push(payload_len as u8);
        h4.push(LE_META_ADV_REPORT);
        h4.push(0x01); // Num_Reports = 1
        h4.push(0x00); // Event_Type = ADV_IND
        h4.push(addr_type & 0x03);
        h4.extend_from_slice(&addr_le);
        h4.push(dlen as u8);
        h4.extend_from_slice(&adv_data[..dlen]);
        h4.push(rssi_dbm as u8);
        self.push_h4_rx(bus, &h4)
    }

    fn emit_h4_tx(&mut self, frame: Vec<u8>) {
        if self.h4_tx_queue.len() >= MAX_H4_TX_QUEUE {
            self.h4_tx_queue.pop_front();
        }
        self.h4_tx_queue.push_back(frame);
    }

    #[inline]
    fn is_sram(addr: u32) -> bool {
        (0x2000_0000..0x2004_0000).contains(&addr)
    }

    fn read_bytes(bus: &mut dyn Wb55Bus, addr: u32, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        for (i, b) in out.iter_mut().enumerate() {
            let a = addr.wrapping_add(i as u32);
            let w = bus.read32(a & !3);
            *b = ((w >> ((a & 3) * 8)) & 0xff) as u8;
        }
        out
    }

    fn write_bytes(bus: &mut dyn Wb55Bus, addr: u32, data: &[u8]) {
        for (i, &byte) in data.iter().enumerate() {
            let a = addr.wrapping_add(i as u32);
            let aligned = a & !3;
            let shift = (a & 3) * 8;
            let w = bus.read32(aligned);
            let next = (w & !(0xff << shift)) | ((byte as u32) << shift);
            bus.write32(aligned, next);
        }
    }

    fn list_insert_tail(bus: &mut dyn Wb55Bus, list_head: u32, node: u32, skip_if_present: bool) {
        let old_head = bus.read32(list_head);
        let old_tail = bus.read32(list_head + 4);
        if skip_if_present && (old_head == node || old_tail == node) {
            return;
        }
        let tail_valid = Self::is_sram(old_tail) && old_tail != list_head && old_tail != node;
        if !tail_valid {
            bus.write32(list_head, node);
            bus.write32(list_head + 4, node);
            bus.write32(node, list_head);
            bus.write32(node + 4, list_head);
        } else {
            bus.write32(node, list_head);
            bus.write32(node + 4, old_tail);
            bus.write32(old_tail, node);
            bus.write32(list_head + 4, node);
        }
    }

    fn alloc_free_event_buf(bus: &mut dyn Wb55Bus) -> u32 {
        let mm_table = bus.read32(MB_REF_TABLE_ADDR + 0x10);
        if !Self::is_sram(mm_table) {
            return 0;
        }
        let free_q = bus.read32(mm_table + 0x10);
        if !Self::is_sram(free_q) {
            return 0;
        }
        let head = bus.read32(free_q);
        if !Self::is_sram(head) || head == free_q {
            return 0;
        }
        let next = bus.read32(head);
        if !Self::is_sram(next) || next == free_q {
            bus.write32(free_q, free_q);
            bus.write32(free_q + 4, free_q);
        } else {
            bus.write32(free_q, next);
            bus.write32(next + 4, free_q);
        }
        head
    }

    fn populate_device_info_table(bus: &mut dyn Wb55Bus) {
        let dev_info = bus.read32(MB_REF_TABLE_ADDR);
        if !Self::is_sram(dev_info) {
            return;
        }
        // SafeBootInfoTable.Version (v1.1.0)
        bus.write32(dev_info + 0x00, (1 << 24) | (1 << 16));
        // FusInfoTable.Version (v1.2.0), MemorySize, FusInfo
        bus.write32(dev_info + 0x04, (1 << 24) | (2 << 16));
        bus.write32(dev_info + 0x08, (4 << 24) | (3 << 16) | 6);
        bus.write32(dev_info + 0x0c, 0);
        // WirelessFwInfoTable.Version (v1.20.0), MemorySize, InfoStack (BLE_FULL = 0x01)
        bus.write32(dev_info + 0x10, (1 << 24) | (20 << 16));
        bus.write32(dev_info + 0x14, (12 << 24) | (8 << 16) | (4 << 8) | 30);
        bus.write32(dev_info + 0x18, 0x01);
        bus.write32(dev_info + 0x1c, 0);
    }

    fn send_shci_ready(&mut self, bus: &mut dyn Wb55Bus, sys_queue: u32, buf_addr: u32) {
        Self::populate_device_info_table(bus);
        let mm_table = bus.read32(MB_REF_TABLE_ADDR + 0x10);
        let spare = if Self::is_sram(mm_table) { bus.read32(mm_table + 0x04) } else { 0 };
        let node = if Self::is_sram(spare) { spare } else { buf_addr };
        let pkt = [
            TL_SYSEVT_PKT_TYPE,
            HCI_EVT_VENDOR_SPECIFIC,
            3,
            (SHCI_SUB_EVT_CODE_READY & 0xff) as u8,
            (SHCI_SUB_EVT_CODE_READY >> 8) as u8,
            0x00, // WIRELESS_FW_RUNNING
        ];
        Self::write_bytes(bus, node + 8, &pkt);
        if self.reinit_count > 0 {
            bus.write32(sys_queue, sys_queue);
            bus.write32(sys_queue + 4, sys_queue);
        }
        Self::list_insert_tail(bus, sys_queue, node, false);
        self.ready_sent = true;
        self.alive = true;
        bus.ipcc_c2_raise(IPCC_CH_SYS_BIT);
    }

    /// Poll IPCC status & newly rung C1->C2 channels; call once per runner slice.
    pub fn step(&mut self, bus: &mut dyn Wb55Bus) {
        self.step_at(bus, 0.0);
    }

    /// Poll IPCC status with caller wall-clock timestamp (ms) for SHCI_C2_REINIT timing.
    pub fn step_at(&mut self, bus: &mut dyn Wb55Bus, now_ms: f64) {
        if !self.enabled {
            return;
        }
        if !self.ready_sent {
            let st = bus.ipcc_status();
            let sys_table = bus.read32(MB_REF_TABLE_ADDR + 0x0c);
            let sys_queue = if Self::is_sram(sys_table) { bus.read32(sys_table + 0x04) } else { 0 };
            let sys_cmd_buf = if Self::is_sram(sys_table) { bus.read32(sys_table) } else { 0 };
            let rxoie = (st & (1 << 16)) != 0;
            let sys_rx_unmasked = (st & (1 << 25)) != 0;
            if self.waiting_reinit_rearm {
                self.reinit_polls = self.reinit_polls.saturating_add(1);
                if !rxoie || !sys_rx_unmasked {
                    self.reinit_low_seen = true;
                }
                let time_ok = if now_ms > 0.0 {
                    now_ms >= self.reinit_ready_at_ms
                } else {
                    self.reinit_polls >= 30
                };
                if rxoie && sys_rx_unmasked && time_ok && Self::is_sram(sys_table) && Self::is_sram(sys_queue) && Self::is_sram(sys_cmd_buf) {
                    self.send_shci_ready(bus, sys_queue, sys_cmd_buf);
                    if self.reinit_pulses_left > 1 {
                        self.reinit_pulses_left -= 1;
                        self.ready_sent = false;
                        self.reinit_low_seen = false;
                        self.reinit_polls = 0;
                        self.reinit_ready_at_ms = if now_ms > 0.0 { now_ms + 1800.0 } else { 0.0 };
                    } else {
                        self.reinit_pulses_left = 0;
                        self.waiting_reinit_rearm = false;
                    }
                }
            } else if rxoie && sys_rx_unmasked && Self::is_sram(sys_table) && Self::is_sram(sys_queue) && Self::is_sram(sys_cmd_buf) {
                self.send_shci_ready(bus, sys_queue, sys_cmd_buf);
            }
        }

        if !self.waiting_reinit_rearm && (bus.ipcc_status() & (1 << 16)) != 0 {
            if let Some((pkt, prefer_cs)) = self.pending_ble_events.pop_front() {
                if !self.push_raw_ble_packet(bus, &pkt, prefer_cs) {
                    self.pending_ble_events.push_front((pkt, prefer_cs));
                }
            }
        }

        let tx_mask = bus.ipcc_take_c1_tx();
        if tx_mask == 0 {
            return;
        }
        if tx_mask & IPCC_CH_SYS_BIT != 0 {
            self.handle_sys_cmd(bus, now_ms);
        }
        if tx_mask & IPCC_CH_BLE_BIT != 0 {
            self.handle_ble_cmd(bus);
        }
        if tx_mask & IPCC_CH_ACL_BIT != 0 {
            self.handle_acl_tx(bus);
        }
        if tx_mask & IPCC_CH_MM_BIT != 0 {
            bus.ipcc_c2_clear(IPCC_CH_MM_BIT);
        }
    }

    fn handle_sys_cmd(&mut self, bus: &mut dyn Wb55Bus, now_ms: f64) {
        self.sys_cmds += 1;
        let sys_table = bus.read32(MB_REF_TABLE_ADDR + 0x0c);
        if !Self::is_sram(sys_table) {
            bus.ipcc_c2_clear(IPCC_CH_SYS_BIT);
            return;
        }
        let cmd_buf = bus.read32(sys_table);
        if !Self::is_sram(cmd_buf) {
            bus.ipcc_c2_clear(IPCC_CH_SYS_BIT);
            return;
        }
        let hdr = Self::read_bytes(bus, cmd_buf + 8, 4);
        let opcode = (hdr[1] as u16) | ((hdr[2] as u16) << 8);
        let resp_payload: Vec<u8> = match opcode {
            SHCI_OPCODE_C2_BLE_INIT => {
                self.ble_init_done = true;
                self.alive = true;
                self.ready_sent = true;
                self.waiting_reinit_rearm = false;
                self.reinit_pulses_left = 0;
                vec![0x00]
            }
            SHCI_OPCODE_C2_REINIT => {
                let ble_tbl = bus.read32(MB_REF_TABLE_ADDR + 0x04);
                if Self::is_sram(ble_tbl) {
                    let eq = bus.read32(ble_tbl + 0x08);
                    if Self::is_sram(eq) {
                        bus.write32(eq, eq);
                        bus.write32(eq + 4, eq);
                    }
                }
                let sys_q = bus.read32(sys_table + 0x04);
                if Self::is_sram(sys_q) {
                    bus.write32(sys_q, sys_q);
                    bus.write32(sys_q + 4, sys_q);
                }
                self.ble_init_done = false;
                self.ready_sent = false;
                self.pending_ble_events.clear();
                self.waiting_reinit_rearm = true;
                self.reinit_low_seen = false;
                self.reinit_polls = 0;
                self.reinit_ready_at_ms = if now_ms > 0.0 { now_ms + 250.0 } else { 0.0 };
                self.reinit_pulses_left = 2;
                self.reinit_count += 1;
                self.advertising = false;
                self.scanning = false;
                self.connected_handles.clear();
                vec![0x00]
            }
            SHCI_OPCODE_C2_FUS_GET_STATE => vec![0x00, 0x00],
            SHCI_OPCODE_C2_FUS_GET_FW_VERSION => vec![0x00, 0x01, 0x14, 0x00, 0x00],
            SHCI_OPCODE_C2_SET_SYSTEM_CLOCK => {
                let sel = if hdr[3] >= 1 { Self::read_bytes(bus, cmd_buf + 12, 1)[0] } else { 0 };
                let cfgr_addr = RCC_BASE_WB55 + RCC_CFGR_OFFSET;
                let cfgr = bus.read32(cfgr_addr);
                if sel == 0x00 {
                    bus.write32(cfgr_addr, (cfgr & !0x3) | 0x3); // HSE -> PLL
                } else if sel == 0x01 || sel == 0x02 {
                    bus.write32(cfgr_addr, (cfgr & !0x3) | 0x2); // PLL -> HSE
                    if sel == 0x02 {
                        let cr_addr = RCC_BASE_WB55 + RCC_CR_OFFSET;
                        let cr = bus.read32(cr_addr);
                        bus.write32(cr_addr, cr & !(1 << 24)); // PLLON = 0
                    }
                }
                vec![0x00]
            }
            SHCI_OPCODE_C2_CONFIG
            | SHCI_OPCODE_C2_DEBUG_INIT
            | SHCI_OPCODE_C2_SET_FLASH_ACTIVITY
            | SHCI_OPCODE_C2_FLASH_ERASE_ACTIVITY
            | SHCI_OPCODE_C2_CONCURRENT_SET_MODE => {
                self.waiting_reinit_rearm = false;
                self.reinit_pulses_left = 0;
                vec![0x00]
            }
            SHCI_OPCODE_C2_SYSTEM_CONFIG
            | SHCI_OPCODE_C2_EXTPA_CONFIG
            | _ => vec![0x00],
        };

        let plen = 3 + resp_payload.len();
        let mut rsp = Vec::with_capacity(3 + plen);
        rsp.push(TL_SYSRSP_PKT_TYPE);
        rsp.push(HCI_EVT_CMD_COMPLETE);
        rsp.push(plen as u8);
        rsp.push(1);
        rsp.push((opcode & 0xff) as u8);
        rsp.push((opcode >> 8) as u8);
        rsp.extend_from_slice(&resp_payload);
        // Write to both cmdBuf+0 (shci_send memcpy) and cmdBuf+8 (TL_CmdPacket_t overlay).
        Self::write_bytes(bus, cmd_buf, &rsp);
        Self::write_bytes(bus, cmd_buf + 8, &rsp);
        bus.ipcc_c2_clear(IPCC_CH_SYS_BIT);
    }

    fn handle_ble_cmd(&mut self, bus: &mut dyn Wb55Bus) {
        self.hci_cmds += 1;
        let ble_table = bus.read32(MB_REF_TABLE_ADDR + 0x04);
        if !Self::is_sram(ble_table) {
            bus.ipcc_c2_clear(IPCC_CH_BLE_BIT);
            return;
        }
        let cmd_buf = bus.read32(ble_table);
        if !Self::is_sram(cmd_buf) {
            bus.ipcc_c2_clear(IPCC_CH_BLE_BIT);
            return;
        }
        let hdr = Self::read_bytes(bus, cmd_buf + 8, 4);
        let opcode = (hdr[1] as u16) | ((hdr[2] as u16) << 8);
        let plen = hdr[3] as usize;
        let params = if plen > 0 { Self::read_bytes(bus, cmd_buf + 12, plen) } else { Vec::new() };

        // Mirror outbound H4 command for external transports (ble-air / Bumble / gateway).
        let mut h4 = Vec::with_capacity(4 + params.len());
        h4.push(TL_BLECMD_PKT_TYPE);
        h4.push((opcode & 0xff) as u8);
        h4.push((opcode >> 8) as u8);
        h4.push(params.len() as u8);
        h4.extend_from_slice(&params);
        self.emit_h4_tx(h4);

        if opcode == HCI_LE_CREATE_CONNECTION && params.len() >= 13 {
            bus.ipcc_c2_clear(IPCC_CH_BLE_BIT);
            self.push_ble_event(bus, HCI_EVT_CMD_STATUS, &[0x00, 0x01, (opcode & 0xff) as u8, (opcode >> 8) as u8]);
            let handle = self.next_conn_handle;
            self.next_conn_handle += 1;
            self.connected_handles.insert(handle);
            let mut cc = vec![0u8; 19];
            cc[0] = 0x01; // LE Connection Complete
            cc[2] = (handle & 0xff) as u8;
            cc[3] = (handle >> 8) as u8;
            cc[5] = params[5];
            cc[6..12].copy_from_slice(&params[6..12]);
            cc[12] = 0x18;
            cc[16] = 0x2a;
            self.push_ble_event(bus, HCI_EVT_LE_META, &cc);
            return;
        }

        if (opcode == HCI_DISCONNECT || opcode == ACI_GAP_TERMINATE) && params.len() >= 2 {
            let handle = (params[0] as u16) | ((params[1] as u16) << 8);
            let reason = if params.len() >= 3 { params[2] } else { 0x16 };
            self.connected_handles.remove(&handle);
            bus.ipcc_c2_clear(IPCC_CH_BLE_BIT);
            self.push_ble_event(bus, HCI_EVT_CMD_STATUS, &[0x00, 0x01, (opcode & 0xff) as u8, (opcode >> 8) as u8]);
            self.push_ble_event(bus, HCI_EVT_DISCONN_COMPLETE, &[0x00, params[0], params[1], reason]);
            return;
        }

        if opcode == HCI_LE_START_ENCRYPTION && params.len() >= 2 {
            bus.ipcc_c2_clear(IPCC_CH_BLE_BIT);
            self.push_ble_event(bus, HCI_EVT_CMD_STATUS, &[0x00, 0x01, (opcode & 0xff) as u8, (opcode >> 8) as u8]);
            self.push_ble_event(bus, HCI_EVT_ENCRYPTION_CHANGE, &[0x00, params[0], params[1], 0x01]);
            return;
        }

        if opcode == HCI_LE_READ_REMOTE_FEATURES && params.len() >= 2 {
            bus.ipcc_c2_clear(IPCC_CH_BLE_BIT);
            self.push_ble_event(bus, HCI_EVT_CMD_STATUS, &[0x00, 0x01, (opcode & 0xff) as u8, (opcode >> 8) as u8]);
            let mut rf = vec![0u8; 12];
            rf[0] = LE_META_READ_REMOTE_FEATURES_COMPLETE;
            rf[1] = 0x00; // status = success
            rf[2] = params[0];
            rf[3] = params[1];
            rf[4] = 0xff; // LE Encryption | Conn Params | Ext Reject | Slave-Init | Ping | DLE | Privacy | Ext Scan
            rf[5] = 0x01; // LE 2M PHY
            self.push_ble_event(bus, HCI_EVT_LE_META, &rf);
            return;
        }

        if opcode == HCI_LE_CONNECTION_UPDATE && params.len() >= 10 {
            bus.ipcc_c2_clear(IPCC_CH_BLE_BIT);
            self.push_ble_event(bus, HCI_EVT_CMD_STATUS, &[0x00, 0x01, (opcode & 0xff) as u8, (opcode >> 8) as u8]);
            let mut cu = vec![0u8; 10];
            cu[0] = LE_META_CONN_UPDATE_COMPLETE;
            cu[1] = 0x00; // status = success
            cu[2] = params[0];
            cu[3] = params[1];
            cu[4] = params[4]; // interval max low
            cu[5] = params[5]; // interval max high
            cu[6] = params[6]; // latency low
            cu[7] = params[7]; // latency high
            cu[8] = params[8]; // supervision timeout low
            cu[9] = params[9]; // supervision timeout high
            self.push_ble_event(bus, HCI_EVT_LE_META, &cu);
            return;
        }

        if opcode == HCI_LE_SET_PHY && params.len() >= 5 {
            let tx_phy = if (params[3] & 0x02) != 0 { 2 } else { 1 };
            let rx_phy = if (params[4] & 0x02) != 0 { 2 } else { 1 };
            self.default_tx_phys = tx_phy;
            self.default_rx_phys = rx_phy;
            bus.ipcc_c2_clear(IPCC_CH_BLE_BIT);
            self.push_ble_event(bus, HCI_EVT_CMD_STATUS, &[0x00, 0x01, (opcode & 0xff) as u8, (opcode >> 8) as u8]);
            let pu = [LE_META_PHY_UPDATE_COMPLETE, 0x00, params[0], params[1], tx_phy, rx_phy];
            self.push_ble_event(bus, HCI_EVT_LE_META, &pu);
            return;
        }

        if opcode == HCI_LE_SET_DATA_LENGTH && params.len() >= 6 {
            let tx_octets = ((params[2] as u16) | ((params[3] as u16) << 8)).clamp(27, 251);
            let tx_time = ((params[4] as u16) | ((params[5] as u16) << 8)).clamp(328, 17040);
            self.suggested_max_tx_octets = tx_octets;
            self.suggested_max_tx_time = tx_time;
            let ret = [0x00, params[0], params[1]];
            let cc = [1, (opcode & 0xff) as u8, (opcode >> 8) as u8, ret[0], ret[1], ret[2]];
            bus.ipcc_c2_clear(IPCC_CH_BLE_BIT);
            self.push_ble_event(bus, HCI_EVT_CMD_COMPLETE, &cc);
            let dlc = [
                LE_META_DATA_LENGTH_CHANGE,
                params[0], params[1],
                (tx_octets & 0xff) as u8, (tx_octets >> 8) as u8,
                (tx_time & 0xff) as u8, (tx_time >> 8) as u8,
                (tx_octets & 0xff) as u8, (tx_octets >> 8) as u8,
                (tx_time & 0xff) as u8, (tx_time >> 8) as u8,
            ];
            self.push_ble_event(bus, HCI_EVT_LE_META, &dlc);
            return;
        }

        let ret = self.build_local_hci_response(opcode, &params);
        let mut cc_payload = Vec::with_capacity(3 + ret.len());
        cc_payload.push(1);
        cc_payload.push((opcode & 0xff) as u8);
        cc_payload.push((opcode >> 8) as u8);
        cc_payload.extend_from_slice(&ret);
        let mut pkt = Vec::with_capacity(3 + cc_payload.len());
        pkt.push(TL_BLEEVT_PKT_TYPE);
        pkt.push(HCI_EVT_CMD_COMPLETE);
        pkt.push(cc_payload.len() as u8);
        pkt.extend_from_slice(&cc_payload);
        // Defer BLE CMD_COMPLETE by 1 poll cycle so Core1 exits IPCC TX/SHCI_RESET
        // before IPCC_C1_RX fires (prevents ISR IPCC_C1_RX furi_check crash).
        bus.ipcc_c2_clear(IPCC_CH_BLE_BIT);
        self.pending_ble_events.push_back((pkt, true));
    }

    fn handle_acl_tx(&mut self, bus: &mut dyn Wb55Bus) {
        let ble_table = bus.read32(MB_REF_TABLE_ADDR + 0x04);
        if Self::is_sram(ble_table) {
            let acl_buf = bus.read32(ble_table + 0x0c);
            if Self::is_sram(acl_buf) {
                let hdr = Self::read_bytes(bus, acl_buf + 8, 5);
                let handle = (hdr[1] as u16) | (((hdr[2] & 0x0f) as u16) << 8);
                let data_len = ((hdr[3] as u16) | ((hdr[4] as u16) << 8)) as usize;
                if data_len > 0 && data_len <= 512 {
                    let mut h4 = Self::read_bytes(bus, acl_buf + 8, 5 + data_len);
                    h4[0] = TL_ACL_DATA_PKT_TYPE;
                    self.acl_tx += 1;
                    self.emit_h4_tx(h4);
                    self.push_ble_event(
                        bus,
                        HCI_EVT_NUM_COMPLETED_PACKETS,
                        &[0x01, (handle & 0xff) as u8, (handle >> 8) as u8, 0x01, 0x00],
                    );
                }
            }
        }
        bus.ipcc_c2_clear(IPCC_CH_ACL_BIT);
    }

    fn push_raw_ble_packet(&mut self, bus: &mut dyn Wb55Bus, pkt: &[u8], prefer_cs: bool) -> bool {
        let st = bus.ipcc_status();
        // Require RXOIE (bit 16), BLE RX channel unmasked (bit 24), and channel idle (bit 8 clear)
        // so we never overwrite cs_buf or mutate evt_queue while Core1 is still draining it.
        if (st & (1 << 16)) == 0 || (st & (1 << 24)) == 0 || (st & (1 << 8)) != 0 {
            return false;
        }
        let ble_table = bus.read32(MB_REF_TABLE_ADDR + 0x04);
        if !Self::is_sram(ble_table) {
            return false;
        }
        let evt_queue = bus.read32(ble_table + 0x08);
        if !Self::is_sram(evt_queue) {
            return false;
        }
        let mut node = 0;
        if prefer_cs {
            let cs_buf = bus.read32(ble_table + 0x04);
            if Self::is_sram(cs_buf) {
                node = cs_buf;
            }
        }
        if node == 0 {
            node = Self::alloc_free_event_buf(bus);
        }
        if node == 0 {
            let cs_buf = bus.read32(ble_table + 0x04);
            if !Self::is_sram(cs_buf) {
                return false;
            }
            node = cs_buf;
        }
        Self::write_bytes(bus, node + 8, pkt);
        Self::list_insert_tail(bus, evt_queue, node, true);
        bus.ipcc_c2_raise(IPCC_CH_BLE_BIT);
        true
    }

    fn push_ble_event(&mut self, bus: &mut dyn Wb55Bus, evt_code: u8, payload: &[u8]) -> bool {
        let mut pkt = Vec::with_capacity(3 + payload.len());
        pkt.push(TL_BLEEVT_PKT_TYPE);
        pkt.push(evt_code);
        pkt.push(payload.len() as u8);
        pkt.extend_from_slice(payload);
        let prefer_cs = evt_code == HCI_EVT_CMD_COMPLETE || evt_code == HCI_EVT_CMD_STATUS;
        self.push_raw_ble_packet(bus, &pkt, prefer_cs)
    }

    /// Inject one or more coalesced H4 frames (from gateway, Bumble, ble-air, or real HCI).
    pub fn push_h4_rx(&mut self, bus: &mut dyn Wb55Bus, data: &[u8]) -> bool {
        let mut offset = 0usize;
        let mut any_ok = false;
        while offset + 3 <= data.len() {
            let pkt_type = data[offset];
            let frame_len = match pkt_type {
                TL_BLEEVT_PKT_TYPE => 3 + data[offset + 2] as usize,
                TL_ACL_DATA_PKT_TYPE => {
                    if offset + 5 > data.len() { break; }
                    5 + (data[offset + 3] as usize | ((data[offset + 4] as usize) << 8))
                }
                TL_BLECMD_PKT_TYPE => {
                    if offset + 4 > data.len() { break; }
                    4 + data[offset + 3] as usize
                }
                _ => break,
            };
            if frame_len == 0 || offset + frame_len > data.len() {
                break;
            }
            let frame = &data[offset..offset + frame_len];
            offset += frame_len;
            match pkt_type {
                TL_BLEEVT_PKT_TYPE => {
                    let evt_code = frame[1];
                    let payload = &frame[3..];
                    // The native Core2 controller already emits CMD_COMPLETE / CMD_STATUS
                    // locally for every command Core1 sends. Dropping those from external
                    // H4 RX prevents room peers / bridges from injecting duplicate or
                    // truncated responses that corrupt HciCmdEventQueue.
                    if evt_code == HCI_EVT_CMD_COMPLETE || evt_code == HCI_EVT_CMD_STATUS {
                        any_ok = true;
                        continue;
                    }
                    let mut is_adv = false;
                    if evt_code == HCI_EVT_LE_META && !payload.is_empty() {
                        if payload[0] == 0x02 && payload.len() >= 10 {
                            is_adv = true;
                            self.adv_reports += 1;
                        } else if payload[0] == 0x01 && payload.len() >= 12 && payload[1] == 0x00 {
                            let h = (payload[2] as u16) | ((payload[3] as u16) << 8);
                            self.connected_handles.insert(h);
                        }
                    } else if evt_code == HCI_EVT_DISCONN_COMPLETE && payload.len() >= 3 {
                        let h = (payload[1] as u16) | ((payload[2] as u16) << 8);
                        self.connected_handles.remove(&h);
                    }
                    if is_adv && (!self.ble_init_done || !self.scanning) {
                        any_ok = true;
                        continue;
                    }
                    if !self.ble_init_done && self.ready_sent {
                        any_ok = true;
                        continue;
                    }
                    if self.push_ble_event(bus, evt_code, payload) {
                        any_ok = true;
                    }
                }
                TL_ACL_DATA_PKT_TYPE => {
                    self.acl_rx += 1;
                    if self.push_raw_ble_packet(bus, frame, false) {
                        any_ok = true;
                    }
                }
                TL_BLECMD_PKT_TYPE => {
                    let opcode = (frame[1] as u16) | ((frame[2] as u16) << 8);
                    let params = &frame[4..];
                    let ret = self.build_local_hci_response(opcode, params);
                    let mut cc = Vec::with_capacity(6 + ret.len());
                    cc.push(TL_BLEEVT_PKT_TYPE);
                    cc.push(HCI_EVT_CMD_COMPLETE);
                    cc.push((3 + ret.len()) as u8);
                    cc.push(1);
                    cc.push((opcode & 0xff) as u8);
                    cc.push((opcode >> 8) as u8);
                    cc.extend_from_slice(&ret);
                    self.emit_h4_tx(cc);
                    any_ok = true;
                }
                _ => {}
            }
        }
        any_ok
    }

    fn mirror_adv_to_h4(&mut self) {
        if !self.adv_data.is_empty() {
            let dlen = self.adv_data.len().min(31);
            let mut set_data = vec![0u8; 36];
            set_data[0] = TL_BLECMD_PKT_TYPE;
            set_data[1] = (HCI_LE_SET_ADV_DATA & 0xff) as u8;
            set_data[2] = (HCI_LE_SET_ADV_DATA >> 8) as u8;
            set_data[3] = 32;
            set_data[4] = dlen as u8;
            set_data[5..5 + dlen].copy_from_slice(&self.adv_data[..dlen]);
            self.emit_h4_tx(set_data);
        }
        self.emit_h4_tx(vec![
            TL_BLECMD_PKT_TYPE,
            (HCI_LE_SET_ADV_ENABLE & 0xff) as u8,
            (HCI_LE_SET_ADV_ENABLE >> 8) as u8,
            1,
            u8::from(self.advertising),
        ]);
    }

    fn build_local_hci_response(&mut self, opcode: u16, params: &[u8]) -> Vec<u8> {
        match opcode {
            HCI_RESET => {
                self.advertising = false;
                self.scanning = false;
                self.random_addr = [0u8; 6];
                self.adv_data.clear();
                self.scan_rsp_data.clear();
                self.connected_handles.clear();
                self.white_list.clear();
                vec![0x00]
            }
            HCI_SET_EVENT_MASK
            | HCI_LE_SET_EVENT_MASK
            | HCI_LE_CREATE_CONNECTION_CANCEL
            | HCI_LE_CONNECTION_UPDATE
            | HCI_LE_READ_REMOTE_FEATURES
            | ACI_HAL_SET_TX_POWER_LEVEL
            | ACI_GAP_SET_IO_CAPABILITY
            | ACI_GAP_SET_AUTH_REQUIREMENT
            | ACI_GAP_CONFIGURE_WHITELIST
            | ACI_GATT_INIT => vec![0x00],
            HCI_LE_SET_RANDOM_ADDR => {
                if params.len() >= 6 {
                    self.random_addr.copy_from_slice(&params[..6]);
                }
                vec![0x00]
            }
            HCI_LE_SET_ADV_PARAMS => {
                if params.len() >= 6 {
                    self.adv_interval_min = (params[0] as u16) | ((params[1] as u16) << 8);
                    self.adv_interval_max = (params[2] as u16) | ((params[3] as u16) << 8);
                    self.adv_type = params[4];
                    self.own_addr_type = params[5];
                }
                vec![0x00]
            }
            HCI_LE_SET_SCAN_PARAMS => {
                if params.len() >= 5 {
                    self.scan_type = params[0];
                    self.scan_interval = (params[1] as u16) | ((params[2] as u16) << 8);
                    self.scan_window = (params[3] as u16) | ((params[4] as u16) << 8);
                }
                vec![0x00]
            }
            HCI_READ_RSSI => {
                let (h0, h1) = if params.len() >= 2 { (params[0], params[1]) } else { (0x40, 0x00) };
                vec![0x00, h0, h1, (-45i8) as u8]
            }
            HCI_READ_LOCAL_VERSION => vec![0x00, 0x09, 0x01, 0x00, 0x09, 0x30, 0x00, 0x01, 0x00],
            HCI_READ_LOCAL_COMMANDS => vec![0x00; 65],
            HCI_READ_LOCAL_FEATURES => vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x60, 0x00, 0x00, 0x00],
            HCI_READ_BD_ADDR => {
                let mut out = vec![0x00];
                out.extend_from_slice(&self.bd_addr);
                out
            }
            HCI_LE_READ_BUFFER_SIZE => vec![0x00, 0xfb, 0x00, 0x08],
            HCI_LE_READ_LOCAL_FEATURES => vec![0x00, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            HCI_LE_READ_ADV_TX_POWER => vec![0x00, 0x00],
            HCI_LE_SET_ADV_DATA => {
                if !params.is_empty() {
                    let dlen = (params[0] as usize).min(31).min(params.len() - 1);
                    self.adv_data = params[1..1 + dlen].to_vec();
                }
                vec![0x00]
            }
            HCI_LE_SET_SCAN_RSP_DATA => {
                if !params.is_empty() {
                    let dlen = (params[0] as usize).min(31).min(params.len() - 1);
                    self.scan_rsp_data = params[1..1 + dlen].to_vec();
                }
                vec![0x00]
            }
            HCI_LE_SET_ADV_ENABLE => {
                self.advertising = params.first().copied().unwrap_or(0) != 0;
                vec![0x00]
            }
            HCI_LE_SET_SCAN_ENABLE => {
                self.scanning = params.first().copied().unwrap_or(0) != 0;
                vec![0x00]
            }
            HCI_LE_READ_WHITE_LIST_SIZE => vec![0x00, 0x10],
            HCI_LE_CLEAR_WHITE_LIST => {
                self.white_list.clear();
                vec![0x00]
            }
            HCI_LE_ADD_DEVICE_TO_WHITE_LIST => {
                if params.len() >= 7 {
                    let mut mac = [0u8; 6];
                    mac.copy_from_slice(&params[1..7]);
                    self.white_list.insert((params[0], mac));
                }
                vec![0x00]
            }
            HCI_LE_REMOVE_DEVICE_FROM_WHITE_LIST => {
                if params.len() >= 7 {
                    let mut mac = [0u8; 6];
                    mac.copy_from_slice(&params[1..7]);
                    self.white_list.remove(&(params[0], mac));
                }
                vec![0x00]
            }
            HCI_LE_READ_SUPPORTED_STATES => vec![0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0x03, 0x00, 0x00],
            HCI_LE_SET_DATA_LENGTH => {
                if params.len() >= 2 { vec![0x00, params[0], params[1]] } else { vec![0x00, 0x40, 0x00] }
            }
            HCI_LE_READ_SUGGESTED_DEFAULT_DATA_LEN => vec![
                0x00,
                (self.suggested_max_tx_octets & 0xff) as u8,
                (self.suggested_max_tx_octets >> 8) as u8,
                (self.suggested_max_tx_time & 0xff) as u8,
                (self.suggested_max_tx_time >> 8) as u8,
            ],
            HCI_LE_WRITE_SUGGESTED_DEFAULT_DATA_LEN => {
                if params.len() >= 4 {
                    self.suggested_max_tx_octets = (params[0] as u16) | ((params[1] as u16) << 8);
                    self.suggested_max_tx_time = (params[2] as u16) | ((params[3] as u16) << 8);
                }
                vec![0x00]
            }
            HCI_LE_READ_MAX_DATA_LENGTH => vec![0x00, 0xfb, 0x00, 0x48, 0x08, 0xfb, 0x00, 0x48, 0x08],
            HCI_LE_READ_PHY => {
                let (h0, h1) = if params.len() >= 2 { (params[0], params[1]) } else { (0x40, 0x00) };
                vec![0x00, h0, h1, self.default_tx_phys.max(1) & 0x03, self.default_rx_phys.max(1) & 0x03]
            }
            HCI_LE_SET_DEFAULT_PHY => {
                if params.len() >= 3 {
                    self.default_tx_phys = params[1].max(1);
                    self.default_rx_phys = params[2].max(1);
                }
                vec![0x00]
            }
            HCI_LE_SET_PHY => vec![0x00],
            HCI_LE_RAND => {
                let mut out = vec![0x00; 9];
                for b in &mut out[1..] {
                    self.rand_state = self.rand_state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    *b = (self.rand_state >> 24) as u8;
                }
                out
            }
            ACI_HAL_WRITE_CONFIG_DATA => {
                if params.len() >= 2 {
                    let off = params[0];
                    let len = params[1] as usize;
                    if params.len() >= 2 + len {
                        let val = params[2..2 + len].to_vec();
                        if off == 0x00 && len >= 6 {
                            self.bd_addr.copy_from_slice(&val[..6]);
                        }
                        self.config_data.insert(off, val);
                    }
                }
                vec![0x00]
            }
            ACI_HAL_READ_CONFIG_DATA => {
                let off = params.first().copied().unwrap_or(0);
                let val = if off == 0x00 {
                    self.bd_addr.to_vec()
                } else {
                    self.config_data.get(&off).cloned().unwrap_or_default()
                };
                let mut out = Vec::with_capacity(2 + val.len());
                out.push(0x00);
                out.push(val.len() as u8);
                out.extend_from_slice(&val);
                out
            }
            ACI_GAP_INIT => {
                let svc_h = self.next_gatt_handle;
                let name_h = self.next_gatt_handle + 1;
                let app_h = self.next_gatt_handle + 2;
                self.next_gatt_handle += 3;
                vec![
                    0x00,
                    (svc_h & 0xff) as u8, (svc_h >> 8) as u8,
                    (name_h & 0xff) as u8, (name_h >> 8) as u8,
                    (app_h & 0xff) as u8, (app_h >> 8) as u8,
                ]
            }
            ACI_GAP_SET_NON_DISCOVERABLE => {
                self.advertising = false;
                self.mirror_adv_to_h4();
                vec![0x00]
            }
            ACI_GAP_SET_DISCOVERABLE => {
                self.advertising = true;
                self.mirror_adv_to_h4();
                vec![0x00]
            }
            ACI_GAP_UPDATE_ADV_DATA => {
                if !params.is_empty() {
                    let dlen = (params[0] as usize).min(31).min(params.len() - 1);
                    self.adv_data = params[1..1 + dlen].to_vec();
                    if self.advertising {
                        self.mirror_adv_to_h4();
                    }
                }
                vec![0x00]
            }
            ACI_HAL_GET_LINK_STATUS => {
                // Status + 8 link status bytes + 8 × u16 connection handles (LE)
                let mut out = vec![0x00; 1 + 8 + 16];
                let mut handles: Vec<u16> = self.connected_handles.iter().copied().collect();
                handles.sort_unstable();
                for (i, &h) in handles.iter().take(8).enumerate() {
                    out[1 + i] = 0x05; // Connected as peripheral
                    let b = h.to_le_bytes();
                    out[9 + i * 2] = b[0];
                    out[9 + i * 2 + 1] = b[1];
                }
                out
            }
            ACI_GATT_ADD_SERVICE => {
                let h = self.next_gatt_handle;
                self.next_gatt_handle += 1;
                self.gatt_services.push(h);
                vec![0x00, (h & 0xff) as u8, (h >> 8) as u8]
            }
            ACI_GATT_ADD_CHAR => {
                let h = self.next_gatt_handle;
                self.next_gatt_handle += 2; // attr handle + value handle
                // ST ACI_GATT_ADD_CHAR: svc_h(2), uuid_type(1), uuid(2 or 16), char_val_len(2)
                let uuid_len = if params.len() >= 3 && params[2] == 0x02 { 16 } else { 2 };
                let len_off = 3 + uuid_len;
                let max_len = if params.len() >= len_off + 2 {
                    ((params[len_off] as usize) | ((params[len_off + 1] as usize) << 8)).min(512)
                } else {
                    20
                };
                self.gatt_chars.insert(
                    h,
                    GattChar {
                        handle: h,
                        max_len,
                        value: Vec::new(),
                    },
                );
                vec![0x00, (h & 0xff) as u8, (h >> 8) as u8]
            }
            ACI_GATT_ADD_CHAR_DESC => {
                let h = self.next_gatt_handle;
                self.next_gatt_handle += 1;
                vec![0x00, (h & 0xff) as u8, (h >> 8) as u8]
            }
            ACI_GATT_UPDATE_CHAR_VALUE => {
                // ST ACI_GATT_UPDATE_CHAR_VALUE: svc_h(2), char_h(2), val_off(1), val_len(1), value(...)
                if params.len() >= 6 {
                    let char_h = (params[2] as u16) | ((params[3] as u16) << 8);
                    let val_off = params[4] as usize;
                    let val_len = params[5] as usize;
                    if params.len() >= 6 + val_len {
                        let data = &params[6..6 + val_len];
                        let entry = self.gatt_chars.entry(char_h).or_insert_with(|| GattChar {
                            handle: char_h,
                            max_len: val_off + val_len,
                            value: Vec::new(),
                        });
                        if entry.value.len() < val_off + val_len {
                            entry.value.resize(val_off + val_len, 0);
                        }
                        entry.value[val_off..val_off + val_len].copy_from_slice(data);
                    }
                }
                vec![0x00]
            }
            ACI_GATT_READ_HANDLE_VALUE => {
                // ST ACI_GATT_READ_HANDLE_VALUE: attr_h(2), offset(2), data_len_to_read(2)
                let attr_h = if params.len() >= 2 {
                    (params[0] as u16) | ((params[1] as u16) << 8)
                } else {
                    0
                };
                let offset = if params.len() >= 4 {
                    (params[2] as usize) | ((params[3] as usize) << 8)
                } else {
                    0
                };
                let max_read = if params.len() >= 6 {
                    (params[4] as usize) | ((params[5] as usize) << 8)
                } else {
                    251
                };
                if let Some(ch) = self.gatt_chars.get(&attr_h) {
                    let total = ch.value.len();
                    let slice = if offset < total {
                        let end = (offset + max_read).min(total).min(offset + 240);
                        &ch.value[offset..end]
                    } else {
                        &[]
                    };
                    let mut out = Vec::with_capacity(5 + slice.len());
                    out.push(0x00); // status
                    out.push((total & 0xff) as u8);
                    out.push(((total >> 8) & 0xff) as u8);
                    out.push((slice.len() & 0xff) as u8);
                    out.push(((slice.len() >> 8) & 0xff) as u8);
                    out.extend_from_slice(slice);
                    out
                } else {
                    vec![0x00, 0x00, 0x00, 0x00, 0x00]
                }
            }
            _ => vec![0x00],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockBus {
        sram: Vec<u8>,
        regs: HashMap<u32, u32>,
        ipcc_st: u32,
        pending_tx: u32,
        raised: Vec<u32>,
        cleared: Vec<u32>,
    }

    impl MockBus {
        fn new() -> Self {
            Self {
                sram: vec![0u8; 0x10000],
                regs: HashMap::new(),
                ipcc_st: (1 << 16) | (1 << 24) | (1 << 25),
                pending_tx: 0,
                raised: Vec::new(),
                cleared: Vec::new(),
            }
        }
        fn write_bytes(&mut self, addr: u32, data: &[u8]) {
            let off = (addr - MB_REF_TABLE_ADDR) as usize;
            self.sram[off..off + data.len()].copy_from_slice(data);
        }
        fn read_bytes(&self, addr: u32, len: usize) -> Vec<u8> {
            let off = (addr - MB_REF_TABLE_ADDR) as usize;
            self.sram[off..off + len].to_vec()
        }
    }

    impl Wb55Bus for MockBus {
        fn read32(&mut self, addr: u32) -> u32 {
            if (MB_REF_TABLE_ADDR..MB_REF_TABLE_ADDR + 0x10000).contains(&addr) {
                let o = (addr - MB_REF_TABLE_ADDR) as usize;
                u32::from_le_bytes([self.sram[o], self.sram[o + 1], self.sram[o + 2], self.sram[o + 3]])
            } else {
                *self.regs.get(&addr).unwrap_or(&0)
            }
        }
        fn write32(&mut self, addr: u32, val: u32) {
            if (MB_REF_TABLE_ADDR..MB_REF_TABLE_ADDR + 0x10000).contains(&addr) {
                let o = (addr - MB_REF_TABLE_ADDR) as usize;
                self.sram[o..o + 4].copy_from_slice(&val.to_le_bytes());
            } else {
                self.regs.insert(addr, val);
            }
        }
        fn ipcc_status(&self) -> u32 { self.ipcc_st }
        fn ipcc_take_c1_tx(&mut self) -> u32 { let m = self.pending_tx; self.pending_tx = 0; m }
        fn ipcc_c2_raise(&mut self, ch_mask: u32) { self.raised.push(ch_mask); }
        fn ipcc_c2_clear(&mut self, ch_mask: u32) { self.cleared.push(ch_mask); }
    }

    #[test]
    fn wb55_ble_full_shci_hci_aci_acl_and_coalesced_h4() {
        let mut bus = MockBus::new();
        let (dev_info, ble_tbl, sys_tbl, mm_tbl) = (0x2003_0080, 0x2003_0100, 0x2003_0200, 0x2003_0300);
        let (sys_cmd, sys_q, spare_sys) = (0x2003_1000, 0x2003_1100, 0x2003_1200);
        let (ble_cmd, ble_cs, ble_q, ble_acl) = (0x2003_2000, 0x2003_2100, 0x2003_2200, 0x2003_2300);
        let (free_q, node0) = (0x2003_3000, 0x2003_3100);

        bus.write32(MB_REF_TABLE_ADDR + 0x00, dev_info);
        bus.write32(MB_REF_TABLE_ADDR + 0x04, ble_tbl);
        bus.write32(MB_REF_TABLE_ADDR + 0x0c, sys_tbl);
        bus.write32(MB_REF_TABLE_ADDR + 0x10, mm_tbl);
        bus.write32(sys_tbl, sys_cmd);
        bus.write32(sys_tbl + 4, sys_q);
        bus.write32(sys_q, sys_q);
        bus.write32(sys_q + 4, sys_q);
        bus.write32(ble_tbl, ble_cmd);
        bus.write32(ble_tbl + 4, ble_cs);
        bus.write32(ble_tbl + 8, ble_q);
        bus.write32(ble_tbl + 12, ble_acl);
        bus.write32(ble_q, ble_q);
        bus.write32(ble_q + 4, ble_q);
        bus.write32(mm_tbl + 4, spare_sys);
        bus.write32(mm_tbl + 16, free_q);
        bus.write32(free_q, node0);
        bus.write32(free_q + 4, node0);
        bus.write32(node0, free_q);
        bus.write32(node0 + 4, free_q);

        let mut core = Wb55BleCore { enabled: true, ..Default::default() };

        // 1. SHCI_READY + MB_DeviceInfoTable_t (BLE_FULL = 0x01)
        core.step(&mut bus);
        assert!(core.ready_sent && core.alive);
        assert_eq!(bus.read32(dev_info + 0x18), 0x01);
        assert_eq!(bus.read_bytes(spare_sys + 8, 6), vec![0x12, 0xff, 0x03, 0x00, 0x92, 0x00]);

        // 2. SHCI_C2_SetSystemClock (0xFC79): PLL -> HSE
        bus.write32(RCC_BASE_WB55 + RCC_CFGR_OFFSET, 0x0f);
        bus.write_bytes(sys_cmd + 8, &[0x10, 0x79, 0xfc, 0x01, 0x01]);
        bus.pending_tx = IPCC_CH_SYS_BIT;
        core.step(&mut bus);
        assert_eq!(bus.read32(RCC_BASE_WB55 + RCC_CFGR_OFFSET) & 0x3, 0x2);
        assert_eq!(bus.read_bytes(sys_cmd, 7), vec![0x11, 0x0e, 0x04, 0x01, 0x79, 0xfc, 0x00]);

        // 3. SHCI_C2_BLE_INIT (0xFC66)
        bus.write_bytes(sys_cmd + 8, &[0x10, 0x66, 0xfc, 0x00]);
        bus.pending_tx = IPCC_CH_SYS_BIT;
        core.step(&mut bus);
        assert!(core.ble_init_done);

        // 4. HCI_READ_BD_ADDR (0x1009) -> cs_buffer (1-poll deferred)
        bus.write_bytes(ble_cmd + 8, &[0x01, 0x09, 0x10, 0x00]);
        bus.pending_tx = IPCC_CH_BLE_BIT;
        core.step(&mut bus);
        core.step(&mut bus);
        assert_eq!(bus.read_bytes(ble_cs + 8, 7), vec![0x04, 0x0e, 0x0a, 0x01, 0x09, 0x10, 0x00]);
        assert_eq!(core.take_h4_tx(), vec![0x01, 0x09, 0x10, 0x00]);

        // 5. ST ACI_GAP_INIT (0xFC8A) & ACI_GAP_SET_DISCOVERABLE (0xFC83)
        bus.write_bytes(ble_cmd + 8, &[0x01, 0x8a, 0xfc, 0x03, 0x01, 0x00, 0x04]);
        bus.pending_tx = IPCC_CH_BLE_BIT;
        core.step(&mut bus);
        core.step(&mut bus);
        assert_eq!(bus.read_bytes(ble_cs + 8, 7)[6], 0x00);

        bus.write_bytes(ble_cmd + 8, &[0x01, 0x83, 0xfc, 0x00]);
        bus.pending_tx = IPCC_CH_BLE_BIT;
        core.step(&mut bus);
        assert!(core.advertising);

        // 6. ACL TX on CH6 returns NUM_COMPLETED_PACKETS (0x13)
        bus.write_bytes(ble_acl + 8, &[0x02, 0x40, 0x20, 0x05, 0x00, 0x01, 0x00, 0x04, 0x00, 0x02]);
        bus.pending_tx = IPCC_CH_ACL_BIT;
        core.step(&mut bus);
        assert_eq!(core.acl_tx, 1);
        assert_eq!(bus.read_bytes(node0 + 8, 2), vec![0x04, 0x13]);

        // 7. Coalesced H4 RX: ADV report (when scanning=false) + ACL RX
        let coalesced = vec![
            0x04, 0x3e, 0x0c, 0x02, 0x01, 0x00, 0x00, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00, 0xc8,
            0x02, 0x40, 0x20, 0x05, 0x00, 0x01, 0x00, 0x04, 0x00, 0x03,
        ];
        assert!(core.push_h4_rx(&mut bus, &coalesced));
        assert_eq!(core.adv_reports, 1);
        assert_eq!(core.acl_rx, 1);

        // 8. External CMD_COMPLETE / CMD_STATUS from room peers are ignored (not raised on IPCC)
        bus.raised.clear();
        let dup_cc = vec![0x04, 0x0e, 0x04, 0x01, 0x04, 0xfd, 0x00];
        let dup_cs = vec![0x04, 0x0f, 0x04, 0x00, 0x01, 0x0d, 0x20];
        assert!(core.push_h4_rx(&mut bus, &dup_cc));
        assert!(core.push_h4_rx(&mut bus, &dup_cs));
        assert!(bus.raised.is_empty());
    }

    #[test]
    fn wb55_ble_reinit_timing_and_config_cancel() {
        let mut bus = MockBus::new();
        let dev_info = 0x2003_0100;
        let ble_tbl = 0x2003_0200;
        let sys_tbl = 0x2003_0300;
        let mm_tbl = 0x2003_0400;
        let sys_cmd = 0x2003_0500;
        let sys_q = 0x2003_0580;
        let ble_q = 0x2003_0680;
        let spare_sys = 0x2003_0800;

        bus.write32(MB_REF_TABLE_ADDR + 0x00, dev_info);
        bus.write32(MB_REF_TABLE_ADDR + 0x04, ble_tbl);
        bus.write32(MB_REF_TABLE_ADDR + 0x0c, sys_tbl);
        bus.write32(MB_REF_TABLE_ADDR + 0x10, mm_tbl);
        bus.write32(sys_tbl, sys_cmd);
        bus.write32(sys_tbl + 4, sys_q);
        bus.write32(sys_q, sys_q);
        bus.write32(sys_q + 4, sys_q);
        bus.write32(ble_tbl + 8, ble_q);
        bus.write32(ble_q, ble_q);
        bus.write32(ble_q + 4, ble_q);
        bus.write32(mm_tbl + 4, spare_sys);

        let mut core = Wb55BleCore { enabled: true, ..Default::default() };
        core.step_at(&mut bus, 1000.0);
        assert!(core.ready_sent);

        // Trigger SHCI_C2_REINIT (0xFC6F) at t=2000ms
        bus.write_bytes(sys_cmd + 8, &[0x10, 0x6f, 0xfc, 0x00]);
        bus.pending_tx = IPCC_CH_SYS_BIT;
        core.step_at(&mut bus, 2000.0);
        assert!(core.waiting_reinit_rearm);
        assert!(!core.ready_sent);
        assert_eq!(core.reinit_pulses_left, 2);

        // Before +250ms: READY must NOT fire yet
        core.step_at(&mut bus, 2100.0);
        assert!(!core.ready_sent);

        // At +250ms: pulse 1 fires and schedules pulse 2 at +1800ms
        core.step_at(&mut bus, 2251.0);
        assert_eq!(core.reinit_pulses_left, 1);
        assert!(core.waiting_reinit_rearm);

        // SHCI_C2_CONFIG (0xFC75) cancels any duplicate pulse 2
        bus.write_bytes(sys_cmd + 8, &[0x10, 0x75, 0xfc, 0x00]);
        bus.pending_tx = IPCC_CH_SYS_BIT;
        core.step_at(&mut bus, 3100.0);
        assert!(!core.waiting_reinit_rearm);
        assert_eq!(core.reinit_pulses_left, 0);
    }

    #[test]
    fn wb55_ble_gatt_le_meta_rssi_and_adv_inject() {
        let mut bus = MockBus::new();
        let (dev_info, ble_tbl, sys_tbl, mm_tbl) = (0x2003_0080, 0x2003_0100, 0x2003_0200, 0x2003_0300);
        let (sys_cmd, sys_q, spare_sys) = (0x2003_1000, 0x2003_1100, 0x2003_1200);
        let (ble_cmd, ble_cs, ble_q, ble_acl) = (0x2003_2000, 0x2003_2100, 0x2003_2200, 0x2003_2300);
        let (free_q, node0) = (0x2003_3000, 0x2003_3100);

        bus.write32(MB_REF_TABLE_ADDR + 0x00, dev_info);
        bus.write32(MB_REF_TABLE_ADDR + 0x04, ble_tbl);
        bus.write32(MB_REF_TABLE_ADDR + 0x0c, sys_tbl);
        bus.write32(MB_REF_TABLE_ADDR + 0x10, mm_tbl);
        bus.write32(sys_tbl, sys_cmd);
        bus.write32(sys_tbl + 4, sys_q);
        bus.write32(sys_q, sys_q);
        bus.write32(sys_q + 4, sys_q);
        bus.write32(ble_tbl, ble_cmd);
        bus.write32(ble_tbl + 4, ble_cs);
        bus.write32(ble_tbl + 8, ble_q);
        bus.write32(ble_tbl + 12, ble_acl);
        bus.write32(ble_q, ble_q);
        bus.write32(ble_q + 4, ble_q);
        bus.write32(mm_tbl + 4, spare_sys);
        bus.write32(mm_tbl + 16, free_q);
        bus.write32(free_q, node0);
        bus.write32(free_q + 4, node0);
        bus.write32(node0, free_q);
        bus.write32(node0 + 4, free_q);

        let mut core = Wb55BleCore { enabled: true, ble_init_done: true, ready_sent: true, alive: true, ..Default::default() };

        // 1. Random address + adv/scan params are stored
        let raddr = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xc0];
        core.build_local_hci_response(HCI_LE_SET_RANDOM_ADDR, &raddr);
        assert_eq!(core.random_addr, raddr);
        core.build_local_hci_response(HCI_LE_SET_ADV_PARAMS, &[0x20, 0x00, 0x40, 0x00, 0x00, 0x01]);
        assert_eq!(core.adv_interval_min, 0x0020);
        assert_eq!(core.adv_interval_max, 0x0040);
        assert_eq!(core.own_addr_type, 0x01);
        core.build_local_hci_response(HCI_LE_SET_SCAN_PARAMS, &[0x01, 0x10, 0x00, 0x08, 0x00]);
        assert_eq!(core.scan_type, 0x01);
        assert_eq!(core.scan_interval, 0x0010);
        assert_eq!(core.scan_window, 0x0008);

        // 2. GATT service -> add char -> update value -> read handle value
        let svc_rsp = core.build_local_hci_response(ACI_GATT_ADD_SERVICE, &[0x01, 0x0d, 0x18, 0x01, 0x04]);
        let svc_h = u16::from_le_bytes([svc_rsp[1], svc_rsp[2]]);
        let ch_rsp = core.build_local_hci_response(
            ACI_GATT_ADD_CHAR,
            &[svc_rsp[1], svc_rsp[2], 0x01, 0x37, 0x2a, 0x10, 0x00],
        );
        let ch_h = u16::from_le_bytes([ch_rsp[1], ch_rsp[2]]);
        assert!(ch_h > svc_h);
        core.build_local_hci_response(
            ACI_GATT_UPDATE_CHAR_VALUE,
            &[svc_rsp[1], svc_rsp[2], ch_rsp[1], ch_rsp[2], 0x00, 0x03, 0x00, 0x55, 0x01],
        );
        assert_eq!(core.gatt_read_char_value(ch_h), Some(&[0x00, 0x55, 0x01][..]));
        let rd = core.build_local_hci_response(
            ACI_GATT_READ_HANDLE_VALUE,
            &[ch_rsp[1], ch_rsp[2], 0x00, 0x00, 0x10, 0x00],
        );
        assert_eq!(&rd[..5], &[0x00, 0x03, 0x00, 0x03, 0x00]);
        assert_eq!(&rd[5..], &[0x00, 0x55, 0x01]);

        // 3. Connect -> LINK_STATUS -> READ_RSSI -> LE_READ_REMOTE_FEATURES -> LE_SET_PHY -> TERMINATE
        bus.write_bytes(ble_cmd + 8, &[0x01, 0x0d, 0x20, 13, 0x10, 0x00, 0x10, 0x00, 0x00, 0x00, 1, 2, 3, 4, 5, 6, 0x00]);
        bus.pending_tx = IPCC_CH_BLE_BIT;
        core.step(&mut bus);
        assert!(core.connected_handles.contains(&0x0040));

        let ls = core.build_local_hci_response(ACI_HAL_GET_LINK_STATUS, &[]);
        assert_eq!(ls[1], 0x05);
        assert_eq!(u16::from_le_bytes([ls[9], ls[10]]), 0x0040);

        let rssi = core.build_local_hci_response(HCI_READ_RSSI, &[0x40, 0x00]);
        assert_eq!(rssi, vec![0x00, 0x40, 0x00, (-45i8) as u8]);

        bus.write_bytes(ble_cmd + 8, &[0x01, 0x32, 0x20, 5, 0x40, 0x00, 0x00, 0x02, 0x02]);
        bus.pending_tx = IPCC_CH_BLE_BIT;
        core.step(&mut bus);
        assert_eq!(core.default_tx_phys, 2);
        assert_eq!(core.default_rx_phys, 2);

        bus.write_bytes(ble_cmd + 8, &[0x01, 0x88, 0xfc, 3, 0x40, 0x00, 0x13]);
        bus.pending_tx = IPCC_CH_BLE_BIT;
        core.step(&mut bus);
        assert!(!core.connected_handles.contains(&0x0040));

        // 4. Structured ADV report injection: counted and delivered while scanning=true
        core.scanning = true;
        assert!(core.inject_adv_report(&mut bus, 0x00, [1, 2, 3, 4, 5, 6], -62, &[0x02, 0x01, 0x06]));
        assert_eq!(core.adv_reports, 1);

        // 5. HCI_RESET clears ephemeral state while preserving bd_addr
        let saved_bd = core.bd_addr;
        core.build_local_hci_response(HCI_RESET, &[]);
        assert!(!core.scanning && !core.advertising);
        assert_eq!(core.random_addr, [0u8; 6]);
        assert_eq!(core.bd_addr, saved_bd);
    }
}

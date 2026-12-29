//! Standalone ESP8266 / ESP32 AT-command Wi-Fi modem model.
//!
//! Designed for STM32 firmware talking to an external Wi-Fi module over UART
//! (e.g. `AT+CWMODE`, `AT+CWJAP`, `AT+CIFSR`, `AT+CIPSTART`, `AT+CIPSEND`).
//! Kept standalone with zero impact on existing STM32 peripherals or tests;
//! host bridges (Node/WASM or `openhw-studio-gateway`) can drain outbound TCP/UDP
//! payloads via `take_net_tx()` and inject inbound payloads via `inject_net_rx()`.

use std::collections::{HashMap, VecDeque};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WifiMode {
    Null = 0,
    Station = 1,
    SoftAp = 2,
    StationSoftAp = 3,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WifiSocket {
    pub proto: String, // "TCP" or "UDP"
    pub host: String,
    pub port: u16,
}

#[derive(Clone, Debug)]
pub struct NetTxPacket {
    pub link_id: u8,
    pub proto: String,
    pub host: String,
    pub port: u16,
    pub data: Vec<u8>,
}

/// Stateful AT-command Wi-Fi modem (`AT`, `CW*`, `CIP*`).
#[derive(Clone, Debug)]
pub struct WifiAt {
    pub echo: bool,
    pub mode: WifiMode,
    pub connected_ssid: Option<String>,
    pub sta_ip: String,
    pub ap_ip: String,
    pub mac: String,
    pub sockets: HashMap<u8, WifiSocket>,
    /// Line buffer for incoming AT commands from MCU UART TX.
    cmd_buf: String,
    /// When `Some((link_id, remaining))`, raw bytes are captured for `AT+CIPSEND`.
    send_state: Option<(u8, usize, Vec<u8>)>,
    /// Queued response bytes to feed back into MCU UART RX.
    rx_queue: VecDeque<u8>,
    /// Outbound TCP/UDP payloads emitted by `AT+CIPSEND`.
    net_tx_queue: VecDeque<NetTxPacket>,
}

impl Default for WifiAt {
    fn default() -> Self {
        Self {
            echo: true,
            mode: WifiMode::Station,
            connected_ssid: None,
            sta_ip: "192.168.4.2".to_string(),
            ap_ip: "192.168.4.1".to_string(),
            mac: "18:fe:34:a1:b2:c3".to_string(),
            sockets: HashMap::new(),
            cmd_buf: String::new(),
            send_state: None,
            rx_queue: VecDeque::new(),
            net_tx_queue: VecDeque::new(),
        }
    }
}

impl WifiAt {
    pub fn new() -> Self {
        Self::default()
    }

    fn push_rx_str(&mut self, s: &str) {
        self.rx_queue.extend(s.bytes());
    }

    /// Drain all queued UART RX response bytes.
    pub fn drain_rx_bytes(&mut self) -> Vec<u8> {
        self.rx_queue.drain(..).collect()
    }

    /// Pop the next outbound TCP/UDP payload sent via `AT+CIPSEND`.
    pub fn take_net_tx(&mut self) -> Option<NetTxPacket> {
        self.net_tx_queue.pop_front()
    }

    /// Inject inbound TCP/UDP bytes as an ESP-AT `+IPD,<len>:<data>` frame.
    pub fn inject_net_rx(&mut self, data: &[u8]) {
        let hdr = format!("\r\n+IPD,{}:", data.len());
        self.push_rx_str(&hdr);
        self.rx_queue.extend(data.iter().copied());
    }

    /// Feed raw bytes transmitted by the STM32 UART into the AT parser.
    pub fn push_tx_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if let Some((link_id, rem, mut buf)) = self.send_state.take() {
                buf.push(b);
                if rem <= 1 {
                    if let Some(sock) = self.sockets.get(&link_id) {
                        self.net_tx_queue.push_back(NetTxPacket {
                            link_id,
                            proto: sock.proto.clone(),
                            host: sock.host.clone(),
                            port: sock.port,
                            data: buf,
                        });
                        let len = self.net_tx_queue.back().map(|p| p.data.len()).unwrap_or(0);
                        self.push_rx_str(&format!("\r\nRecv {} bytes\r\n\r\nSEND OK\r\n", len));
                    } else {
                        self.push_rx_str("\r\nERROR\r\n");
                    }
                } else {
                    self.send_state = Some((link_id, rem - 1, buf));
                }
                continue;
            }

            if b == b'\r' {
                continue;
            }
            if b == b'\n' {
                let line = self.cmd_buf.trim().to_string();
                self.cmd_buf.clear();
                if !line.is_empty() {
                    if self.echo {
                        self.push_rx_str(&line);
                        self.push_rx_str("\r\n");
                    }
                    self.handle_command(&line);
                }
            } else if self.cmd_buf.len() < 512 {
                self.cmd_buf.push(b as char);
            }
        }
    }

    fn handle_command(&mut self, line: &str) {
        if line == "AT" {
            self.push_rx_str("\r\nOK\r\n");
            return;
        }
        if line == "ATE0" {
            self.echo = false;
            self.push_rx_str("\r\nOK\r\n");
            return;
        }
        if line == "ATE1" {
            self.echo = true;
            self.push_rx_str("\r\nOK\r\n");
            return;
        }
        if line == "AT+RST" {
            self.connected_ssid = None;
            self.sockets.clear();
            self.send_state = None;
            self.push_rx_str("\r\nOK\r\n\r\nready\r\n");
            return;
        }
        if line == "AT+GMR" {
            self.push_rx_str("AT version:2.4.0.0(stm32-emu)\r\nSDK version:4.4\r\nOK\r\n");
            return;
        }
        if line == "AT+CWMODE?" {
            self.push_rx_str(&format!("+CWMODE:{}\r\n\r\nOK\r\n", self.mode as u8));
            return;
        }
        if let Some(arg) = line.strip_prefix("AT+CWMODE=") {
            match arg.trim() {
                "0" => self.mode = WifiMode::Null,
                "1" => self.mode = WifiMode::Station,
                "2" => self.mode = WifiMode::SoftAp,
                "3" => self.mode = WifiMode::StationSoftAp,
                _ => {
                    self.push_rx_str("\r\nERROR\r\n");
                    return;
                }
            }
            self.push_rx_str("\r\nOK\r\n");
            return;
        }
        if line == "AT+CWLAP" {
            self.push_rx_str("+CWLAP:(3,\"OpenHW-Lab\",-45,\"5a:94:ef:e4:0c:dd\",1)\r\n\r\nOK\r\n");
            return;
        }
        if let Some(arg) = line.strip_prefix("AT+CWJAP=") {
            let ssid = arg
                .split(',')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"')
                .to_string();
            if ssid.is_empty() {
                self.push_rx_str("\r\nFAIL\r\n");
                return;
            }
            self.connected_ssid = Some(ssid);
            self.push_rx_str("WIFI CONNECTED\r\nWIFI GOT IP\r\n\r\nOK\r\n");
            return;
        }
        if line == "AT+CWQAP" {
            self.connected_ssid = None;
            self.sockets.clear();
            self.push_rx_str("\r\nOK\r\nWIFI DISCONNECT\r\n");
            return;
        }
        if line == "AT+CIFSR" {
            if self.connected_ssid.is_some() {
                let ip = self.sta_ip.clone();
                let mac = self.mac.clone();
                self.push_rx_str(&format!(
                    "+CIFSR:STAIP,\"{}\"\r\n+CIFSR:STAMAC,\"{}\"\r\n\r\nOK\r\n",
                    ip, mac
                ));
            } else {
                let ip = self.ap_ip.clone();
                let mac = self.mac.clone();
                self.push_rx_str(&format!(
                    "+CIFSR:APIP,\"{}\"\r\n+CIFSR:APMAC,\"{}\"\r\n\r\nOK\r\n",
                    ip, mac
                ));
            }
            return;
        }
        if line == "AT+CIPSTATUS" {
            let status = if !self.sockets.is_empty() {
                3 // connected to TCP/UDP peer
            } else if self.connected_ssid.is_some() {
                2 // got IP
            } else {
                4 // disconnected
            };
            self.push_rx_str(&format!("STATUS:{}\r\n\r\nOK\r\n", status));
            return;
        }
        if let Some(arg) = line.strip_prefix("AT+CIPSTART=") {
            let parts: Vec<&str> = arg.split(',').map(|s| s.trim().trim_matches('"')).collect();
            if parts.len() >= 3 {
                let proto = parts[0].to_ascii_uppercase();
                let host = parts[1].to_string();
                let Ok(port) = parts[2].parse::<u16>() else {
                    self.push_rx_str("\r\nERROR\r\n");
                    return;
                };
                self.sockets.insert(0, WifiSocket { proto, host, port });
                self.push_rx_str("CONNECT\r\n\r\nOK\r\n");
            } else {
                self.push_rx_str("\r\nERROR\r\n");
            }
            return;
        }
        if let Some(arg) = line.strip_prefix("AT+CIPSEND=") {
            let Ok(len) = arg.trim().parse::<usize>() else {
                self.push_rx_str("\r\nERROR\r\n");
                return;
            };
            if len == 0 || len > 4096 || !self.sockets.contains_key(&0) {
                self.push_rx_str("\r\nERROR\r\n");
                return;
            }
            self.send_state = Some((0, len, Vec::with_capacity(len)));
            self.push_rx_str("\r\nOK\r\n> ");
            return;
        }
        if line == "AT+CIPCLOSE" {
            self.sockets.remove(&0);
            self.push_rx_str("CLOSED\r\n\r\nOK\r\n");
            return;
        }
        self.push_rx_str("\r\nERROR\r\n");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn send_and_read(dev: &mut WifiAt, s: &str) -> String {
        dev.push_tx_bytes(s.as_bytes());
        String::from_utf8(dev.drain_rx_bytes()).expect("valid utf8")
    }

    #[test]
    fn wifi_at_connect_socket_send_and_ipd_roundtrip() {
        let mut wifi = WifiAt::new();

        assert!(send_and_read(&mut wifi, "AT\r\n").contains("OK"));
        assert!(send_and_read(&mut wifi, "ATE0\r\n").contains("OK"));
        assert!(!wifi.echo);

        assert!(send_and_read(&mut wifi, "AT+CWMODE=1\r\n").contains("OK"));
        assert!(send_and_read(&mut wifi, "AT+CWMODE?\r\n").contains("+CWMODE:1"));

        let join = send_and_read(&mut wifi, "AT+CWJAP=\"OpenHW-Lab\",\"secret\"\r\n");
        assert!(join.contains("WIFI CONNECTED") && join.contains("WIFI GOT IP"));
        assert!(send_and_read(&mut wifi, "AT+CIFSR\r\n").contains("STAIP,\"192.168.4.2\""));
        assert!(send_and_read(&mut wifi, "AT+CIPSTATUS\r\n").contains("STATUS:2"));

        assert!(send_and_read(&mut wifi, "AT+CIPSTART=\"TCP\",\"10.0.0.1\",80\r\n").contains("CONNECT"));
        assert!(send_and_read(&mut wifi, "AT+CIPSTATUS\r\n").contains("STATUS:3"));

        assert!(send_and_read(&mut wifi, "AT+CIPSEND=5\r\n").contains("> "));
        let send_rsp = send_and_read(&mut wifi, "HELLO");
        assert!(send_rsp.contains("SEND OK"));
        let pkt = wifi.take_net_tx().expect("expected outbound packet");
        assert_eq!(pkt.proto, "TCP");
        assert_eq!(pkt.port, 80);
        assert_eq!(pkt.data, b"HELLO");

        wifi.inject_net_rx(b"WORLD");
        let ipd = String::from_utf8(wifi.drain_rx_bytes()).unwrap();
        assert_eq!(ipd, "\r\n+IPD,5:WORLD");

        assert!(send_and_read(&mut wifi, "AT+CIPCLOSE\r\n").contains("CLOSED"));
        assert!(send_and_read(&mut wifi, "AT+CWQAP\r\n").contains("WIFI DISCONNECT"));
    }
}

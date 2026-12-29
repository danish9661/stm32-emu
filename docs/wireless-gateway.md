# Wireless Gateway Integration (`openhw-studio-gateway`)

`stm32-emu` pairs with [`openhw-studio-gateway`](https://github.com/OpenHW-Studio/openhw-studio-gateway) (default `ws://127.0.0.1:5030`) for multi-board and host-bridged wireless traffic:

| Technology | Gateway Endpoint | Framing | Engine Module |
|---|---|---|---|
| **BLE** (`STM32WB55RG`) | `/api/ble-gateway?sessionId=<room>&dropCmdEvents=1` (or no `sessionId` for Bumble TCP proxy on `127.0.0.1:9544`) | Raw H4 binary frames (`0x01`/`0x02`/`0x04`) | `stm32-periph-wasm/src/peripherals/wb55_ble.rs` (`take_h4_tx()` / `push_h4_rx()`) |
| **LoRa / Sub-GHz** (`STM32WL55` / SX126x) | `/api/lora-gateway?sessionId=<room>` | Binary air packet payload (16 KB max frame) | `stm32-periph-wasm/src/peripherals/subghz_spi.rs` (`take_tx_packet()` / `inject_rx_packet()`) |
| **2.4 GHz** (`nRF24L01+`) | `/api/nrf24-gateway?sessionId=<room>` | Binary air packet payload (16 KB max frame) | `stm32-periph-wasm/src/ext_devices/spi_regfile.rs` (`FRAMING_NRF24`) |
| **Thread / 802.15.4** | `/api/thread-gateway?sessionId=<room>` | Binary 802.15.4 frames | Gateway relay only (no MCU radio model yet) |
| **Ethernet** (23 chips) | `/api/network-gateway?sessionId=<room>` | Raw Ethernet frames | `stm32-periph-wasm/src/peripherals/eth.rs` |

## Why `?dropCmdEvents=1` for STM32WB55 BLE?

`wb55_ble.rs` emulates Core2 locally and generates `CMD_COMPLETE` (`0x04 0x0E`) and `CMD_STATUS` (`0x04 0x0F`) for every command Core1 sends. Passing `?dropCmdEvents=1` on `/api/ble-gateway` prevents room peers from broadcasting duplicate command-response events while keeping default rooms (ESP32 / Pico W / Bumble) unchanged.

<div align="center">

# ESP32-S3 VMess Transparent Proxy

A VMess transparent-proxy router on the ESP32-S3. IoT devices such as Bambu Lab printers and Roborock vacuums join the hotspot and reach the outside network through it. The current build uses 2 MB of PSRAM. The target proxy rate is 2–4 Mbps, with a maximum of 12 TCP connections.

[![中文](https://img.shields.io/badge/中文-2f6f9f?style=for-the-badge)](README.md)

[![Release](https://img.shields.io/github/v/release/Purestreams/ESP32-S3-VMESS-Transparent-Proxy-Router?style=flat-square)](https://github.com/Purestreams/ESP32-S3-VMESS-Transparent-Proxy-Router/releases)
[![Downloads](https://img.shields.io/github/downloads/Purestreams/ESP32-S3-VMESS-Transparent-Proxy-Router/total?style=flat-square)](https://github.com/Purestreams/ESP32-S3-VMESS-Transparent-Proxy-Router/releases)
[![ESP-IDF](https://img.shields.io/badge/ESP--IDF-v5.4.2-E7352C?style=flat-square)](https://github.com/espressif/esp-idf/releases/tag/v5.4.2)
[![Chip](https://img.shields.io/badge/ESP32--S3-4%20MB%20Flash-000000?style=flat-square)](https://www.espressif.com/en/products/socs/esp32-s3)

</div>

## Overview

The firmware runs STA and SoftAP together on an ESP32-S3. STA joins the upstream Wi-Fi network. SoftAP serves clients. External IPv4 TCP is forwarded with VMess AEAD (AES-128-GCM). DNS queries from the hotspot go through the same tunnel. NTP is forwarded directly by NAT. The management page is http://192.168.4.1 and has no login password.

VMess is the only protocol. The only transports are TCP and WebSocket (`ws://`).

Tested on 4 MB flash with 2 MB quad PSRAM (AP_3v3).

<img width="1500" height="1492" alt="Board" src="https://github.com/user-attachments/assets/356693ce-f00a-4e64-8943-d17b40a94df6" />

## Features

| Module | Description |
|------|------|
| Network | STA upstream Wi-Fi and a SoftAP |
| Proxy | VMess AEAD (AES-128-GCM) only. Transports are TCP and `ws://` only |
| DNS | Hotspot UDP DNS is sent as DNS-over-TCP through VMess. NTP goes out directly |
| Management | http://192.168.4.1 . Enter a node or import a `vmess://` link |
| Button | A short press toggles proxy and direct mode. Hold BOOT for about 10 seconds to erase NVS and reboot |
| Images | No PSRAM, 2 MB quad PSRAM, and a 2 MB PSRAM performance build |

## Contents

- [Overview](#overview)
- [Features](#features)
- [Quick start](#quick-start)
- [Use](#use)
- [Download](#download)
- [Requirements](#requirements)
- [Build](#build)
- [Notes](#notes)
- [Acknowledgements](#acknowledgements)

## Quick start

1. Download the archive for the board from the [release page](https://github.com/Purestreams/ESP32-S3-VMESS-Transparent-Proxy-Router/releases/latest) and extract it;
2. Write the three files at the addresses below. Flash is 4 MB, DIO, 80 MHz. The write does not cover NVS at `0x9000`, so saved Wi-Fi and node settings remain;
3. Press RESET after flashing. Join the hotspot `ESP32-Proxy-` plus eight characters (open by default) and open http://192.168.4.1 .

```shell
esptool.py --chip esp32s3 -p /dev/ttyACM0 -b 460800 \
  write_flash --flash_mode dio --flash_freq 80m --flash_size 4MB \
  0x0 bootloader.bin \
  0x8000 partition-table.bin \
  0x10000 esp32_transparent_proxy.bin
```

> Change the serial port name for the host.
>
> Some kernels do not recognize the ESP32-S3 USB-Serial/JTAG device, so esptool cannot enter download mode with RTS. Hold BOOT, press RESET, release BOOT, and add `--before no_reset --after no_reset` to the command. The chip stays in the bootloader after the write. Press RESET once more to start the firmware.

## Use

1. Enter the upstream Wi-Fi network and the VMess node. The address is a hostname or an IPv4 address, without a scheme or a port;
2. The node protocol must be VMess. The transport must be TCP or WebSocket (`ws://`). `alterId` must be 0. A `vmess://` link can be pasted in; check the address, port, and UUID before saving;
3. Leave the upstream Wi-Fi password and UUID empty to keep the saved values. The device restarts after saving. Clients must rejoin if the hotspot name or password changed;
4. Each boot starts in proxy mode. A short press of BOOT switches between proxy and direct mode. In direct mode, new external connections go out through NAT. Holding BOOT for about 10 seconds erases the configuration in NVS and restarts. Holding BOOT while power is applied enters download mode.

> The management page is plain HTTP and does not check who is calling it. The Host header must be `192.168.4.1`. While the hotspot has no password, any client on it can change the configuration.

## Download

Current files are on [Releases](https://github.com/Purestreams/ESP32-S3-VMESS-Transparent-Proxy-Router/releases/latest). The `firmware/` directory in the repository contains the same files. These images do not apply to N16R8 boards (16 MB flash, 8 MB octal PSRAM).

| Package | Description |
|--------|------|
| `psram-2m-perf.zip` | 4 MB flash and 2 MB quad PSRAM (AP_3v3). This is the image used on the current board |
| `psram-2m.zip` | The same hardware, with the TCP window and buffers of the no-PSRAM build |
| `no-psram.zip` | ESP32-S3 without PSRAM |

> Older releases are listed under [all releases](https://github.com/Purestreams/ESP32-S3-VMESS-Transparent-Proxy-Router/releases).

## Requirements

| Item | Requirement |
|------|------|
| Flashing | esptool.py, included with ESP-IDF or installed separately |
| Build | ESP-IDF v5.4.2, target `esp32s3` |
| Hardware | ESP32-S3 with 4 MB flash. The performance image needs 2 MB quad PSRAM (AP_3v3) |

## Build

```bash
. /path/to/esp-idf/export.sh

# 4 MB flash, 2 MB quad PSRAM, performance settings
./scripts/build-profile.sh hardware-psram-2m-perf

# Same hardware, window and buffers as the no-PSRAM build
./scripts/build-profile.sh hardware-psram-2m

# No PSRAM
./scripts/build-profile.sh hardware-no-psram
```

Output is in `build-profiles/<name>/`. Configuration fragments are in `configs/`. Wi-Fi and lwIP buffers stay in internal RAM.

## Notes

IPv4 only. VMess over TCP and VMess over WebSocket (`ws://`) are the only supported modes. Proxied traffic is TCP, with at most 12 connections at once. There is no dual OTA partition. When the VMess chunk counter in one direction is exhausted, that connection closes and the application has to open a new one.

## Acknowledgements

| Category | Project | Author / organization | Notes |
|------|------|-------------|------|
| Framework | [ESP-IDF](https://github.com/espressif/esp-idf) | [Espressif](https://github.com/espressif) | v5.4.2, target ESP32-S3 |
| Stack | [lwIP](https://savannah.nongnu.org/projects/lwip/) | lwIP | Supplied with ESP-IDF. Transparent redirect is built on this stack |

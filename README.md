<div align="center">

# ESP32-S3 VMess 透明代理

基于 ESP32-S3 实现的 VMess 透明代理软路由，可用于IOT设备回国/出境（eg. 拓竹 3D打印机 扫地机器人 石头 等）。 通过STA 连上游 Wi-Fi，同时开热点，设备连上就能用。
目前基于2MB PSRAM版本，目标代理速度2-4Mbps, tcp最大连接数12。

[![Release](https://img.shields.io/github/v/release/Purestreams/ESP32-S3-VMESS-Transparent-Proxy-Router?style=flat-square)](https://github.com/Purestreams/ESP32-S3-VMESS-Transparent-Proxy-Router/releases)
[![Downloads](https://img.shields.io/github/downloads/Purestreams/ESP32-S3-VMESS-Transparent-Proxy-Router/total?style=flat-square)](https://github.com/Purestreams/ESP32-S3-VMESS-Transparent-Proxy-Router/releases)
[![ESP-IDF](https://img.shields.io/badge/ESP--IDF-v5.4.2-E7352C?style=flat-square)](https://github.com/espressif/esp-idf/releases/tag/v5.4.2)
[![Chip](https://img.shields.io/badge/ESP32--S3-4%20MB%20Flash-000000?style=flat-square)](https://www.espressif.com/en/products/socs/esp32-s3)

</div>

## 简介

ESP32-S3 连上游 Wi-Fi，同时开出 SoftAP。热点上的外网 IPv4 TCP 走 VMess AEAD（AES-128-GCM），DNS 也走隧道，NTP 可以直接出去。管理页在 `http://192.168.4.1`，无须登录密码。

于 4 MB Flash + 2 MB 四线 PSRAM（AP_3v3）上测试。
<img width="1500" height="1492" alt="image" src="https://github.com/user-attachments/assets/356693ce-f00a-4e64-8943-d17b40a94df6" />


## 功能特性

| 模块 | 说明 |
|------|------|
| 网络 | STA 连上游 Wi-Fi，同时开 SoftAP |
| 代理 | 外网 IPv4 TCP，VMess AEAD（AES-128-GCM），传输只有 `tcp` 和 `ws://` |
| DNS / NTP | 热点 DNS 走隧道，NTP 直接出去 |
| 管理页 | `http://192.168.4.1`，无密码，可填节点或导入 `vmess://` |
| 按键 | 短按 BOOT 切代理 / 直连；长按约 10 秒清 NVS 并重启 |
| 固件 | `psram-2m-perf`、`psram-2m`、`no-psram` |

## 目录

- [简介](#简介)
- [功能特性](#功能特性)
- [快速开始](#快速开始)
- [使用](#使用)
- [下载](#下载)
- [依赖](#依赖)
- [源码编译](#源码编译)
- [说明](#说明)
- [致谢](#致谢)

## 快速开始

1. 从 [Release 页面](https://github.com/Purestreams/ESP32-S3-VMESS-Transparent-Proxy-Router/releases/latest) 下对应硬件的压缩包并解压；
2. 按下面地址烧录（4 MB、DIO、80 MHz，不写 `0x9000`，NVS 里的配置还在）；
3. 刷完按一下 RESET。连上热点 `ESP32-Proxy-` 加 8 位字符（出厂没有密码），打开 `http://192.168.4.1`。

```shell
esptool.py --chip esp32s3 -p /dev/ttyACM0 -b 460800 \
  write_flash --flash_mode dio --flash_freq 80m --flash_size 4MB \
  0x0 bootloader.bin \
  0x8000 partition-table.bin \
  0x10000 esp32_transparent_proxy.bin
```

> 串口设备名按本机改。
>
> 有的内核不认 ESP32-S3 的 USB-Serial/JTAG，esptool 拉不动 RTS。先按住 BOOT，点一下 RESET，松开 BOOT，命令加 `--before no_reset --after no_reset`。写完还要再按一次 RESET。

## 使用

1. 在管理页填上游 Wi-Fi 和 VMess 节点。地址填主机名或 IPv4，不要带协议和端口；
2. 传输只支持 `tcp` 和 `ws://`，没有 `wss`、没有 TLS，`alterId` 必须是 `0`。也可以粘贴 `vmess://` 导入，核对地址、端口和 UUID 再保存；
3. 上游 Wi-Fi 密码和 UUID 留空表示保留原值。保存后设备重启，改了热点就要重连；
4. 开机默认代理。短按 BOOT 在代理和直连之间切换；长按约 10 秒清掉 NVS 并重启。上电时按住 BOOT 是进下载模式，不是恢复出厂。

> 管理页是明文 HTTP，没有登录密码，Host 必须是 `192.168.4.1`。热点没有密码时，连上来的人都能改配置。

## 下载

最新版本去 [Releases](https://github.com/Purestreams/ESP32-S3-VMESS-Transparent-Proxy-Router/releases/latest) 下载，不要刷到 N16R8（16 MB Flash、8 MB 八线 PSRAM）：

| 安装包 | 说明 |
|--------|------|
| `psram-2m-perf.zip` | 4 MB Flash + 2 MB 四线 PSRAM（AP_3v3），现在这块板用的 |
| `psram-2m.zip` | 同一种板，窗口和缓冲按无 PSRAM 的尺寸 |
| `no-psram.zip` | 没有 PSRAM |

> 历史版本去 [全部 Releases](https://github.com/Purestreams/ESP32-S3-VMESS-Transparent-Proxy-Router/releases) 查看。仓库里的 `firmware/` 与发布包是同一套文件。

## 依赖

| 类别 | 依赖 |
|------|------|
| 烧录 | `esptool.py`（ESP-IDF 自带或单独安装） |
| 编译 | ESP-IDF v5.4.2，目标 `esp32s3` |
| 硬件 | ESP32-S3，4 MB Flash；`psram-2m` 系列需要 2 MB 四线 PSRAM（AP_3v3） |

## 源码编译

```bash
. /path/to/esp-idf/export.sh

# 2 MB 四线 PSRAM 性能版
./scripts/build-profile.sh hardware-psram-2m-perf

# 2 MB 四线 PSRAM（无 PSRAM 尺寸的窗口和缓冲）
./scripts/build-profile.sh hardware-psram-2m

# 没有 PSRAM
./scripts/build-profile.sh hardware-no-psram
```

产物在 `build-profiles/<名字>/`，配置片段在 `configs/`。Wi-Fi 和 lwIP 缓冲留在片内 RAM。

## 说明

- 只处理 IPv4，最多 12 条 TCP。没有 OTA 双分区；
- VMess 分块计数用完会断开；


## 致谢

| 类别 | 项目 | 作者 / 组织 | 说明 |
|------|------|-------------|------|
| 开发框架 | [ESP-IDF](https://github.com/espressif/esp-idf) | [Espressif](https://github.com/espressif) | v5.4.2 |
| 协议栈 | [lwIP](https://savannah.nongnu.org/projects/lwip/) | lwIP | TCP/IP 协议栈 |

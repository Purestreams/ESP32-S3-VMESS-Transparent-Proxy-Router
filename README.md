<div align="center">

# ESP32-S3 VMess 透明代理

基于 ESP32-S3 的 VMess 透明代理软路由，供拓竹打印机、石头扫地机器人等 IoT 设备经热点访问外网。当前为 2 MB PSRAM 版本，目标代理速度 2–4 Mbps，TCP 最大连接数为 12。

[![English](https://img.shields.io/badge/English-2f6f9f?style=for-the-badge)](README.en.md)

[![Release](https://img.shields.io/github/v/release/Purestreams/ESP32-S3-VMESS-Transparent-Proxy-Router?style=flat-square)](https://github.com/Purestreams/ESP32-S3-VMESS-Transparent-Proxy-Router/releases)
[![Downloads](https://img.shields.io/github/downloads/Purestreams/ESP32-S3-VMESS-Transparent-Proxy-Router/total?style=flat-square)](https://github.com/Purestreams/ESP32-S3-VMESS-Transparent-Proxy-Router/releases)
[![ESP-IDF](https://img.shields.io/badge/ESP--IDF-v5.4.2-E7352C?style=flat-square)](https://github.com/espressif/esp-idf/releases/tag/v5.4.2)
[![Chip](https://img.shields.io/badge/ESP32--S3-4%20MB%20Flash-000000?style=flat-square)](https://www.espressif.com/en/products/socs/esp32-s3)

</div>

## 简介

本固件在 ESP32-S3 上同时提供 STA 与 SoftAP。STA 连接上游 Wi-Fi，SoftAP 为下游设备提供热点。外网 IPv4 TCP 经 VMess AEAD（AES-128-GCM）转发，热点侧的 DNS 查询经同一隧道送出，NTP 经 NAT 直接转发。管理页面为 http://192.168.4.1 ，不设登录密码。

仅支持 VMess，传输只有 TCP 与 WebSocket（`ws://`）。

已在 4 MB Flash、2 MB 四线 PSRAM（AP_3v3）上测试。

<img width="1500" height="1492" alt="开发板" src="https://github.com/user-attachments/assets/356693ce-f00a-4e64-8943-d17b40a94df6" />

## 功能特性

| 模块 | 说明 |
|------|------|
| 网络 | STA 连接上游 Wi-Fi，同时提供 SoftAP |
| 代理 | 仅 VMess AEAD（AES-128-GCM）。传输只有 TCP 与 `ws://` |
| DNS | 热点侧 UDP DNS 转为 DNS-over-TCP，经 VMess 送出；NTP 直接转发 |
| 管理页 | http://192.168.4.1 ，可填写节点，也可导入 `vmess://` |
| 按键 | 短按 BOOT 切换代理与直连；长按约 10 秒清除 NVS 并重启 |
| 固件 | 无 PSRAM、2 MB 四线 PSRAM、2 MB PSRAM 性能版 |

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

1. 从 [Release 页面](https://github.com/Purestreams/ESP32-S3-VMESS-Transparent-Proxy-Router/releases/latest) 下载与硬件对应的压缩包并解压；
2. 按下列地址写入。Flash 为 4 MB、DIO、80 MHz。写入范围不含 `0x9000` 的 NVS，已保存的 Wi-Fi 与节点保持不变；
3. 烧录完成后按下 RESET。连接热点 `ESP32-Proxy-` 加 8 位字符（初始无密码），打开 http://192.168.4.1 。

```shell
esptool.py --chip esp32s3 -p /dev/ttyACM0 -b 460800 \
  write_flash --flash_mode dio --flash_freq 80m --flash_size 4MB \
  0x0 bootloader.bin \
  0x8000 partition-table.bin \
  0x10000 esp32_transparent_proxy.bin
```

> 串口名称请按本机修改。
>
> 部分内核无法识别 ESP32-S3 的 USB-Serial/JTAG，esptool 不能通过 RTS 进入下载模式。请按住 BOOT，点按 RESET 后松开 BOOT，并为上述命令加上 `--before no_reset --after no_reset`。写入结束后芯片仍停留在下载模式，需再按一次 RESET 才会启动。

## 使用

1. 在管理页面填写上游 Wi-Fi 与 VMess 节点。地址填写主机名或 IPv4，不含协议和端口；
2. 节点协议只能选 VMess，传输只能选 TCP 或 WebSocket（`ws://`）。`alterId` 须为 0。也可粘贴 `vmess://` 链接，核对地址、端口与 UUID 后再保存；
3. 上游 Wi-Fi 密码与 UUID 留空时，保留已保存的值。保存后设备重启。若修改了热点名称或密码，客户端需要重新连接；
4. 每次启动进入代理模式。短按 BOOT 在代理与直连之间切换，直连时新建的外网连接经 NAT 转发。长按 BOOT 约 10 秒将清除 NVS 中的配置并重启。上电期间按住 BOOT 用于进入下载模式。

> 管理页面为明文 HTTP，不校验访问者。请求的 Host 须为 `192.168.4.1`。热点未设置密码时，接入该热点的设备均可修改配置。

## 下载

最新版本请前往 [Releases](https://github.com/Purestreams/ESP32-S3-VMESS-Transparent-Proxy-Router/releases/latest)。仓库中的 `firmware/` 与发布包为同一套文件。N16R8（16 MB Flash、8 MB 八线 PSRAM）不适用这些安装包。

| 安装包 | 说明 |
|--------|------|
| `psram-2m-perf.zip` | 4 MB Flash、2 MB 四线 PSRAM（AP_3v3）。当前开发板使用此版本 |
| `psram-2m.zip` | 同一硬件。TCP 窗口与缓冲按无 PSRAM 配置 |
| `no-psram.zip` | 无 PSRAM 的 ESP32-S3 |

> 历史版本请前往 [全部 Releases](https://github.com/Purestreams/ESP32-S3-VMESS-Transparent-Proxy-Router/releases) 查看。

## 依赖

| 类别 | 依赖 |
|------|------|
| 烧录 | esptool.py（随 ESP-IDF 提供，也可单独安装） |
| 编译 | ESP-IDF v5.4.2，目标 `esp32s3` |
| 硬件 | ESP32-S3，4 MB Flash。性能版需要 2 MB 四线 PSRAM（AP_3v3） |

## 源码编译

```bash
. /path/to/esp-idf/export.sh

# 4 MB Flash、2 MB 四线 PSRAM，性能参数
./scripts/build-profile.sh hardware-psram-2m-perf

# 同一硬件，窗口与缓冲按无 PSRAM 配置
./scripts/build-profile.sh hardware-psram-2m

# 无 PSRAM
./scripts/build-profile.sh hardware-no-psram
```

编译结果位于 `build-profiles/<名称>/`，配置片段位于 `configs/`。Wi-Fi 与 lwIP 的缓冲区位于片内 RAM。

## 说明

仅处理 IPv4，且只支持 VMess 的 TCP 与 WebSocket（`ws://`）。代理对象为 TCP，并发上限 12。没有 OTA 双分区。VMess 每个方向的分块计数耗尽后连接断开，长连接需由应用重新建立。

## 致谢

| 类别 | 项目 | 作者 / 组织 | 说明 |
|------|------|-------------|------|
| 开发框架 | [ESP-IDF](https://github.com/espressif/esp-idf) | [Espressif](https://github.com/espressif) | v5.4.2，目标 ESP32-S3 |
| 协议栈 | [lwIP](https://savannah.nongnu.org/projects/lwip/) | lwIP | 随 ESP-IDF 提供，透明重定向基于该协议栈 |

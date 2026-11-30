<div align="center">

# ESP32-S3 VMess 透明代理

一个运行在 ESP32-S3 上的 VMess 透明代理。上游走 STA，下游开热点，设备不用单独配置代理。

[![Release](https://img.shields.io/github/v/release/Purestreams/ESP32-S3-VMESS-Transparent-Proxy-Router?style=flat-square)](https://github.com/Purestreams/ESP32-S3-VMESS-Transparent-Proxy-Router/releases)
[![Downloads](https://img.shields.io/github/downloads/Purestreams/ESP32-S3-VMESS-Transparent-Proxy-Router/total?style=flat-square)](https://github.com/Purestreams/ESP32-S3-VMESS-Transparent-Proxy-Router/releases)
[![ESP-IDF](https://img.shields.io/badge/ESP--IDF-v5.4.2-E7352C?style=flat-square)](https://github.com/espressif/esp-idf/releases/tag/v5.4.2)
[![Chip](https://img.shields.io/badge/ESP32--S3-4%20MB%20Flash-000000?style=flat-square)](https://www.espressif.com/en/products/socs/esp32-s3)

</div>

## 简介

本固件面向 ESP32-S3。它连接上游 Wi-Fi，同时提供 SoftAP；热点客户端的外网 IPv4 TCP 经 VMess AEAD（AES-128-GCM）转发，热点侧的 DNS 查询也走这条隧道。管理页面在 http://192.168.4.1 ，没有登录密码。

已在一块 4 MB Flash、2 MB 四线 PSRAM（AP_3v3）的 ESP32-S3 上烧录使用。N16R8 那种 16 MB Flash、8 MB 八线 PSRAM 不要刷下面的包。

## 功能特性

| 模块 | 说明 |
|------|------|
| 网络 | STA 连接上游 Wi-Fi，同时开放 SoftAP |
| 代理 | 外网 IPv4 TCP，VMess AEAD，传输为 `tcp` 或 `ws://` |
| DNS | 热点 UDP DNS 转为 DNS-over-TCP，经 VMess 发出；NTP 可直接出去 |
| 管理页 | http://192.168.4.1 ，可填写节点，也可导入 `vmess://` |
| 按键 | 短按 BOOT 切换代理／直连；长按约 10 秒清除 NVS 并重启 |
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

1. 从 [Release 页面](https://github.com/Purestreams/ESP32-S3-VMESS-Transparent-Proxy-Router/releases/latest) 下载对应硬件的压缩包；
2. 解压后按下面的地址写入。这三处不包含 `0x9000` 的 NVS，已经保存的 Wi-Fi 和节点还在；
3. 写完按一下 RESET。手机连接热点 `ESP32-Proxy-` 加 8 位字符（出厂无密码），打开 http://192.168.4.1 。

```shell
esptool.py --chip esp32s3 -p /dev/ttyACM0 -b 460800 \
  write_flash --flash_mode dio --flash_freq 80m --flash_size 4MB \
  0x0 bootloader.bin \
  0x8000 partition-table.bin \
  0x10000 esp32_transparent_proxy.bin
```

> 串口名按本机修改。Flash 为 4 MB、DIO、80 MHz。
>
> 有的内核认不出 ESP32-S3 自带的 USB-Serial/JTAG，esptool 拉不动 RTS。先按住 BOOT，点一下 RESET，松开 BOOT，再给上面的命令加上 `--before no_reset --after no_reset`。写完芯片仍停在下载模式，需要再按一次 RESET。

## 使用

1. 在管理页填写上游 Wi-Fi 和 VMess 节点。地址填主机名或 IPv4，不要带协议和端口。`transport` 选 `tcp` 或 `ws`，不支持 `wss://`、TLS 和非 0 的 alterId；
2. 也可以粘贴 `vmess://` 链接，核对地址、端口、UUID 后再保存。保存后设备重启。改过热点名称或密码的，手机需要重连；
3. 上游 Wi-Fi 密码和 UUID 留空表示沿用已保存的值；
4. 短按 BOOT 在代理和直连之间切换，每次开机都是代理。直连时新建的外网连接直接 NAT 出去。长按 BOOT 约 10 秒会清掉 NVS 里的配置并重启。上电期间按住的 BOOT 用来进下载模式，不算恢复出厂。

> 管理页是明文 HTTP，也不验证访问者。热点没有密码时，连上热点的人都能改配置。请求的 Host 需要是 `192.168.4.1`。

## 下载

最新版本请前往 [Releases](https://github.com/Purestreams/ESP32-S3-VMESS-Transparent-Proxy-Router/releases/latest)。仓库里的 `firmware/` 与发布包是同一套文件。

| 安装包 | 说明 |
|--------|------|
| `psram-2m-perf.zip` | 4 MB Flash + 2 MB 四线 PSRAM。当前这块板使用的版本 |
| `psram-2m.zip` | 同一类板，窗口和缓冲仍按无 PSRAM 的尺寸 |
| `no-psram.zip` | 没有 PSRAM 的 ESP32-S3 |

> 历史版本请前往 [全部 Releases](https://github.com/Purestreams/ESP32-S3-VMESS-Transparent-Proxy-Router/releases) 查看。

## 依赖

| 类别 | 依赖 |
|------|------|
| 烧录 | esptool.py（ESP-IDF 自带或单独安装） |
| 编译 | ESP-IDF v5.4.2，目标 `esp32s3` |
| 硬件 | ESP32-S3，4 MB Flash；性能版需要 2 MB 四线 PSRAM（AP_3v3） |

## 源码编译

```bash
. /path/to/esp-idf/export.sh

# 2 MB 四线 PSRAM 性能版
./scripts/build-profile.sh hardware-psram-2m-perf

# 同一硬件，窗口和缓冲按无 PSRAM 的尺寸
./scripts/build-profile.sh hardware-psram-2m

# 没有 PSRAM
./scripts/build-profile.sh hardware-no-psram
```

编译结果在 `build-profiles/<名字>/`。配置片段在 `configs/`。Wi-Fi 和 lwIP 的缓冲留在片内 RAM，不放进 PSRAM。

## 说明

- 只处理 IPv4。代理的是 TCP，同时最多 12 条连接。没有 WSS，也没有 OTA 双分区；
- VMess 每个方向的分块计数用完后会断开，长连接要由应用自己重连；
- 性能版把共享线程的处理长度从 1024 字节调到 8192 字节，帧池预算从约 44 KB 调到 256 KB，大帧槽从 2 个调到 12 个，TCP 窗口从 2880 调到 5760，发送缓冲从 5760 调到 11520。MSS 仍是 1440；
- 受窗口限制时，吞吐大约按 `窗口 × 8 / 往返时间` 估算。往返 80 ms 时单方向大约从 0.29 Mbps 到 0.58 Mbps，往返 20 ms 时大约从 1.2 Mbps 到 2.3 Mbps。这是窗口算出来的，不是在板上跑 iperf 的结果。延迟很短时，上限会先碰到 Wi-Fi 和加密；
- `docs/` 里是开发时的仿真记录，数字属于当时那次构建。QEMU 与 esp-emu 的入口是 `tests/run_qemu_suite.py`、`tests/run_wifi_suite.py`。

## 致谢

| 类别 | 项目 | 作者 / 组织 | 说明 |
|------|------|-------------|------|
| 开发框架 | [ESP-IDF](https://github.com/espressif/esp-idf) | [Espressif](https://github.com/espressif) | v5.4.2，目标 ESP32-S3 |
| 协议栈 | [lwIP](https://savannah.nongnu.org/projects/lwip/) | lwIP | 随 ESP-IDF 提供，透明重定向打在这份协议栈上 |

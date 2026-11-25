# ESP32-S3 透明代理固件

本工程是一个实验性 ESP-IDF 固件：ESP32-S3 通过 STA 连接上游 Wi-Fi，同时提供 SoftAP；热点客户端无需手动设置代理。外网 IPv4 TCP 经 VMess AEAD 转发，热点侧 UDP DNS 转为 DNS-over-TCP 后经 VMess 发送到指定解析器，UDP NTP 可直接转发。管理界面和设置保存在固件与 NVS 中。

**当前仍属于实验版本。** 已在 QEMU 和 Espressif `esp-emu` 中编译并验证部分端到端路径；物理板射频、实际 PSRAM／AES 外设和长期运行尚未验证。管理页使用独立管理员凭据并隐藏保存的密码，但 HTTP 没有传输加密，初始热点密码也是公开的。请只在隔离测试网络中使用，并先阅读下文的限制。

## 环境与构建

已验证的开发环境为 ESP-IDF **v5.4.2**，目标为 `esp32s3`。导出 ESP-IDF 环境后，在工程目录执行：

```sh
. /path/to/esp-idf/export.sh
idf.py set-target esp32s3
idf.py build
python tests/check_production_build.py
```

默认构建使用 **4 MB Flash、不开启 PSRAM**，固件为 `build/esp32_transparent_proxy.bin`。检查脚本验证目标、任务亲和性、lwIP 配置和 AES/GCM 静态链接；它不证明芯片外设在实物上运行。

若板卡配备 PSRAM，请选择与硬件一致的独立构建配置：

```sh
# 4 MB Flash、2 MB Quad PSRAM
SDKCONFIG_DEFAULTS='sdkconfig.defaults;sdkconfig.psram2-quad' \
  idf.py -B build-psram2 -D SDKCONFIG=sdkconfig.psram2.generated set-target esp32s3 build

# 8 MB Flash、8 MB Octal PSRAM
SDKCONFIG_DEFAULTS='sdkconfig.defaults;sdkconfig.flash8;sdkconfig.psram8-octal' \
  idf.py -B build-psram8 -D SDKCONFIG=sdkconfig.psram8.generated set-target esp32s3 build
```

`SDKCONFIG_DEFAULTS` 只在生成配置时作为默认值。旧的 `sdkconfig` 可能保留旧选项：请在 `idf.py menuconfig` 中将 **Maximum number of NTP servers** 设置为 `3`，将 lwIP TCP/IP 任务栈设置为 `4096` 字节、TCP 接收邮箱设置为 `16`，或为该构建生成新的配置文件。较小的栈在模拟 Wi-Fi 节点域名解析测试中曾出现不足 768 字节的剩余空间；默认 6 个接收邮箱槽位在 QEMU 测试中出现丢包和重传。

## 配网与节点设置

1. 首次启动时查看串口日志中的 `web_admin_initial=admin:<随机密码>` 并安全保存；该密码只显示一次。连接热点 `ESP32-Proxy-AP`（初始密码 `configure-me`），访问 `http://192.168.4.1`，使用用户名 `admin` 和随机密码登录。首次配置应在隔离环境完成，立即修改热点密码。
2. 填写上游 STA 的 `sta_ssid` 和 `sta_password`，并修改 `ap_ssid`、`ap_password`。密钥输入框留空表示保留原值；切换到开放上游网络时勾选清除上游密码。支持空的上游密码；热点密码为 8–63 字节，或 64 位十六进制 PSK。
3. 填写 VMess `address`、`port` 和 `uuid`。地址只填主机名或 IPv4 地址，不带 URL 协议和端口。`transport` 使用 `tcp` 或 `ws`；WS 的 `path` 以 `/` 开头，`host` 可留空。该实现是 VMess AEAD，支持 `ws://`，不支持 `wss://`。
4. 点击 **Save and restart**。热点信息更改后需重新连接。状态页显示 STA 地址、时间同步、代理最近一次认证结果、连接数和空闲堆。

STA 获取地址后，固件依次尝试 `pool.ntp.org`、`time.google.com` 和数字地址 `162.159.200.1`；VMess 需要有效时间。节点使用主机名时，连接隧道前由上游 STA DNS 解析节点地址。下游 DNS 解析器默认是 `223.5.5.5:53`，可在 `idf.py menuconfig` 的代理开发选项中修改；这是构建时配置。

## 复现仿真验证

准备 Espressif 的 ESP32-S3 QEMU、宿主机 Xray、ESP-IDF Python 环境及 `cryptography`。QEMU 使用 OpenCores Ethernet 替换 Wi-Fi 适配层；透明转发、VMess、WebSocket 和管理代码仍使用工程中的共享实现。执行：

```sh
QEMU_ESP32=/path/to/qemu-system-xtensa XRAY=/path/to/xray \
  python tests/run_qemu_suite.py
```

可选地设置 `PROXY_SUITE_REF=1`，增加外部引用 `PBUF_REF` 接收缓冲区的 TCP／DNS 验证；设置 `PROXY_SUITE_PUBLIC=1`，增加访问公共 DNS 和 `example.com` 的网络测试。QEMU 若缺少共享库，需要按本机安装位置设置 `LD_LIBRARY_PATH`。公网测试依赖外部网络和服务状态。

完整套件会忽略从环境继承的 `PROXY_TEST_*`、`PROXY_STRESS_*`、`PROXY_DUPLEX_*` 和 `PROXY_EOF_SERVER` 单项测试覆盖，并要求双模式用例分别报告 TCP 与 WS 通过；如需自定义单项测试，请直接运行相应脚本。

设置 `V2RAY=/path/to/v2ray` 可另外对 V2Ray 运行常规透明 TCP 与 DNS 测试。自编译 V2Ray 5.56.0（源码提交 `ec5ce8b`）通过了 TCP 和 WS 模式的这些测试；但对等待客户端 EOF 才回复的目标，两种模式均超时，因此不能据此认为该版本支持所需的半关闭传播。重现后者可分别设置 `PROXY_EOF_SERVER=v2ray PROXY_TEST_MODES=T` 或 `W`，运行 `tests/qemu_server_halfclose_test.py`；该测试在超时时会报告失败。

对于自行维护的服务端，工程提供针对上述提交的[实验性 V2Ray 服务端补丁](tests/server_patches/v2ray-freedom-tcp-halfclose.patch)。修补后的本地构建在 TCP／WS 下通过等待 EOF 的目标、普通转发、DNS 和相反方向半关闭测试；启用出口统计的配置也通过 EOF 测试。它不是上游发布版，也未验证 TLS 等包装的目标连接。设置 `V2RAY_EOF_FIXED=/path/to/patched-v2ray` 可让 QEMU 套件分别以启用和关闭出口统计的配置验证该补丁，也可让模拟 Wi-Fi 套件增加下游半关闭及并发 DNS 测试。模拟 Wi-Fi 使用 IP 注入和本地 SNTP，不能替代真实射频验证。构建命令及适用版本见英文说明。

另可用 Espressif `esp-emu` 模拟 AP/STA：

```sh
ESP_EMU=/path/to/esp-emu XRAY=/path/to/xray \
  python tests/run_wifi_suite.py
```

该套件需要 Linux 的 `unshare`、`mount`、`ip` 和可用的用户／网络命名空间。设置 `WIFI_SUITE_PSRAM=1` 可增加 2 MB 与 8 MB PSRAM 压力测试；`PROXY_SUITE_PUBLIC=1` 可增加公网 DNS／HTTP／NTP 和模拟器内置热点客户端测试；`PROXY_SUITE_DNS_OUTAGE=1` 可增加 DNS 故障时数字 SNTP 备用地址的验证，还需要 rootless `pasta`。测试日志和堆水位写入 `test-results/<时间戳>/` 或对应的 `-wifi` 目录。

验证范围有所区别：内置模拟客户端通过热点访问 TCP DNS 时使用正式固件，不需要 IP 注入；普通外部 HTTP 和下游 UDP DNS 的模拟 Wi-Fi 测试将 IP 包注入 SoftAP 协议栈入口。QEMU 的下游接口也为合成接口。这些测试不等同于物理射频验证。

一次扩展资源回收测试在 QEMU 中对 TCP／WS 各执行 80 轮三个并发转发，每种模式共转发 241 个连接；模拟 Wi-Fi 混合测试对每种模式执行 20 轮三个并发转发和每轮两个 DNS 请求。两组测试结束后空闲堆均在测试门槛内恢复。日志见 `test-results/endurance/`；这些有限轮次不能证明长期运行无内存泄漏，也未使用真实射频。

标准 QEMU 套件还对 TCP 和 WS 模式分别连续注入 40 个事务 ID 不匹配的 DNS 上游响应，验证错误响应不返回给客户端、后续正常查询成功且堆恢复。该测试使用本地 DNS 测试服务和合成下游接口。

QEMU 与模拟 Wi-Fi 双向流测试还模拟下游客户端首个 TCP 数据段丢失：先发送后续数据段，确认固件仍确认缺失位置，再重传该段并验证完整的双向载荷。Wi-Fi 测试从 AP 协议栈入口注入 IP 包，并通过模拟 STA 连接服务端。它覆盖合成客户端的一个受控丢包场景，不能证明任意网络丢包下的行为或真实射频性能。

## 已知限制

- 当前固定支持 IPv4 目标，代理并发、DNS 队列、IP 分片缓存和 socket 数量均有上限。VMess AES-GCM 每方向使用 16 位分块计数器；耗尽后会拒绝继续发送，长连接可能需要应用重连。
- 测试过的未修改 Xray 和 sing-box 在部分 WebSocket 场景下不会把客户端的 VMess 请求结束传播为目标 TCP EOF；等待客户端 EOF 才回复的服务可能无法工作。仓库包含针对指定版本的实验性服务端补丁与测试，但它们不是上游正式发布。见 [英文说明](README.md)。
- 加密的 DNS 隧道保护固件到 VMess 服务端之间的 DNS 流量；解析器的回答和 CDN 选址仍取决于所选解析器及其观察到的出口位置。
- HTTP Basic 凭据通过明文 HTTP 发送，连接热点的攻击者或链路监听者可能窃取；初始热点密码公开。仅在隔离、可信网络配置，立即修改热点密码；这不是 HTTPS。管理员密码丢失后需擦除 NVS（同时清除配置）重新初始化。NVS 凭据未配置硬件加密，物理读取 flash 的攻击未防护。
- 编译选项 `PROXY_RELAY_IDLE_SECONDS` 默认为 1800 秒，可在 menuconfig 调整为 60–86400 秒。任意方向有流量会刷新；超时连接将回收。单个方向最多 65536 个 AEAD 块（包括结束帧），默认发送块最多 2048 字节，可通过 `PROXY_TX_CHUNK_BYTES` 调整至最多 8192 字节，实际可能更小，因此不能承诺每连接能传输固定字节数。计数器耗尽会断开以避免 nonce 重复，应用须自行建立新连接；固件不能无损续接任意 TCP 会话。8192 字节的发送块理论上限约 512 MiB，实际块可能小得多；下载块由服务端决定。
- 默认不带 PSRAM 时最多 3 个并发转发，有 PSRAM 的全新配置默认为 4；旧 sdkconfig 必须重新配置。可选的 `sdkconfig.printer-psram2` 配置将 2 MB PSRAM 板卡的代理并发设为 6、上传块上限设为 8192 字节；例如 `SDKCONFIG_DEFAULTS='sdkconfig.defaults;sdkconfig.psram2-quad;sdkconfig.printer-psram2' idf.py -B build-printer-psram2 -D SDKCONFIG=sdkconfig.printer-psram2.generated set-target esp32s3 build`。这是实验配置，未在物理板卡或打印机上验证。连接上限包含占用资源的空闲连接，DNS 使用独立的资源。较高并发应先验证内存余量。当前测试只能说明已覆盖场景下的资源恢复，不能证明所有路径永无泄漏。

更多模块设计、测试范围、服务端兼容性和详细日志说明见 [README.md](README.md)。

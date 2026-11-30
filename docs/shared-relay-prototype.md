# 共享 I/O 转发器实验

本目录实现了可测试的**原型组件**，尚未接入正式透明代理；测试专用程序可建立直接 VMess TCP 连接并使用分级帧池，但不支持透明转发、WS、域名解析、重连或代理配置。正式固件继续使用原来的转发器和原有连接限制。`CONFIG_PROXY_TEST_SHARED_RELAY_CORE` 只能在 Wi-Fi 注入自测配置中开启，不要把测试固件烧录到实体设备。

## 原型内容

- `main/experimental/relay_mux.c`：单线程非阻塞 `select()` 事件循环、轮转扫描、每个方向最多一个共享池块、部分读写、缓冲池满时不再读取、数据写完后传播半关闭、异常时关闭并释放。缓冲池在 PSRAM 构建优先分配到 PSRAM，其余内部内存；连接元数据仍独立。
- `main/experimental/vmess_handshake.c`：生成 VMess TCP AEAD 请求头，按输入进度认证响应头，限制同一握手对象仅初始化一次发送/接收状态，防止误重置 nonce 计数。网络连接和域名解析不在该组件内。
- `main/experimental/frame_pool.c`：单事件循环持有的分级帧池，数据块 5×512 B、4×2048 B、2×16402 B，另有一个内部 RAM 的 512 B 控制保留块；同一 owner 最多占用一个数据块和一个控制块，按尺寸类别 FIFO 分配。PSRAM 配置优先存放数据块到 PSRAM。固定池预分配共 44068 B；另有实验性弹性池，仅常驻小块和控制块，其他按需分配，并限制总数据空间。两者均不计结构体和分配器开销。
- `main/experimental/vmess_frame_rx.c`：按片接收 VMess AEAD 加密数据帧，调用者提供帧存储；必须完整认证成功后才能读取明文，验证失败时清零缓存。支持最多 16 KiB 明文、结束帧和 nonce 耗尽拒绝。
- `main/experimental/vmess_frame_tx.c`：准备 AEAD 加密帧，保存部分写入进度，未发送完时保留调用方的缓冲；每个成功准备的帧消耗一次计数，结束帧和计数耗尽后拒绝新帧。两个组件由调用者保证每条 VMess 会话使用新密钥和 IV。

帧组件只负责**数据块**；请求/响应认证头由独立握手组件处理。`vmess_event_selftest.c` 将这些组件用于测试专用直连程序。它不是透明代理，现在按帧长度借用共享帧池；发送测试缓冲仍固定为每会话 128 B。没有 WebSocket、DNS、生产超时或通用重连。`relay_mux` 是独立普通原始字节流转发，并未与上述组件组装为生产代理。

## 当前验证

1. `python tests/test_relay_mux.py`（需要宿主机 C 编译器）验证 12 对原始 socket、4 × 512 B 共享块、319,488 B 双向数据、一个慢速接收端、半关闭、超额接入和异常连接释放。此项为 Linux 原始 socket，不是 ESP 或代理测试。
2. `tests/espemu_mux_core_test.py` 在 ESP32-S3 Wi-Fi 模拟中验证 12 对 lwIP 回环原始流、4 × 256 B 共享块和双向半关闭，以及拆分 AEAD 帧、完整 16 KiB 明文块、部分发送、认证失败不输出、结束帧、非法长度及 nonce 耗尽。N16R8 模拟中缓冲池位于 PSRAM；4 MB 无 PSRAM 模拟中位于内部内存。本次 N16R8 测试的内部空闲堆初始为 194,983 B，12 对回环连接建立后为 173,151 B；无 PSRAM 分别为 200,892 B、177,964 B。自测最低值还包括 16 KiB 帧的测试内存，且回环场景每条流使用四个本地 socket，因此这些数字不能直接当作生产代理每连接内存成本。测试使用 56 sockets 和 64 active TCP PCB，因为一对回环转发为了制造两个端点需 4 个本地 socket；不表示实际生产代理已支持 12 并发。
3. QEMU Ethernet、无 PSRAM 的测试程序用一个 `select()` 循环同时建立 12 条独立 VMess TCP 会话，经本机 Xray 请求 HTTP。服务端等全部请求到达后才应答；其中一个响应保持等待，另外 11 条需先完成。三次重复均通过，并验证损坏认证响应头被拒绝；追加测试中 4 条响应等待时其余 8 条先完成。此项不覆盖透明 AP、WS 或硬件。每会话不再固定预留 2048 B 接收帧，改为共享分级池。四条连接持有不完整小帧时其余八条完成；全部五块小帧数据池耗尽时其余等待，恢复后完成。两块大型帧池耗尽时其余大帧仍须等待；完整大帧见下文的独立模拟服务端测试。
4. 试用 80 个 socket 在当前 ESP-IDF 5.4.2 构建中触发 VFS `FD_SETSIZE` 和描述符保留的编译期断言。将实验改为 56 个后成功；未来需要明确检查 VFS、`FD_SETSIZE` 与 socket 偏移，不能只调大 `CONFIG_LWIP_MAX_SOCKETS`。

## 尚未完成和风险

- 真实透明代理仍需将该握手和帧状态机、非阻塞 TCP/DNS 与透明重定向和双向发送路径整合；WS HTTP 握手、控制/数据帧、超时、管理状态和通用错误处理也未实现。
- 池块少于同时阻塞的方向数时，多个慢连接可以占满全部块，其他连接只能暂停；目前只验证了**一个**慢接收端，尚无对多个慢连接的资源保留策略或公平性证明。
- 没有共享 worker 透明代理的 TCP/WS 端到端吞吐、16/32 条代理并发、掉线/重连、长期内存碎片、MQTT、PSRAM 故障或实体设备测试，不能把此原型视作稳定或生产可用实现。
- 现有生产路径的空闲超时、最大并发和内存准入规则没有变化。原型不会自动绕过 VMess，原因是它尚未接入生产路径。

## 复现

ESP-IDF 5.4.2，模拟测试专用：

```sh
SDKCONFIG_DEFAULTS='configs/sdkconfig.defaults;configs/sdkconfig.n16r8;configs/sdkconfig.wifi-inject-test;configs/sdkconfig.n16r8-mux-core-test' \
  idf.py -B build-n16r8-mux-core12-test -D SDKCONFIG=sdkconfig.n16r8-mux-core12-test.generated set-target esp32s3 build
ESP_EMU=/path/to/esp-emu MUX_TEST_BUILD=build-n16r8-mux-core12-test \
  python tests/espemu_mux_core_test.py
```

无 PSRAM 测试可改为 `SDKCONFIG_DEFAULTS='configs/sdkconfig.defaults;configs/sdkconfig.wifi-inject-test;configs/sdkconfig.n16r8-mux-core-test'`，并设置 `MUX_TEST_FLASH_SIZE=4MB MUX_TEST_PSRAM=''`。隔离的测试固件不得作为生产镜像使用。

直接 VMess TCP 事件循环实验（QEMU、host Xray，测试专用）：

```sh
SDKCONFIG_DEFAULTS='configs/sdkconfig.defaults;configs/sdkconfig.event-vmess-test' \
  idf.py -B build-event-vmess-test -D SDKCONFIG=sdkconfig.event-vmess-test.generated set-target esp32s3 build
QEMU_ESP32=/path/to/qemu-system-xtensa XRAY=/path/to/xray python tests/qemu_event_vmess_test.py
```

host Xray 和本地 HTTP fixture 使用端口 19000、19001 和 19003。测试会模拟一个响应停滞连接，且不得作为生产固件烧录。

## 分级帧池和大帧测试

对照用户建议的 4/4/2，实验使用 5/4/2 块数据缓冲，外加一块 512 B 控制保留块；第五块小缓冲用于特定的“四条持有小帧、其余八条继续”实验。所有块均在池创建时预分配。12 条会话使用 44,068 B 全局池，原先每会话 2048 B 共 24,576 B，因此短帧/空闲情形的全局保留内存反而更高；这不是已证明节省内存的方案。

上述是**固定池**的比较：旧的 2 KiB 接收块不能处理合法的大帧，若每条会话都独占最大帧空间则至少需要 12×16,402 B。实验性弹性池为相同尺寸类别和数量设 44,068 B 数据预算，初始常驻 3,072 B，空闲中/大块可缓存，在预算或分配压力下释放，也可显式 trim。ESP 分配检查内部空闲空间及最大连续块，测试中要求内部堆至少保留 32 KiB；这只是分配前快照，无法保证其他任务之后的分配安全。

QEMU 单次弹性池故障注入：12 条直接 VMess TCP 会话，每条接收 16 KiB 大帧，其中一条帧认证失败后清理，另外 11 条完成；记录被拒绝帧之前输出 0 字节。帧池初始 3,072 B，测试中在帧分配时观察到的最大值 35,876 B，未超过 44,068 B 数据预算；内部堆快照分别为开始 316,048 B、连接建立后 300,772 B、清理后 319,924 B。此测试不能证明全部运行时峰值或长期无泄漏，且没有下游 socket。因为 QEMU 中 Core 1 自测启动出现卡顿，本轮通过的测试将实验任务固定在 Core 0；原因尚未确定，不能据此推断实机核心分配。

复现该测试：

```sh
SDKCONFIG_DEFAULTS='configs/sdkconfig.defaults;configs/sdkconfig.event-vmess-test;configs/sdkconfig.event-vmess-fault-test' \
  idf.py -B build-event-vmess-fault-test -D SDKCONFIG=sdkconfig.event-vmess-fault-test.generated set-target esp32s3 build
EVENT_EXPECT_ELASTIC=1 EVENT_BAD_FRAME=1 EVENT_VMESS_BUILD=build-event-vmess-fault-test \
  QEMU_ESP32=/path/to/qemu-system-xtensa python tests/qemu_frame_pool_large_mock_test.py
```

事件自测现在会分别关闭连接建立、socket I/O 和 VMess 帧错误会话，并取消其等待或归还其帧块；只有篡改 AEAD 帧路径在 12 会话中进行了端到端故障注入。其他错误类型、下游慢读及生产透明路径仍未得到相同验证。接入边界见 [共享 Worker 集成计划](shared-worker-integration-plan.md)。

通过真实 Xray、测试专用 TCP 截流，在四条会话各收到部分 AEAD 小帧并持有块时，另外八条完成。五条占满全部小数据块时其余七条等待，测试观察到事件循环等待而非忙轮询；人为释放占用后全部完成。另用独立 VMess 测试服务端向 12 条会话发送恰好 16,384 B 明文的 AEAD 帧；四条慢会话中两条占满大帧池，其他十条等待，释放后全部完成并通过认证与完整性检查。该大帧实验未满足“其余八条在慢连接一直持有大型缓冲时持续进展”。

FIFO 为每尺寸类别独立；小帧不会借用大型块。保留控制块尚未接入现有 DNS 或握手实现。压力测试固件另有仅限测试的 5 秒无帧接收进度回收：只有同尺寸池有等待者且连接持有不完整帧时才回收。一次模拟中四条慢会话持有或等待大帧，两条因持续占用被关闭，八条快速会话先完成，释放剩余慢会话后共有十条完成；被关闭会话均未输出未经认证的数据。此实验超时仅用于测试，不是生产配置，也未覆盖下游停止读取或完整透明代理。实验测试断言及池内部错误仍可终止整个测试，尚无生产隔离证明。

压力测试与普通大帧测试分别使用独立的测试构建，不能用于生产烧录：

```sh
SDKCONFIG_DEFAULTS='configs/sdkconfig.defaults;configs/sdkconfig.event-vmess-test;configs/sdkconfig.event-vmess-pressure-test' \
  idf.py -B build-event-vmess-pressure-test -D SDKCONFIG=sdkconfig.event-vmess-pressure-test.generated set-target esp32s3 build
EVENT_EXPECT_EVICT=1 EVENT_VMESS_BUILD=build-event-vmess-pressure-test \
  QEMU_ESP32=/path/to/qemu-system-xtensa python tests/qemu_frame_pool_large_mock_test.py
```

一次压力测试报告 internal heap：开始 308,288 B、12 个会话及池建立后 250,980 B、结束清理后 312,172 B。这是 QEMU 单次快照，受后台分配影响，不是实体板数据或泄漏证明，也没有独立最大连续块和最低堆水位。

N16R8 配置下重新编译并运行 ESP-EMU 原型自测：帧池尺寸、FIFO、控制保留、PSRAM 数据块位置和清零检查通过；AEAD 篡改、16 KiB 帧和 12 对普通回环转发测试通过。报告的 internal heap 初始 194,983 B、回环建立后 173,171 B、最低 57,183 B。该自测不等于 12 条 VMess 透明连接，且不能代替实体 N16R8 验证。

# 发送缓冲、接收窗口与 RTT 对照（实验）

运行环境：ESP-IDF 5.4.2，ESP-EMU 1.2.0 模拟 Wi-Fi、AP IPv4 注入桥、Xray 26.11.9。慢读场景为 4 条通告零窗口且各接收 64 KiB、8 条快连接各接收 128 B，快连接先完整接收，再打开慢连接窗口；不是实体 RF。每组一次，除非说明。所有配置仅在测试 overlay 使用，默认生产配置未改。

## 变量隔离

| 组别 | SND_BUF | TCP_WND | 结果 | 最低内部堆 B | 分配失败尝试 |
|---|---:|---:|---|---:|---:|
| A | 2880 | 2880 | PASS，本轮一次；上轮三次通过 | 78640，本轮 | 0 |
| B | 2880 | 5760 | PASS | 66152 | 0 |
| C | 5760 | 2880 | PASS | 67308 | 0 |
| D | 2880 | 16384 | 两次均超时，窗口已重新打开；两次停滞发生阶段不同 | 一次诊断中最低 32696，非完整结果 | 诊断快照记录 0 |
| E | 16384 | 2880 | 数据完整但内存验收失败 | 1980 | 42 |
| F | 5760 | 5760 | PASS，本轮一次；上轮一次通过 | 36272，本轮 | 0 |

E 最后一次失败的申请为 1700 字节、capabilities 6144（内部及默认分配能力）；回调没有记录调用方，不能归因到某个组件。D 第二轮中四条流均有窗口更新，但仅观察到四个更新后的下行数据包就卡住；注入桥可能影响结果，不能断言根因。样本少且环境恢复后重启，数字不是统计结论。测试客户端最初存在乱序 FIN 过早结束的问题，修复后 B 结果才采用；E、C、D 均使用修复后的客户端。

## 实际 RTT：原始 TCP，非透明代理

[raw-rtt-2026-11-26/results.json](raw-rtt-2026-11-26/results.json) 是 QEMU OpenETH、隔离 Linux TAP、单方向 `tc netem` 延迟的原始 TCP 基线；[20 ms 补充数据](raw-rtt-20-2026-11-26/results.json) 使用相同三种窗口和 16 格接收邮箱；TCP 端点直接为宿主机与 ESP-lwIP，中间没有 TCP 代理。每方向 64 KiB、每组一次，RTT 来自宿主 Linux `TCP_INFO` 的平滑估计。它不包含 VMess、AP、Wi-Fi、实机 AES、双端转发开销。

**注意：该旧 JSON 中 16 KiB 配置使用 TCP 接收邮箱 6，而 2 MSS 与 4 MSS 使用邮箱 16，16 KiB 数据不能与它们等变量对比。** 已重建 16 KiB / 邮箱 16 镜像并得到 [修正后的结果](raw-rtt-16k-mbox16-2026-11-26/results.json)；不要把旧 JSON 的 16 KiB 结果当作窗口单变量结果。无 netem 丢包时，修正后的 16 KiB 镜像上传仍出现宿主 TCP 重传（在约 100 ms RTT 的一次运行中记录 11 次，qdisc 丢弃为 0），来源尚未定位，不能把理论窗口速率当作实际吞吐。约 100 ms RTT、ESP 到宿主方向单次分别为 2 MSS 0.2262、4 MSS 0.4330、16 KiB 0.8582 Mbps；这是原始 TCP、每组 64 KiB 单次测量，不是 VMess 实际速度。

配置 1% 与 3% 的单方向 netem 丢包，100 ms 延迟、2 MSS 和 4 MSS、每组每方向一次，结果分别在 [1% 结果](raw-loss1-seed-2026-11-26/results.json) 和 [3% 结果](raw-loss3-2026-11-26/results.json)。测试打印 qdisc 实际丢弃数；单次 64 KiB 样本中某些方向未观察到丢弃，不能声称该方向经历了预期比例。宿主端 TCP_INFO 的重传不统计 ESP 发送端的重传。

## TAP 原始 TCP 样本（ESP → 宿主机）

单位 Mbps；每格 64 KiB、单次。括号内为该次宿主侧 TCP_INFO RTT 毫秒。配置延迟仅作用在宿主到设备的 TAP 出口方向；下表不是 Wi-Fi 或 VMess 速度。2/4 MSS 数据和 16 KiB 修正数据均使用接收邮箱 16。

| 目标延迟 | 2 MSS | 4 MSS | 16 KiB |
|---:|---:|---:|---:|
| 10 ms | 2.075 (11.3) | 3.936 (10.8) | 6.946 (10.6) |
| 20 ms | 1.101 (20.6) | 2.079 (20.4) | 4.128 (20.5) |
| 50 ms | 0.450 (50.9) | 0.855 (50.9) | 1.457 (50.7) |
| 100 ms | 0.226 (100.7) | 0.433 (100.5) | 0.858 (100.4) |
| 200 ms | 0.114 (200.4) | 0.216 (200.5) | 0.435 (200.5) |

反方向同样记录在 JSON；在某些大窗口上传测试中，宿主端出现重传，即使 netem 未报告丢包，根因未确认。百分比丢包测试每方向只有 64 KiB，实际掉包次数有时为 0 或 1，不能估计稳定丢包性能。

## 限制和安全边界

当前 5.4.2 的 Kconfig 文本提到 `TCP_SNDBUF` / `TCP_WINDOW`，但实际编入的 esp-lwIP 源码没有这些 socket 选项，`SO_SNDBUF` 声明为未实现，`ESP_PER_SOC_TCP_WND=0`。本轮只改变全局默认值，不宣称支持上下游各自配置。邮箱下限为 6；新的 6/8 与 OOSEQ 2 的配置仅在测试 overlay 比较。接收邮箱 8 单次 4 慢 8 快通过、最低 83356 B、0 分配失败；邮箱 6 两次超时，部分快连接收零字节就结束，无法证明邮箱溢出是原因。OOSEQ 上限 2 的一次正常零窗口测试通过、最低 80464 B、0 分配失败，但该轮没有注入乱序，不能验证乱序处理余量。

`CONFIG_PROXY_SHARED_BUDGET_ADMISSION_TEST` 是默认关闭的实验估算：49152 B 固定内部堆余量加每个活跃转发 4096 B；不是预留，且不足以证明后续 lwIP/Wi-Fi 分配安全。一次将固定余量设置为 262144 B 的强制拒绝测试验证了拒绝计数、没有上游连接、映射释放。正常预算 49152 + 每连接 4096 B 的 4 慢 8 快单轮通过，最低内部堆 78088 B、失败尝试为 0；不能据此证明该估算可预留真实未来开销或阈值适合生产。

PCB 快照仅在 `CONFIG_PROXY_SHARED_PCB_DIAGNOSTICS` 的注入测试构建启用，通过 `tcpip_try_callback()` 在 lwIP TCP/IP 线程遍历活动 PCB；同时开启 `CONFIG_LWIP_CHECK_THREAD_SAFETY`。2 慢 2 快的单次模拟通过并生成 snd_buf、snd_queuelen、rcv_wnd、unsent/unacked 段和发送队列 pbuf 链数量；[去除启动凭据后的快照样本](pcb-snapshot-example-2026-11-26.txt)包含每 PCB 和关联会话的端口信息。它不测全部 pbuf、接收邮箱占用、Wi-Fi DMA 或物理硬件，日志与快照会影响时序，不能当作性能数字。

实验共享 Worker 在上游失败时关闭下游，但当前 socket 清理不保证下游看到 RST；应用可能把短字节流的 FIN 当作正常 EOF。该兼容性和完整性边界未解决，不能作为生产代理。没有检测到实体开发板，且用户已要求本轮只做模拟；没有实机、真实 Wi-Fi、真实打印机、MQTT、10,000 次连接或 24 小时验证。未完成的故障与结果不可用性能模拟替代。

## TAP RTT 对照复现

准备 `dnsmasq`、支持 netem 的 `tc`、Espressif QEMU 以及允许用户网络命名空间的 Linux。以下命令只在隔离的用户/网络命名空间中创建 TAP 和队列规则；不要在宿主实际网络接口上执行队列修改。

```sh
SDKCONFIG_DEFAULTS='configs/sdkconfig.defaults;configs/sdkconfig.network-benchmark;configs/sdkconfig.shared-worker-2mss-test' \
  idf.py -B build-raw-rtt-2mss -D SDKCONFIG=sdkconfig.raw-rtt-2mss.generated set-target esp32s3 build
SDKCONFIG_DEFAULTS='configs/sdkconfig.defaults;configs/sdkconfig.network-benchmark;configs/sdkconfig.shared-worker-4mss-test' \
  idf.py -B build-raw-rtt-4mss -D SDKCONFIG=sdkconfig.raw-rtt-4mss.generated set-target esp32s3 build
SDKCONFIG_DEFAULTS='configs/sdkconfig.defaults;configs/sdkconfig.network-benchmark' \
  idf.py -B build-raw-rtt-16k -D SDKCONFIG=sdkconfig.raw-rtt-16k.generated set-target esp32s3 build
QEMU_ESP32=/path/to/qemu-system-xtensa TC=/path/to/tc \
  unshare -Urn python tests/benchmark_tcp_rtt_tap.py --output /tmp/esp-tcp-rtt
```

在上述命令上追加 `--profiles 2mss,4mss --delays 100 --loss-percent 1` 可运行带固定随机种子的单向丢包试验。固件是未经认证的 benchmark 镜像，**不可用于生产网络或烧录日常设备**。

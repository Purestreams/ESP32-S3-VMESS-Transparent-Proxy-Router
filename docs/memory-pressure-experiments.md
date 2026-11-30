# Shared Worker 内存压力与零窗口实验

所有结果来自 ESP-IDF 5.4.2、ESP-EMU 模拟 Wi-Fi，宿主机 Xray，通过测试桥向 AP netif 注入 IPv4 包；不是实体射频。测试配置只用于实验，不是正式固件配置。`internal_heap_minimum` 是自启动以来的最低值；分配失败增量是实验前后注册的 `heap_caps_register_failed_alloc_callback()` 次数之差（包含可能由后续回退成功的失败尝试）。每组只有一次，除非注明；不能据此推断长期稳定或硬件带宽。

## 生效配置

| 参数 | 原实验 | 2 MSS | 4 MSS |
|---|---:|---:|---:|
| TCP MSS | 1440 B | 1440 B | 1440 B |
| TCP 发送缓冲 | 16384 B | 2880 B | 5760 B |
| TCP 接收窗口 | 16384 B | 2880 B | 5760 B |
| TCP 接收邮箱 | 16 | 16 | 16 |
| TCPIP 邮箱 | 32 | 32 | 32 |
| TCP 乱序缓存 | 开启，最多 4 pbuf | 同左 | 同左 |
| Wi-Fi 动态 RX / TX | 32 / 32 | 同左 | 同左 |
| 最大 socket / active TCP PCB | 56 / 64 | 56 / 64 | 56 / 64 |

仅更改 TCP 发送缓冲和接收窗口，两项同时改变，无法区分其单项贡献；没有调整 mailbox、乱序队列、Wi-Fi 缓冲或生产默认配置。参数为逻辑上限，非已预分配内存。未测高 RTT、真实 RF 或单连接峰值吞吐。

## 分级结果

慢连接通告 TCP 零窗口，目标分别发送 64 KiB；快连接接收 128 B 响应。窗口关闭期间先验证快连接完整接收，然后打开慢连接窗口，验证全部内容、EOF、活动会话和帧池等待归零。新版测试还验证被 claim 的映射与帧池占用归零；旧轮次没有这一额外断言。普通场景窗口保持时间短（约半秒；DNS/Web 场景约 1.86 秒），不是长时间慢读或永久零窗口测试。

| 场景 | 窗口 | 结果 | 最低内部堆 B | 分配失败增量 |
|---|---|---|---:|---:|
| 1 慢 0 快 | 16384 | PASS，64 KiB 恢复 | 未记录 | 未记录 |
| 1 慢 1 快 | 16384 | PASS | 88536 | 0 |
| 2 慢 2 快 | 16384 | PASS | 9808 | 0 |
| 2 慢 2 快 | 2880 | PASS | 109780 | 0 |
| 2 慢 2 快 | 5760 | PASS | 78332 | 0 |
| 4 慢 0 快 | 2880 | PASS | 94340 | 0 |
| 4 慢 4 快 | 2880 | PASS | 92564 | 0 |
| 4 慢 8 快 | 2880 | PASS，三轮 | 80320 / 85232 / 79652 | 0 / 0 / 0 |
| 4 慢 8 快 + DNS / Web | 2880 | PASS，一轮 | 81068 | 0 |
| 4 慢 8 快 | 5760 | PASS | 41384 | 0 |
| 4 慢 8 快 | 16384 | 超时，慢连接不完整 | 5992 | 13 次尝试 |

一次 2 MSS 的 4 慢 8 快从注入 SYN 到所有连接完成约 7.0 秒；4 MSS 的一次约 16.5 秒。这包括模拟调度、窗口关闭及注入开销，不是峰值吞吐量对照。抓取的 AP 注入桥原始 IPv4 包确认 2 MSS 与 4 MSS 的上述 12 路成功场景中，四条慢连接均通告零窗口且各观察到一次重新打开。4 MSS 捕获中有 6 个相同流、序号和长度的数据段重复，可能是重传或捕获重复，不能仅凭此确定来源。抓包不包含物理 Wi-Fi 帧。

宿主机额外测试了独立的明文 `relay_mux`：12 对 TCP 回环连接、4 个 512 B 共享块；一条接收端暂停读取并验证发送端实际 `EAGAIN`，其他连接在恢复之前完成，最后 319488 B 双向数据及半关闭通过。该测试没有 ESP、VMess 或透明代理。

## 全局压力策略

`CONFIG_PROXY_SHARED_MEMORY_PRESSURE_TEST` 默认关闭，仅供实验。按内部空闲堆 64/48/32/16 KiB 分级并设置 8 KiB 恢复迟滞，同时检查最大连续块；压力时拒绝新 shared 会话、清理闲置池缓存，限制新增帧和上传积压，但继续排空已认证明文、已开始的帧和已排队密文。只有严重压力、相同尺寸类别存在等待者、且持有者长时间无帧接收或下游发送进展时才允许回收该连接。没有池块的空闲会话不按压力时间回收。堆快照无法预留 lwIP/Wi-Fi 尚未分配的内存。

16 KiB 窗口、2 慢 2 快的第一版压力策略测试虽完成，最低内部堆只有 5196 B；缩短空闲堆采样、提前限制新增积压后的第二版测试虽完成，最低仍为 10124 B。两轮分配失败增量均为 0；不满足 32 KiB 目标。2 MSS + 压力策略的 4 慢 8 快一轮完成、最低 80808 B，但该轮没有进入任何压力状态，不能用来证明策略有效。2 MSS + 压力策略的 G 场景（4 慢 8 快并发 DNS、Web）一轮也完整通过，最低 78444 B、分配失败为 0、映射及池占用归零，同样没有进入压力状态。4 MSS + 压力策略一轮中八条快响应完成、四条慢连接恢复部分数据后超时；日志仅观察到谨慎状态，无法据此把失败归因于策略。

## 剩余调查与限制

- 不能将旧配置低水位全部归因于 lwIP。当前未对每个 PCB 的 `snd_buf`、`snd_queuelen`、unsent、unacked 或 pbuf 来源做线程安全快照；`CONFIG_LWIP_STATS` 在这些构建中关闭，当前 IDF lwIP socket 层的 `SO_SNDBUF` 标注为未实现。未做 heap tracing 或 DMA 低水位归因。
- G 场景在 2 MSS 下复测一轮通过：四条窗口关闭期间完成一次 DNS 查询及 Web 页面、状态请求，八条快连接完整接收，恢复后四条慢连接各收齐 64 KiB；内部最低 81068 B、分配失败增量为 0，活动连接、池占用、等待和 claim 映射均归零。首次 G 试验因测试客户端将合法乱序包视为致命错误而中断；客户端现发重复 ACK 等待重传并保留逐字节校验。这个结果不证明所有乱序场景均正确。慢连接持帧 RST、10,000 次连接循环、24 小时运行、其他故障注入及实体板均未验证。压力下监控请求曾出现超时，注入桥停止处理数据时也可能影响结果，根因待查。
- 现有 QEMU/Espressif 仿真有网络桥和计时限制；不得把窗口缩小后的单轮成功视为可部署或持续可用的证明。尤其需要实板高 RTT 吞吐、MQTT/打印机长连接、Wi-Fi 断线和内存碎片回归。

复现示例（环境内需可用 ESP-IDF、ESP-EMU 和 Xray）：

```sh
SDKCONFIG_DEFAULTS='configs/sdkconfig.defaults;configs/sdkconfig.wifi-inject-test;configs/sdkconfig.shared-worker-12-test;configs/sdkconfig.shared-worker-2mss-test' \
  idf.py -B build-shared-worker-2mss-test -D SDKCONFIG=sdkconfig.shared-worker-2mss-test.generated set-target esp32s3 build
SHARED_TEST_CLIENTS=12 SHARED_TEST_SLOW=4 SHARED_TEST_PCAP=/tmp/shared-f.pcap \
  WIFI_TEST_BUILD=build-shared-worker-2mss-test ESP_EMU=/path/to/esp-emu XRAY=/path/to/xray \
  python tests/espemu_shared_backpressure_test.py
python tests/analyze_shared_pcap.py /tmp/shared-f.pcap
```

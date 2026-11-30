# 实验性透明 VMess TCP Shared Worker

> 后续 2 MSS / 4 MSS 零窗口与内存压力对照已取得新结果；参见 [内存压力实验](memory-pressure-experiments.md)。本文保留此前 16 KiB 窗口的失败记录。

已增加默认关闭的 `CONFIG_PROXY_EXPERIMENTAL_SHARED_WORKER`。启用后，透明监听器 claim 目标映射，将代理模式的 VMess TCP socket 交给共享任务；WebSocket、直连和 DNS 保留原有路径。worker 使用实际节点设置、非阻塞上下游 socket、VMess AEAD 状态机及弹性接收帧池，当前配置没有内存不足时改为直连的路径。原有生产默认配置仍关闭该开关。

连接结束后 worker 关闭 socket、擦除协议状态、释放/取消帧池请求并通过回调释放重定向映射和准入槽位。发送密文保留至写完；接收明文在认证成功后才发送，下游不可写时保留剩余明文并暂停上游帧接收。下游 FIN 发送认证结束帧，并在密文写完后半关闭上游；上游认证结束帧传递下游写半关闭。节点域名在监听任务上通过 `getaddrinfo()` 解析，不阻塞已经运行的 worker，但可能延迟新连接接入。

实验工作线程无活动连接时阻塞等候队列，有活动连接时以最长 100 ms 的 `select()` 超时接受新的排队工作。连接或请求头发送超过 30 秒未完成时关闭该会话；响应认证头尚未到达的空闲会话不因此关闭。仅当接收帧块的同尺寸类别存在等待者，且该持有者连续 `CONFIG_PROXY_SHARED_PRESSURE_SECONDS`（默认 120）没有收到帧数据或向下游发送明文，才关闭持有者。测试期间不应把此值当作已验证的生产策略。未实现大帧尾部迁移。

## 仿真结果

ESP-IDF 5.4.2、ESP-EMU 模拟 Wi-Fi、AP IPv4 包注入、宿主机 Xray。没有实体 RF：

- 2 个下游 IP：VMess TCP 经 shared worker 通过，同固件的 WS 仍经原 relay 通过。
- 无 PSRAM，实验 8 连接配置：两轮各 8 个透明 VMess TCP 会话，期间各 2 次 DNS、1 次 Web；一次下游 RST、每轮超额连接拒绝。最低内部堆 116,372 B，结束最大连续块 69,632 B；一次短测试不能证明无泄漏。
- 无 PSRAM，实验 12 连接配置（56 sockets、64 active TCP PCB）：一轮 12 个透明 VMess TCP 会话（每条响应 1024 B），同时 2 次 DNS、1 次 Web；一次下游 RST、超额连接拒绝。最低内部堆 93,216 B，结束最大连续块 38,912 B。测试将 12 条目标连接都保持至目标服务接收到请求后再发送响应。空闲、活跃、压力或实机稳定上限尚未确定。
- 慢读测试未通过：4 条连接通告零窗口并接收 64 KiB 响应。最新一轮中 8 条快速连接均收到完整 128 B 响应，观察到下游不可写，随后开放慢连接窗口；但超时前 4 条慢连接分别只收到 49,044、23,718、16,366、49,044 B，未完成。最终状态记录内部堆最低 5,992 B、13 次分配失败尝试、当前剩余内部堆 52,360 B。另一轮只有 6 条快速连接收到完整响应。根因及模拟注入桥的影响尚未定位；本实验的准入与 32 KiB 帧池分配前余量不足以保证运行期间系统内存，不能用于生产或推断实机稳定性。

构建实验固件：

```sh
SDKCONFIG_DEFAULTS='configs/sdkconfig.defaults;configs/sdkconfig.wifi-inject-test;configs/sdkconfig.shared-worker-12-test' \
  idf.py -B build-shared-worker-12-test -D SDKCONFIG=sdkconfig.shared-worker-12-test.generated set-target esp32s3 build
ESP_EMU=/path/to/esp-emu XRAY=/path/to/xray WIFI_TEST_BUILD=build-shared-worker-12-test \
  WIFI_EXPECT_SHARED=1 PROXY_STRESS_MODES=T PROXY_STRESS_ROUNDS=1 \
  PROXY_STRESS_CONNECTIONS=12 WIFI_STRESS_WEB=1 WIFI_STRESS_DNS=1 \
  python tests/espemu_wifi_stress_test.py
```

该配置开启注入自测，不应烧写生产设备。共享 worker 的帧池分配字节、等待数、下游不可写轮次和 EAGAIN 次数仅在实验配置的 Web 状态中显示。不可写轮次受事件循环负载影响，不是时长；池字节不包含元数据及 lwIP 分配。现有页面的空闲超时数值属于原有转发路径，不适用于已建立且无帧缓冲的 shared 会话。

## 尚需完成

- 完成四个慢下游、八个快速会话的零窗口测试，证明顺序与完整性，以及恢复读和持有帧时的 RST 清理。大帧尾部迁移尚未实现。
- 在完整透明路径注入认证失败、nonce 耗尽、RST 及随机短写并验证其他会话继续；多次重复建立关闭并验证映射和资源回收。
- 评估空闲与高 RTT 会话、DNS 解析阻塞监听任务、队列唤醒延迟、压力回收公平性、worker 自身失败恢复、Web 状态和内存分配失败；目前不能作为生产固件。
- 有/无 PSRAM 实体 Wi-Fi 板分别测量最小内部堆、最大块、吞吐、P99、断线恢复和长时间运行。仿真结果不预测实体性能。

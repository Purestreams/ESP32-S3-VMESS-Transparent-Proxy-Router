# QEMU 分层性能与 mailbox=16 回归

本报告记录 2026-11-25 的测试。测试使用 ESP-IDF v5.4.2、ESP32-S3 QEMU OpenCores Ethernet、Linux 网络命名空间和本机 Xray；**没有使用真实 ESP32-S3 射频，不表示实机带宽或峰值吞吐量**。数值会受模拟器、宿主机调度和测试工具影响。

## 分层对照

各组各运行三次，上传和下载各 262,144 字节。表中数值是两方向总字节数除以整个双向测试时间，单位 Mbps；这是合计平均值，不是单方向带宽。A、B、完整代理使用相同 Linux 内核 TCP 和 TUN 测试桥；C 使用 QEMU 内部 TCP/VMess 客户端，不经过测试桥。测试目标和数据形状尽量相近，但 A 是本机服务，B 是裸 TCP 目标，C 的计时从 VMess 连接建立后开始，完整代理可能包含连接建立，因此不能将各组差值视为精确的单层成本。

| 路径 | 三次结果 Mbps | 中位数 Mbps | 报告 |
| --- | --- | ---: | --- |
| A：Linux TCP → TUN → 测试桥 → QEMU 本地 lwIP TCP | 0.404、0.404、0.480 | 0.404 | `test-results/profile-local-verified/local.json` |
| B：TUN → 重定向 → 测试专用裸 TCP Relay | 0.567、0.570、0.400 | 0.567 | `test-results/profile-raw-final/tun.json` |
| 完整透明代理：VMess TCP | 0.473、0.473、0.468 | 0.473 | `test-results/profile-vmess-final/tun.json` |
| 完整透明代理：VMess WS | 0.401、0.951、0.532 | 0.532 | 同上 |
| C：QEMU 内部 VMess TCP → Xray | 2.402、2.426、1.416 | 2.402 | `test-results/profile-direct-final/direct.json` |
| C：QEMU 内部 VMess WS → Xray | 1.453、1.424、1.430 | 1.430 | 同上 |

所有这些成功样本验证了双向载荷；TUN 测试还检查连接关闭和有限堆恢复。A 与 B 本身已处于和完整代理相近的量级，支持测试桥／模拟下游路径有显著限制；样本少且路径不完全等价，不能证明 VMess 加密成本为零，也不能以这些数值估计真实硬件性能。

测试桥在正常传输循环中阻塞等待队列和 socket，不对每个包调用固定 `vTaskDelay()`；TUN 侧 `select()` 的 0.2 秒参数是空闲时最大等待，不是逐包延迟。启用测试桥 QEMU 端 `TCP_NODELAY` 的三次 TCP 中位数约 0.405 Mbps、WS 中位数约 0.528 Mbps，未显示稳定改善；只改变测试桥，未修改正式代理 socket。相关结果：`test-results/profile-vmess-bridge-nodelay/tun.json`。两个方向的 bridge socket 抓包分别在 `test-results/profile-vmess-bridge-nodelay/` 和 `test-results/profile-vmess-bridge-default-capture/`；抓包显示若干短包和 ACK，但这些少量样本不足以判定 Nagle 是主要瓶颈。

## Relay 阶段计时

正式 Relay 使用上传任务和下载任务分别运行，不是单任务先阻塞读取一个方向再读取另一方向。每个方向仍使用阻塞式 socket 和有界超时；写入循环处理 partial write。以下是三次 262,144 字节双向试验中各项累计调用时间的中位数（秒）：

| 模式 | 等待／读取下游 | 写入上游 | 读取上游 | 写入下游 |
| --- | ---: | ---: | ---: | ---: |
| 测试专用裸 Relay | 7.231 | 0.100 | 0.152 | 7.226 |
| VMess TCP | 8.613 | 0.192 | 1.382 | 7.447 |
| VMess WS | 7.388 | 0.447 | 2.830 | 1.985 |

两条任务并发，上表不可相加；每项包含 socket 等待、调度及该函数内部工作，不等于纯 CPU 耗时。VMess 上游写调用包含加密和 socket 写入，上游读调用包含等待、解帧和解密，因此这不是单独的 AES 计时。裸 Relay 的单次下游写调用最长约 1.5 秒，而单次上游写约 0.002 秒；这与虚拟网卡抓包中出现的约 1.5 秒 TCP 重传间隔一致，但不能单凭相关性确定全部因果。

测试版 mailbox 投递失败计数通过链接器 wrap `sys_mbox_trypost` 实现，并用故意填满的邮箱自检。两次 VMess 样本中，TCP／WS 分别有 9／21 次投递失败，均归属于测试桥 socket 的接收邮箱；代理下游 socket 和 VMess 节点 socket 计数均为零。调用点经 `addr2line` 指向 ESP-IDF lwIP 的 `recv_tcp`。这只覆盖所测样本，失败不等同于永久数据丢失；TCP 可重传。测试桥的输出队列满、分配失败、callback 失败计数为零。OpenCores 接收丢帧警告仍出现，说明模拟网卡路径也有不确定因素。日志和抓包：`test-results/profile-mbox-roles/`。

## mailbox=16 正式配置和内存

`configs/sdkconfig.defaults` 和当前顶层 `sdkconfig` 均设置 `CONFIG_LWIP_TCP_RECVMBOX_SIZE=16`，保留 16 KiB TCP 接收窗口和发送缓冲。正式固件已重新编译；`tests/check_production_build.py` 检查至少 16 个槽位，并拒绝 QEMU 性能端口、裸 Relay、阶段计时和 mailbox 跟踪开关。编译和符号排除记录：`test-results/mbox16-validation/production-*-final.log`。

没有 PSRAM 的模拟 Wi-Fi 下，三条并发 TCP Relay 加两个 DNS 查询、四轮测试，TCP／WS 两组最低空闲内部堆分别为 51,220／46,184 字节；结束后分别为 203,624／205,196 字节。活动连接断开后，新 HTTP 和两个 DNS 查询可恢复；32 KiB 双向丢包重传、VMess 认证失败清理、DNS 和 mock 半关闭测试均通过。日志：`test-results/mbox16-validation/`。这只是特定测试负载，未做隔离的每 socket 增量内存测量或实机验证。

默认每个 Relay 固定创建两个 8 KiB 任务栈，VMess 接收帧分配 16,402 字节，合计已约 32 KiB；TCP socket、邮箱、发送／接收 pbuf、连接上下文、TLSF 分配开销及 WebSocket 等另计。这个数不是每连接的完整上限；并发连接、DNS 和 IP 重组会增加总需求。默认并发 Relay 上限为 3，DNS worker 为 2，内存受限时连接可能被拒绝或丢弃。PSRAM 构建曾通过仿真压力测试，但以上最新 `mailbox=16` 的完整实机内存预算尚未测得。

## 未解决问题和范围

- 测试专用裸 Relay 在开启 QEMU 抓包的两次运行中，数据传输后关闭 socket 时触发 TLSF `block already marked as free` 断言；回溯在 lwIP `tcp_close_ext`。不抓包的五次运行、加入关闭日志的三次抓包及几次 VMess 对照未复现。根因未明，不能宣称是正式固件问题，也不能宣称正式固件不受影响。证据：`test-results/profile-raw-counters/`、`test-results/profile-raw-capture-repro/`。
- 先前一次 QEMU 双向流超时仍未解释。后来 20 次双模式重跑通过，但不能据此证明问题消失。
- 已测未修改 Xray、V2Ray 和部分 sing-box WS 服务端存在目标 EOF 传播限制；不使用非标准客户端帧绕过。详见 `README.md` 的半关闭章节。
- Web 管理目前无认证，API 可返回已保存密码；WSS/证书验证、上下行实时速率、OTA 等尚未实现。当前固件不应部署在不可信网络。空闲超时、并发限制、STA 重连和 nonce 耗尽保护已有实现，但有限测试不能证明所有资源路径均安全。

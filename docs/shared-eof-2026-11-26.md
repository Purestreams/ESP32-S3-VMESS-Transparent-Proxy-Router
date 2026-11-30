# 共享 Worker：VMess 帧边界 EOF 实验

4+2 MSS 保留为实验首选，2+2 MSS 保留对照。配置分别为发送 5760/2880 B、接收 2880 B，MSS 1440 B，12 条逻辑连接，TCP 接收 mailbox 16、TCPIP mailbox 32、弹性 AEAD 池预算 44068 B；这些不是实体板验收结果。

新增 `CONFIG_PROXY_SHARED_BOUNDARY_EOF_COMPAT`，默认关闭，依赖实验性 Shared Worker。严格模式要求认证空结束帧；兼容模式在 VMess 响应头已认证、帧接收器在完整帧边界且没有尚待处理帧数据时，允许普通 TCP EOF 作为结束。兼容模式**无法检测帧边界上的恶意或非预期截断**，即使收到零字节正文也一样；应用层应自行验证完整性。半帧、半个帧头、握手中途 EOF、认证失败与 TCP RST 仍走异常关闭。兼容模式只适用于实验性 VMess TCP，共享 Worker 之外的 WS、DNS 等没有改变。不要将此模式当作生产安全保证。

独立测试服务器逐项注入，所有场景均为 12 路透明连接，一路注入、其余 11 路正常：严格模式边界 EOF 为 RST；兼容模式完整认证帧后 EOF 为 FIN；兼容模式的半帧、半帧头、握手未完、认证失败、上游 RST 均为 RST；正常结束为 FIN。观察值见 [results.json](shared-eof-2026-11-26/results.json)。只覆盖此脚本的注入方式；发送队列有未确认数据、零窗口及压力回收的完整矩阵尚未覆盖。

使用 Xray 26.11.9，在 VMess inbound 用户显式配置 `experiments: NoTerminationSignal`、服务器 `downlinkOnly: 30` 的一次实测中，4 慢读 + 8 快连接，以及 DNS、Web 同时运行，兼容模式完整通过（最低内部堆 64696 B，分配失败计数 0）；严格模式出现预期 RST，说明无结束帧互通性问题真实存在。此实验服务器配置为本地受控 Xray，并不证明第三方服务器行为。

Xray 官方 VMess 出站文档称 `NoTerminationSignal` 默认启用，但 Xray 26.11.9 入站用户配置源码将用户 `experiments` 字符串传入账户，并由其决定 `NoTerminationSignal`；不能据出站文档推断所有入站用户默认如此。参考 [26.11.9 配置源码](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/vmess.go)、[账户源码](https://github.com/XTLS/Xray-core/blob/v26.11.9/proxy/vmess/account.go)。

增加 `shared_abort_linger_failures` 状态计数；`SO_LINGER` 设置失败仍无法保证成功发出 RST，不得将此工作视作故障关闭已生产完备。内部线程进行 `tcp_abort`、映射释放次序及 hash 限制见既有 [异常关闭报告](shared-abortive-close-2026-11-26.md)。

执行 `scripts/build-profile.sh production|experimental|simulation` 使用独立 sdkconfig 和构建目录。生产只保留原有 relay；实验配置启用 Shared Worker；模拟配置另启用包注入与已固定源码的实验 linger 补丁。默认生产检测禁止 TEST、SELFTEST 与共享 Worker，模拟构建不能烧录。根目录旧 `sdkconfig` 为实验污染状态，不应直接烧写。实验 profile 本身不代表生产候选通过验收。

未完成：完整队列状态故障矩阵、10,000 次持续连接与逐百资源采样、24 小时混合负载、VMess 高 RTT/丢包矩阵、资源压力回收、真实 Wi-Fi 和实体板。不能根据单次结果声称长期稳定或性能提升。

## 小规模连接循环的未通过结果

4+2 MSS 严格构建进行了 25 轮、每轮 4 条并发连接，另有 1 条主动 RST；全部 100 条请求及响应完成。第一次测试排空后立即检查，空闲堆从 180504 降到 159676 B，超过既有测试允许的 16384 B 差值，**测试失败**。第二次独立运行等待 30 秒，空闲堆从 180508 B 降至 159648 B，30 秒后仍为 159648 B，**仍然失败**。第二次快照显示活动连接、claimed 映射、已借用帧池块及等待者均为 0，帧池已分配缓存 11264 B，分配失败次数为 0，异常关闭 setsockopt 失败次数为 0。该缓存是总差额的一部分，剩余差额未定位；不能据此证明存在泄漏，也不能称堆恢复验收通过。快照见 [立即失败](shared-eof-2026-11-26/cycle-immediate-failure.json) 和 [30 秒失败](shared-eof-2026-11-26/cycle-30s-failure.json)。

该回归没有逐 100 次的排空快照、TCP PCB 或 TIME_WAIT 统计，更不是 10000 次测试。已调整测试，使配置了恢复等待时先记录立即堆、等待后再应用原有阈值，并保留两者，避免把必须经历的 TCP 状态回收时间当成瞬时内存泄漏；仍未放宽阈值。

三套独立 profile 均已编译；旧生产配置保持既有转发器、并非共享 Worker。4+2 MSS 这些测试未启用实验性全局内存压力策略，不代表主动压力回收已验证。构造未知 lwIP 文件哈希已确认会拒绝构建。

独立复测使用相同 Xray `NoTerminationSignal` 入站设置，固件日志记录 12 次 `accepting unauthenticated boundary EOF`，对应 12 条会话确实走到兼容分支；4 慢读、8 快连接和 DNS/Web 均通过。该复测最低内部堆 67744 B，分配失败 0。

第三次独立运行等待 130 秒后，既有 16 KiB 堆恢复阈值通过：总空闲堆基线 180540 B、立即 159664 B、等待后 172056 B；内部堆基线 180824 B、最终 172340 B；分配失败 0。最大连续内部空闲块由 116736 B 变为 79872 B，仍需长期、多轮比较才能判断碎片化趋势。完整采样见 [130 秒结果](shared-eof-2026-11-26/cycle-130s.json)。这是独立运行，不能把三次的堆值视为同一个进程的时间序列；它也没有直接统计 TIME_WAIT PCB。等待时间与本地 lwIP `TCP_MSL=60000` 毫秒有关，但不能据此断定所有恢复来自 TIME_WAIT。

# 实验性共享 Worker 异常关闭：2026-11-26

这是一项仿真研究，不是生产固件结论。下游由 AP IPv4 包注入桥模拟；上游故障由独立 VMess AEAD 测试服务注入。模拟不包含真实无线电。正常压力测试使用实际 Xray。

## 实现及适用范围

测试固件仅在 `CONFIG_PROXY_SHARED_ABORTIVE_CLOSE_TEST=y` 时启用，默认关闭。它启用 lwIP SO_LINGER，在共享 Worker 的异常下游关闭前设置 linger=0；正常结束仍走原有关闭路径。构建脚本对 ESP-IDF 5.4.2 所用 esp-lwIP `api_msg.c` SHA-256 做精确核对，在构建目录生成修补源，并由 lwIP TCP/IP 线程的既有关闭代码调用 `tcp_abort()`。不会修改 ESP-IDF 安装目录。该更改影响测试固件中**所有设置 linger=0 的 socket**，不限共享 Worker；尚未评估为通用生产补丁。

实际检查的 esp-lwIP commit 为 `fa4dffdfac52587a26c1f29258376df750cf8474`，该文件 SHA-256 为 `a793b371032ba38ca5e23fd7fede4c910aea0079ffe612d781109f203eab92a0`。校验文件不能证明其他全部组件版本相同。

异常时先关闭 socket，之后通过原有完成回调释放透明映射，避免 reset 发出前丢失地址转换。若 `setsockopt` 失败，当前实现记录错误后仍关闭 socket，无法保证对端收到 RST；更一般地，无线链路断开等情况下也无法保证 RST 交付。两者都是生产化前需要处理或明确界定的限制。

## 12 路故障注入

运行 `tests/espemu_shared_abort_test.py`，`ABORT_TEST_MODE` 分别为 `header`、`frame`、`partial`、`reset` 和 `normal`。测试在 12 条会话都完成 VMess 请求及客户端写半关闭后，同时返回响应；前四种仅对其中一条注入故障，normal 则均正常结束。接收侧逐包校验源目的地址、源端口以及 IP/TCP 校验和；可用 `ABORT_TEST_PCAP=/path/to/file.pcap` 保存 DLT_RAW IPv4 抓包。

五个场景各一次均通过：各异常场景为 1 条 RST、其他 11 条完整响应和 FIN，正常场景 12 条完整响应和 FIN；AEAD 失败无明文输出；映射、帧池与等待者归零。抓包确认 reset 的源为原目标 `8.8.8.8:80`、目标为原 AP 客户端端口 52000。服务端确实等待请求 EOF 后再发响应，因此也验证该场景的半关闭。

此组故障发生在异常连接的下游响应数据尚未发送的情况下；尚未覆盖已全部 ACK、未 ACK 数据、零窗口各状态下的全部异常组合。连接拒绝、nonce 耗尽、压力主动回收，以及大规模重复故障未包含在以上结果中。该测试服务器并非 Xray，目标端故障被服务端转译为正常隧道结束时，客户端不能还原未知的原始错误。

## 构建示例

```sh
source /tmp/esp-idf/export.sh
export PATH=/tmp/esp-emu/esp-emu-1.2.0-x86_64-unknown-linux-gnu:/tmp/xray-dist:$PATH
SDKCONFIG_DEFAULTS='configs/sdkconfig.defaults;configs/sdkconfig.wifi-inject-test;configs/sdkconfig.shared-worker-12-test;configs/sdkconfig.shared-worker-2mss-test;configs/sdkconfig.shared-abort-test' idf.py -B build-shared-abort-test -D SDKCONFIG=/tmp/sdkconfig-shared-abort set-target esp32s3 build
ABORT_TEST_MODE=frame ABORT_TEST_PCAP=/tmp/shared-abort-frame.pcap python tests/espemu_shared_abort_test.py
WIFI_TEST_BUILD=build-shared-abort-test SHARED_TEST_SERVICES=1 python tests/espemu_shared_backpressure_test.py
```

4+2 MSS 固件使用相同选项，但将 `sdkconfig.shared-worker-2mss-test` 换成 `sdkconfig.shared-c-send4-recv2`。这两套配置仅供模拟，不应烧录部署。

## 重复测试中发现的异常

2+2 MSS 的真实 Xray、4 慢读 + 8 正常连接、同时访问 DNS 和 Web 的第 8 轮失败；前 7 轮通过。失败时 8 条正常连接完成，而 52000 对应的慢连接收到 RST，未完成响应。固件日志记录 `unexpected upstream transport EOF`，当时 VMess 响应头已处理，正在等待下一个帧头，但尚未收到认证结束帧。状态显示分配失败尝试 0、最低内部堆 80124 B、内存压力状态 0、尚有 3 个活动连接。新关闭逻辑因此产生 RST 是符合其异常路径的，但 EOF 的产生原因尚未确定，也不能据此认定已修复稳定性问题。上述记录在 AP 注入模拟和 Xray 条件下得到，不能推断实物表现。

## 真实 Xray 零窗口重复测试

两组各 10 轮，配置只改变 TCP 发送缓冲区，接收窗口均为 2880 B。每轮有 4 条窗口为零的连接及 8 条正常连接，额外执行 DNS 和 Web 请求；窗口打开后要求每条慢连接完整收到 64 KiB 响应体。结果和固件散列见 [repeats.json](shared-abortive-close-2026-11-26/repeats.json)，故障状态快照见 [failure-2mss-round8.json](shared-abortive-close-2026-11-26/failure-2mss-round8.json)。

| 配置 | 通过 / 失败 | 通过轮次最低内部堆范围 | 通过轮次分配失败尝试合计 |
|---|---:|---:|---:|
| 2+2 MSS | 9 / 1 | 72,204–83,848 B | 0 |
| 4+2 MSS | 10 / 0 | 60,928–71,120 B | 0 |

失败轮最低内部堆为 80,124 B，未记录分配失败。10 轮不足以估计真实故障率或推断硬件表现；该压力测试没有测量高 RTT、丢包条件下的 VMess 吞吐或 P99。模拟器和构建过程可能争用宿主 CPU，计时也不应用作严格的吞吐 A/B。保存的五份 [DLT_RAW 抓包](shared-abortive-close-2026-11-26/) 使用测试客户端与本地模拟节点，不包含实际节点凭据。

## 上游 EOF 的定位与服务端策略对照

随后在隔离网络命名空间增加上游抓包，第三轮再现异常。抓包显示首条连接在客户端发送 TCP FIN 后，Xray 在约 0.998 秒后发送 38 字节响应头并 FIN；下游对应连接出现 RST。可查看 [Xray 上游抓包](shared-abortive-close-2026-11-26/xray-eof-upstream.pcap) 与 [AP 下游抓包](shared-abortive-close-2026-11-26/xray-eof-downstream.pcap)。同时，测试服务器使用 12 个请求的屏障等待，首个请求可能在全部请求抵达前就等待超过 1 秒。

[Xray 本地策略文档](https://xtls.github.io/en/config/policy.html)规定 `downlinkOnly` 默认 1 秒，限制客户端上行关闭后的等待时间。为验证该解释，固定让目标服务在全部 12 个请求到达后再延迟 2 秒返回，同一测试各运行一次：默认策略失败，记录 `unexpected upstream transport EOF` 和 RST；设置 `policy.levels.0.downlinkOnly=30` 后 12 条均完成，4 个慢窗口恢复完整、资源归零。这支持默认半关闭策略是该可复现失败的原因；不能仅据此断定所有上游 EOF 都有相同原因，也不能将压力屏障的测试行为等同于普通打印机流量。用户不能控制的第三方节点仍可能保持短超时。

可控的 Xray 服务器可按需要评估如下策略，具体值应依据应用及连接占用成本决定：

```json
{"policy":{"levels":{"0":{"downlinkOnly":30}}}}
```

测试通过 `SHARED_TEST_BARRIER_DELAY=2` 和可选 `SHARED_TEST_XRAY_DOWNLINK_ONLY=30` 复现；这不改变固件的半关闭或认证规则。长于服务端等待时间才产生响应的应用仍受服务端行为限制。

注意：本轮早期实验构建使用了工作区根目录的 `sdkconfig`，它目前包含实验开关和模拟注入配置，不能直接拿该配置烧板。后续应按上面的 `-D SDKCONFIG=...` 方式使用独立配置文件。`build-production-verify` 使用单独生成的默认配置完成编译与静态检查；默认生产配置未启用本实验补丁，共享 Worker 异常 RST 尚不是生产功能。

独立强制预算不足测试通过：1 次准入拒绝，下游收到地址和校验和经过测试的 RST，上游未建立连接，已认领映射为 0。此测试覆盖新连接准入拒绝，并非已有慢连接在严重内存压力下被主动回收。

# Simulation release candidate: acceptance status

The authoritative scope is [requirements.txt](requirements.txt) (SHA-256
`677a4f07df1a9ffc5a438318e7c26dde76aa8bfca55b92063ccaec4e4c8197ac`).
This is a work-in-progress audit, not a release or a hardware validation.
Existing worktree changes predate this audit; see [workspace-baseline.txt](workspace-baseline.txt).

| Gate | Current status | Evidence / remaining work |
| --- | --- | --- |
| A: transparent proxy | PARTIAL | Previous 12-session simulated tests exist; full application, EOF, WebSocket and simultaneous service matrix still required. |
| B: backpressure | PARTIAL | Previous 4+8 zero-window tests documented in [window study](../window-rtt-study-2026-11-26.md); full duration and service matrix required. |
| C: abnormal close | PARTIAL | [Abortive-close report](../shared-abortive-close-2026-11-26.md); SO_LINGER failure and full queue-state matrix remain blockers. |
| D: mapping lifetime | PARTIAL | [Mapping report](../mapping-lifecycle-2026-11-26.md); repeat saturation/recovery and full delayed-packet matrix required. |
| E: connection churn | PARTIAL | The [four-client run](churn-10000.log) completed 100 warm-up plus 10,000 data connections at 4.496/s with no reported allocation failure or unexpected reboot, using the earlier firmware. E2 and a run on the eventual release binary remain. |
| F: resource stability | PARTIAL | [Memory diagnostics](../shared-memory-diag-2026-11-26.md); repeated warm-baseline comparisons and requested statistics remain. |
| G: complete VMess throughput | PARTIAL | Earlier experiments exist; the complete RTT/loss and both-profile matrix has not been accepted. |
| H: MQTT over TLS | PASS (simulation) | Root cause: esp-lwIP left netconns attached to PCBs it later freed silently ([notes](../heap-investigation.md)). Fixed by pinned `api_msg.c` and `tcp.c` patches in all profiles. 20-round A/B: fixed 75/75, unfixed 4 heap failures in 16 runs ([evidence](fixed-lastack-timewait/)). Final image: 4 sessions, 45 min, 216 pings, clean close ([final-rc](final-rc/mqtt-4x45min.log)). |
| I: control plus large file | PARTIAL | A 256 KiB HTTPS download with four MQTT sessions passed: [no PSRAM](mqtt-https-nopsram-checked.log), [N16R8](mqtt-https-n16r8.log). The full latency, file-size, DNS, slow-client and twelve-connection matrix remains. |
| J: network recovery | PARTIAL | Existing reconnect tests need to be rerun and extended against both frozen profiles. |
| K: 24-hour mixed load | DROPPED | No longer required before flashing (2026-11-27). |
| L: 72-hour mixed load | DROPPED | No longer required before flashing (2026-11-27). |

## Final pre-flash simulation results (2026-11-27)

All on `final-rc/simulation-nopsram` (ELF `a472d331…`, both lwIP fixes, no
PCB tracer) unless noted. Simulated Wi-Fi only; no physical RF. SHA-256 for
every image is in [final-rc/SHA256SUMS](final-rc/SHA256SUMS).

| Item | Result | Evidence |
| --- | --- | --- |
| PCB lifecycle, EOF never read | Hazard reproduced, then fixed: PCB-cap kill and 2·MSL expiry both leave the netconn detached | [timewait-unread](timewait-unread/) |
| 12 concurrent | PASS: 20 rounds × 12, 13th rejected each round, DNS and Web during every hold, 0 allocation failures, minimum internal heap 80,592 B | [concurrent-12.log](final-rc/concurrent-12.log) |
| 4 slow + 8 fast, DNS/Web | PASS: 8 fast done while 4 windows closed, full recovery, minimum internal heap 68,280 B | [backpressure-4s8f.log](final-rc/backpressure-4s8f.log) |
| 10,000-connection churn | PASS: 10,100 at 4.5/s, 0 allocation failures, heap 177,940 B after drain vs 178,180 B baseline, TIME_WAIT 0 | [churn-10000.log](final-rc/churn-10000.log) |
| 4 MQTT/TLS, 40–60 min | PASS: 45 min, 4 connect / 216 ping / 4 disconnect, minimum internal heap 109,424 B | [mqtt-4x45min.log](final-rc/mqtt-4x45min.log) |
| DNS, WebSocket, relay regressions | PASS: WS proxy, multi-client, duplex, active disconnect, mapping tuple, WS stress with DNS/Web, direct DNS | [regressions](final-rc/regressions/summary.txt), [script](final-rc/run-regressions.sh) |
| No-PSRAM hardware image | Built and statically checked | [hardware-no-psram.md](../hardware-no-psram.md) |

The multi-client and duplex tests have no SNTP fixture, so they used the
same tree's `simulation` profile. Direct DNS used `simulation-direct-dns-test`.
The proxy and duplex tests ran in WebSocket mode, because their legacy
relay-stack assertions do not apply to the shared worker's VMess TCP path.

Attempts that failed because of the harness or host load are kept in
[final-rc/load-skew-failures](final-rc/load-skew-failures/),
[final-rc/churn-ab](final-rc/churn-ab/) and the regression `*-attempt`
directories:
- Several emulators in parallel let the emulated clock fall more than 20 s
  behind the host, which fails the test's skew check.
- The stress harness's excess-connection check needs
  `PROXY_STRESS_EXPECT_REJECT=0` when the round uses fewer slots than
  capacity. The frozen pre-fix image failed the same way.

Additional known limitations: the initial implementation allowed public UDP
through NAPT in proxy mode. The revised policy and NTP format check are under
test. Syntactically valid NTP is not authenticated and can carry covert data;
an NTP exception cannot prove the intent of an endpoint. IPv6 forwarding is
disabled in the checked configurations and now prohibited at compile time,
but simulated egress still requires independent verification. Existing results
do not establish physical Wi-Fi or device stability.

The two baseline configurations both built and passed their frozen-parameter
checks. One 4-slow + 8-fast zero-window test with DNS and Web passed on each
simulated profile, with no reported allocation failures; see
[no PSRAM](nopsram-backpressure-retry.log) and [N16R8](n16r8-backpressure.log).
These runs predate the stricter NTP rule and do not satisfy the full gate.
The updated rules were subsequently exercised in QEMU and on both simulated
profiles together with the same 4+8 workload and a blocked UDP 443 datagram:
[QEMU](qemu-redirect-ntp-retry.log), [no PSRAM](nopsram-backpressure-udp.log),
[N16R8](n16r8-backpressure-udp.log). These are individual regression runs,
not a complete UDP/NTP, IPv6, or backpressure matrix.
The embedded page was later compacted to 24,955 bytes. Its actual HTTP
delivery during four proxy connections passed in [this regression](nopsram-compact-web.log).
The in-progress churn and 30-minute MQTT runs use the earlier firmware hashes
in [pre-ui-firmware-sha256.txt](pre-ui-firmware-sha256.txt); they must not be
presented as final-firmware acceptance.
The first attempt failed because the test lacked the required SNTP fixture;
its [log](nopsram-backpressure.log) is retained. A subsequent QEMU test failure
after changing NTP policy is also retained in [this log](qemu-redirect-ntp.log).
The first mapping-saturation attempt did not reach capacity and is retained
in [this log](mapping-full-batch4-failed.log). The first long churn attempt was
interrupted to correct the test's provisioning-reboot accounting; its
[partial log](churn-10000-interrupted.log) is not an acceptance result.

In the completed older-firmware churn run, after 130 s and diagnostic cache
trim, internal heap was 178,100 B versus 178,372 B before warm-up; the largest
block returned to 114,688 B. TIME_WAIT PCB count fell from 58 to 0. The retired
mapping counter still reported 581; expiration is lazily swept, so this is not
evidence that those slots are active or permanently unavailable, nor that a
post-expiry sweep was performed in this run. The retained log has 100 warm-run
snapshots plus drain/recovery snapshots.

ESP-IDF inspected: v5.4.2, esp-lwIP commit
`fa4dffdfac52587a26c1f29258376df750cf8474`; `api_msg.c` SHA-256
`a793b371032ba38ca5e23fd7fede4c910aea0079ffe612d781109f203eab92a0`.

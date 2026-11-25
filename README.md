# ESP32-S3 transparent proxy — work in progress

[中文操作说明](README.zh-CN.md)

This is an experimental gateway. Synthetic downstream packets have passed end-to-end through the shared lwIP redirect and VMess relay in ESP32-S3 QEMU. In Espressif's Wi-Fi emulator, the production firmware has passed AP/STA startup, provisioning and public TCP DNS through the emulator's associated SoftAP client; additional public HTTP and UDP DNS tests inject packets at the AP IP layer. Physical AP+STA traffic and long-term endurance remain unverified, so do not rely on it as a production gateway.

The initial AP is `ESP32-Proxy-AP`, password `configure-me`. This default is public. On first boot the serial log prints `web_admin_initial=admin:<random password>` once; retain it securely. Management is restricted to the AP address and requires this independent administrator credential. The API does not return stored Wi-Fi passwords or the VMess UUID; omit secret fields to retain them. The HTTP Basic credential is sent without transport encryption, and NVS is not protected against physical flash extraction. Configure only on a trusted, isolated network and immediately change the AP password. If the administrator password is lost, erase NVS (this also erases the configuration) to reprovision.

The configuration interface permits an empty node while Wi-Fi is being provisioned. Once any node field is supplied, address, port and UUID must all be present; the address is a hostname or IPv4 address without a URL scheme or port. The interface also checks UUID syntax and WebSocket path/Host fields before saving. A hostname for the VMess node is resolved using the STA network DNS before the tunnel exists; downstream DNS queries use the tunneled resolver described below. When lwIP returns `EAI_FAIL` for node resolution, the firmware waits 250 ms and retries once; lwIP uses that error for several DNS failures, so persistent failures still fail after this bounded retry. Hardware management requests must use `Host: 192.168.4.1` (optionally `:80`), and configuration writes require `Content-Type: application/json`. These checks mitigate browser DNS rebinding and ordinary cross-origin form submissions; the independent HTTP Basic credential authenticates requests, but HTTP does not encrypt it. It reports a validation error without rebooting if these checks fail; it cannot guarantee that a syntactically valid remote node is reachable.

## Build

Tested for compilation with ESP-IDF v5.4.2:

```sh
. /path/to/esp-idf/export.sh
idf.py set-target esp32s3
idf.py build
```

`sdkconfig.defaults` selects the requested lwIP tuning and hardware AES. The default flash size is 4 MB and PSRAM is disabled; choose a profile below that matches the board. A successful build does not establish runtime correctness. After an ESP-IDF production build, `python tests/check_production_build.py` verifies the selected target, core affinity, lwIP values and AES configuration. It also checks that the compiled VMess object references the IDF AES/GCM functions and that IDF GCM references its AES CTR/ECB functions. The check is included in the QEMU suite and is static linkage evidence, not proof of peripheral execution on a physical chip.

The production build explicitly enables `CONFIG_LWIP_DHCPS_ADD_DNS` and requires it at compile time. With no DNS override, ESP-IDF's DHCP server advertises the SoftAP address as DNS, directing ordinary clients to the intercepted DNS path without manual configuration.

## Verification still required

- Exercise end-to-end proxy traffic through an actual ESP32-S3 SoftAP and upstream STA, and run sustained load and recovery tests on hardware.
- Expand VMess interoperability coverage beyond the tested Xray, sing-box and cooperating mock servers, including their different half-close behavior.
- Assess the documented fixed connection, fragment, and DNS limits for the intended deployment.

## QEMU configuration test

For a reproducible run of the production build, all six QEMU build profiles and the full QEMU test suite, export the ESP-IDF environment and run:

```sh
QEMU_ESP32=/path/to/qemu-system-xtensa XRAY=/path/to/xray python tests/run_qemu_suite.py
```

The runner saves each build/test's console output and a JSON report with exit codes, elapsed time and the heap samples printed by tests under `test-results/<UTC timestamp>/`. These are test-runner logs, not full serial captures for passing tests. The directory is ignored by Git. QEMU, Xray, IDF's `esptool.py` and Python `cryptography` are required; set the system library path as needed for the QEMU binary. Set `PROXY_SUITE_PUBLIC=1` to add an optional real Internet test: an injected AP client queries `example.com` using UDP DNS, the firmware sends DNS-over-TCP through VMess to the configured public resolver, and the client then accesses the returned IPv4 address over HTTP through VMess. The test validates the DNS response, HTTP status, decoded response body and finite heap recovery in TCP and WS modes. It requires outbound TCP access to the resolver and `example.com:80`; public service, network policy and CDN content can change, so this test is intentionally omitted from the deterministic offline suite. It uses host-supplied time and a synthetic downstream netif, not real Wi-Fi RF. To run it alone after building `build-relay-test`:

```sh
XRAY=/path/to/xray QEMU_ESP32=/path/to/qemu-system-xtensa python tests/qemu_public_network_test.py
```


The QEMU profile switches the interface adapter to OpenCores Ethernet while keeping the HTTP and NVS code shared with the hardware build. It does not emulate a SoftAP. With Espressif QEMU and the IDF environment installed:

```sh
SDKCONFIG_DEFAULTS='sdkconfig.defaults;sdkconfig.qemu' idf.py -B build-qemu -D SDKCONFIG=sdkconfig.qemu.generated set-target esp32s3 build
QEMU_ESP32=/path/to/qemu-system-xtensa python tests/qemu_config_test.py
```

The test creates a disposable flash image, tests HTTP read, invalid and valid writes, and verifies NVS after the firmware reboots. It also submits an invalid change after saving valid settings, restarts the QEMU process with the same flash and verifies the previously saved settings remain intact. When Node.js is available, it also executes the served page's script against a minimal DOM fixture, checking configuration rendering, status refresh and save; it reports a skip if Node.js is absent. It reports two free-heap samples. It does not test interception, DNS, VMess, WebSocket, half-close, or Wi-Fi. The QEMU suite also generates NVS images with a wrong value type, short or oversized config blob, and a correctly sized blob with invalid Wi-Fi credentials. `tests/qemu_nvs_recovery_test.py` checks provisioning defaults, preserves an unrelated valid field in the last case, then saves and verifies the replacement configuration after reboot. This covers those specific incompatible records, not arbitrary flash damage or I/O failures. The configuration POST accepts a flat JSON object and rejects nested arrays or objects before cJSON parsing. The QEMU test sends a 128-level array that previously triggered a Core 0 exception, confirms HTTP 400 and continued operation, and then saves a valid configuration containing literal bracket characters.

## WebSocket transport test

`main/ws_transport.c` is a standalone client-side binary WebSocket transport. It is used by the VMess session layer. Its QEMU interoperability test runs the same transport source against a host TCP peer and checks Upgrade validation (including invalid accept), client masking, 16-bit lengths, a streamed 65,536-byte frame with a 64-bit length, fragmented binary messages, ping/pong, valid UTF-8 close reasons and rejection of invalid close codes or malformed UTF-8. When possible, protocol errors send a masked Close with status 1002, invalid UTF-8 with 1007, unsupported text with 1003, and oversized data with 1009 before the connection is terminated. The test also interleaves empty fragments and a ping with a fragmented binary message, then rejects a continuation after a completed empty message and a new binary frame before a fragmented message ends. The client does not wait for a reply after these failures; it does not support extensions or text messages. Upgrade response headers must arrive within a 30-second total deadline even if the peer keeps sending occasional bytes; the QEMU transport test shortens this deadline to 2.5 seconds and checks a slowly dribbling response.

```sh
SDKCONFIG_DEFAULTS='sdkconfig.defaults;sdkconfig.ws-test' idf.py -B build-ws-test -D SDKCONFIG=sdkconfig.ws-test.generated set-target esp32s3 build
QEMU_ESP32=/path/to/qemu-system-xtensa python tests/qemu_ws_test.py
```

The QEMU test profile disables hardware SHA because Espressif QEMU 9.0.0 crashes in the SHA DMA emulation during the handshake; hardware AES remains enabled. The production configuration retains hardware SHA. This test does not establish VMess interoperability or verify ESP32-S3 hardware SHA.

## VMess cryptographic primitives

`main/vmess_crypto.c` implements the VMess nested KDF, UUID command key, AEAD Auth ID and request-header sealing, TCP/IPv4 request encoding, response-header authentication, and AES-GCM chunk sealing/opening. The session layer supplies random session material, prevents counter reuse and handles I/O; a synchronized system clock remains a prerequisite. The transparent relay uses this session layer.

The relay idle timeout defaults to 1800 seconds and can be set to 60–86400 seconds via `PROXY_RELAY_IDLE_SECONDS`; either direction refreshes it. New PSRAM profiles default to four relay slots; no-PSRAM profiles retain three. Existing sdkconfig files retain their prior values. The experimental `sdkconfig.printer-psram2` overlay selects six relays and 8 KiB upload chunks for a 2 MiB PSRAM build; it has not been validated on physical hardware. Each direction has a 16-bit VMess chunk nonce counter, so a session accepts at most 65,536 chunks per direction, including an end chunk if sent. The client refuses the next chunk rather than reuse a nonce; it cannot transparently rekey an existing TCP stream. Outbound plaintext chunks default to at most 2,048 bytes; `PROXY_TX_CHUNK_BYTES` can be configured up to 8,192 bytes. They can be smaller, so the usable byte limit varies with fragmentation and can be below the default theoretical 134,215,680 bytes before reserving the final counter for an end chunk. Very long transfers may therefore terminate and require the application to reconnect. The QEMU crypto self-test checks that a 2,048-byte write produces one authenticated chunk, positions actual loopback sessions at the last counter, verifies the final TX/RX chunks, and checks that a subsequent chunk is rejected without counter wrap; it additionally verifies that an exhausted counter cannot send an EOF frame, while reserving the final counter emits one authenticated empty EOF followed by TCP write-half-close; repeated shutdown emits no extra frame. This test helper is excluded from production firmware.

The upload task uses an 8 KiB stack. An earlier 6 KiB version left only 284 bytes (TCP) and 236 bytes (WS) of measured free stack during a QEMU duplex test, so it was increased by 2 KiB per active relay. Stack measurement code is compiled only in the emulator test profiles. The default TCP/IP task stack is 4,096 bytes: a simulated Wi-Fi node-name resolution run with the previous 3,072-byte stack reached only 696 bytes free. With the increased stack, the same test measured 1,720 bytes free for TCP and WS, and the QEMU redirect self-test measured 2,088 bytes free after fragmented forwarding and reassembly. The production build checker rejects a TCP/IP task stack smaller than 4,096 bytes. These finite, test-specific watermarks do not establish stack or heap safety on physical hardware or bound all packet paths.

```sh
SDKCONFIG_DEFAULTS='sdkconfig.defaults;sdkconfig.crypto-test' idf.py -B build-crypto-test -D SDKCONFIG=sdkconfig.crypto-test.generated set-target esp32s3 build
QEMU_ESP32=/path/to/qemu-system-xtensa python tests/qemu_vmess_crypto_test.py
```

The Python test requires `cryptography` in the exported ESP-IDF Python environment. It checks the published v2fly KDF vector, independently decrypts the generated request header and chunk, and exercises response authentication and tamper rejection in QEMU. As with the WebSocket test, the QEMU profile uses software SHA due to the QEMU SHA DMA issue while hardware AES stays enabled. See the VMess session test below for the limited live-server interoperability coverage.

## VMess session interoperability test

The VMess session connects over TCP or `ws://`, sends an IPv4 destination and uses the AEAD primitives above. `tests/qemu_vmess_xray_test.py` starts a temporary Xray instance and local HTTP server. The QEMU task makes three connections of each type, validates 20,000-byte responses and response EOF, and reports heap before, after, and minimum. The script sends host time to the test firmware; hardware startup uses SNTP. Before the live sessions, the test injects 16 alternating receive/send socket-timeout setup failures, checks that each connected socket is closed and that heap returns within 8 KiB, then verifies successful sessions. Fault injection is compiled only into the VMess test profile; it is not an exhaustive leak proof. It configures Xray to allow only the loopback test destination.

```sh
SDKCONFIG_DEFAULTS='sdkconfig.defaults;sdkconfig.vmess-test' idf.py -B build-vmess-test -D SDKCONFIG=sdkconfig.vmess-test.generated set-target esp32s3 build
XRAY=/path/to/xray QEMU_ESP32=/path/to/qemu-system-xtensa python tests/qemu_vmess_xray_test.py
```

`tests/qemu_singbox_proxy_test.py` additionally verifies unmodified sing-box 1.14.4 in TCP and WS modes: an injected UDP DNS query reaches the configured resolver over VMess TCP, and a 5,000-byte HTTP request and 4,096-byte response pass intact. Both destinations are checked in the server log. Set `SING_BOX` to the binary to run this test; the full QEMU suite includes it when `SING_BOX` is set. Its HTTP target replies without waiting for client EOF.

The client sends the VMess request-end frame on downstream EOF. For TCP transport it also write-half-closes the underlying socket, while continuing to read. This permits sing-box 1.14.4 to propagate EOF to a target that waits for it. Xray 26.11.9's freedom outbound did not propagate EOF in the same test, so EOF-dependent protocols remain unsupported with that server. A locally built V2Ray 5.56.0 (commit `ec5ce8b`) also timed out on this EOF-dependent target in both TCP and WS modes, although ordinary transparent TCP and DNS-over-TCP tests passed in both modes. Set `V2RAY=/path/to/v2ray` to add the ordinary tests to the QEMU suite; `PROXY_EOF_SERVER=v2ray PROXY_TEST_MODES=T` (or `W`) runs the exploratory EOF test, which fails on timeout. For WebSocket, the underlying write side remains open to handle control frames, and the tested sing-box and Xray servers did not propagate the VMess request-end marker alone. Sessions poll socket reads every second without discarding partially read frames. Proxy sessions use a 10-minute bidirectional inactivity limit; DNS sessions use 30 seconds. Socket writes have a 30-second timeout.

In the exact tested Xray build (`676eaf6`), its [VMess reader recognizes the end chunk as EOF](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/common/crypto/auth.go#L167-L170), while the [freedom request path returns after copying](https://github.com/XTLS/Xray-core/blob/676eaf66f8f05d4d558ee7a74b4736623d3feeb9/proxy/freedom/freedom.go#L446-L450) without a target-side write shutdown in that path. This source inspection is consistent with the observed limitation; it is specific to that server version and configuration.

## Experimental lwIP redirect

Before the proxy is attached and NAPT is enabled, the IP input hook drops nonlocal unicast arriving on the 192.168.4.1 AP interface; local management and broadcasts still reach lwIP. This prevents raw downstream packets from being routed upstream when node configuration or gateway startup fails, including packets with a spoofed source address. Once enabled, hardware startup uses the same hook to rewrite public TCP flows to port 15000, allocate a unique synthetic peer port per original four-tuple, and rewrite replies on the downstream netif. It rejects invalid checksums and reassembles downstream IPv4 TCP/UDP fragments before classification; it bypasses local/private/special IPv4 destinations except TCP DNS port 53. The fixed 192.168.4.0/24 policy and bounded fragment handling require further work before deployment. UDP port 53 queries are sent to the DNS relay. The TCP listener and relay allow `CONFIG_PROXY_MAX_RELAY_CONNECTIONS` simultaneous connections (default 3; configurable from 1 to 8). Each consumes two sockets, two tasks and a VMess receive buffer, so larger settings must be tested against the board's RAM and socket budget. The separate mapping table defaults to 1,024 entries and can be set from 384 to 4,096 with `CONFIG_PROXY_FLOW_CAPACITY`. Each entry uses 20 bytes of static RAM in the tested build, and lookup is linear. Completed mappings stay reserved for at least twice lwIP's configured TCP MSL, so a sufficiently high connection rate can still exhaust the table temporarily.

The redirect self-test creates and retires 300 different mappings without advancing time, checking each destination before retirement. A test-only timestamp adjustment additionally checks that a retired mapping is not reused before its hold time, can be reused after it, that a claimed mapping remains reserved even when artificially aged, and that an unclaimed pending mapping can expire. The hook is excluded from production; it does not simulate every TCP TIME_WAIT scheduling case. An additional 100-round QEMU test passed 301 VMess connections in each transport mode, with three relays active per round and the excess connection rejected. With the default table, the Wi-Fi simulator's combined LAN, NTP, DNS and HTTP test reported minimum free heap of 127,040 bytes for TCP and 119,920 bytes for WS without PSRAM; these are test-specific watermarks, not guarantees under arbitrary load.

The redirect test also creates an actual upstream route and injects ordinary and spoofed-source packets through lwIP before the AP hook is attached, checking that neither reaches upstream output. It repeats the check after attachment with NAPT disabled, then enables NAPT and verifies a two-way UDP NTP exchange. After NAPT is enabled, the input hook also drops AP-ingress packets with a source outside the downstream client range when their destination is nonlocal unicast, preventing them from bypassing the redirect. QEMU tests inject spoofed UDP and TCP with NAPT enabled and verify that neither reaches the upstream output. Additional hook-level checks cover network, gateway, broadcast, loopback and other non-client source addresses, out-of-order spoofed fragments, and preservation of local, multicast and DHCP broadcast destinations; the synthetic AP netif declares broadcast support. Local destinations, multicast, and broadcast remain with lwIP for services such as DHCP. These tests exercise the startup gate in QEMU; they do not test real Wi-Fi radio.

The optional four-relay QEMU profile below passed four rounds for each transport, forwarding 17 connections per run and rejecting a fifth concurrent connection. Minimum free heap was 135,144 bytes for TCP and 129,820 for WS; both recovered within 8 KiB of their initial sample. The configured range does not guarantee that every value is usable on every board or with concurrent DNS load.

```sh
SDKCONFIG_DEFAULTS='sdkconfig.defaults;sdkconfig.relay-test;sdkconfig.relay4-test' idf.py -B build-relay4-test -D SDKCONFIG=sdkconfig.relay4-test.generated set-target esp32s3 reconfigure build
PROXY_STRESS_BUILD=build-relay4-test PROXY_STRESS_CONNECTIONS=4 python tests/qemu_relay_concurrency_test.py
```

```sh
SDKCONFIG_DEFAULTS='sdkconfig.defaults;sdkconfig.redirect-test' idf.py -B build-redirect-test -D SDKCONFIG=sdkconfig.redirect-test.generated set-target esp32s3 build
QEMU_ESP32=/path/to/qemu-system-xtensa python tests/qemu_redirect_test.py
```

This test feeds a DHCPDISCOVER into the ESP-IDF DHCP server on a synthetic netif and inspects the emitted DHCPOFFER: the offered client address is `192.168.4.2`, and DNS option 6 contains `192.168.4.1`. It also injects synthetic IPv4 SYN packets on a test netif into the actual lwIP input and TCP listener and verifies both rewritten SYN-ACKs and checksums, colliding client ports, a split pbuf, invalid TCP checksum, private-address bypass, and bypass for the active default upstream subnet even when that subnet uses globally routed addresses. The collision case includes two downstream IP addresses using the same source port and destination; it checks the distinct mapping ownership and each rewritten SYN-ACK. `tests/qemu_multi_client_test.py` also establishes both connections concurrently through Xray, using distinct request and response payloads, and verifies that each client receives only its own data over TCP and WS. DNS port 53 remains intercepted. It also checks fragmented and unfragmented two-interface UDP 123 NAPT round trips and bounded reassembly-cache expiry. A 4,000-byte UDP datagram is injected in reverse fragment order and checked after NAPT and refragmentation for a 1,500-byte upstream MTU, including header and UDP checksums and payload integrity. It does not establish a complete TCP connection, run a proxy relay, or test Wi-Fi.

The address-policy regression also checks that `192.0.1.1` and globally reachable anycast addresses `192.0.0.9` and `192.0.0.10` are intercepted; `192.0.0.8`, the documentation ranges `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, and the deprecated `192.88.99.0/24` retain bypass treatment. It verifies the adjacent public addresses are still intercepted. The policy is a fixed snapshot of the [IANA IPv4 special-purpose registry](https://www.iana.org/assignments/iana-ipv4-special-registry) and needs review if assignments change.

For intercepted unicast packets addressed beyond the AP, a TTL of 0 or 1 is dropped before redirection and an ICMP Time Exceeded response quotes the original IP header and first eight payload bytes. Broadcast and multicast destinations do not elicit this response. TTL 1 remains valid for DNS addressed to the AP itself. Other forwarded traffic continues through lwIP's normal TTL handling.

## Experimental transparent TCP integration test

`tests/qemu_transparent_relay_test.py` bridges host-generated IPv4/TCP packets into a synthetic downstream lwIP netif. The firmware accepts the rewritten connection, retrieves the original destination, and relays it through a local Xray server to a host HTTP endpoint. Both VMess TCP and WebSocket transports are exercised with a 5,000-byte request, a 4,096-byte response, checksum verification, FIN, and an assertion that Xray saw the original destination. Before packet injection, the test build makes 16 loopback connections and alternately forces the accepted socket receive/send timeout setup to fail; it checks peer EOF, restoration of every listener slot and heap within 8 KiB, then performs the normal relay. The failure injection is excluded from production; this finite check does not prove all resource paths leak-free. The TCP test also injects out-of-order IPv4 fragments and suppresses ACKs to validate retransmission, including link-layer headroom. The host provides time only for the test. Xray's temporary test config redirects that destination to the local HTTP endpoint.

```sh
SDKCONFIG_DEFAULTS='sdkconfig.defaults;sdkconfig.relay-test' idf.py -B build-relay-test -D SDKCONFIG=sdkconfig.relay-test.generated set-target esp32s3 build
XRAY=/path/to/xray QEMU_ESP32=/path/to/qemu-system-xtensa python tests/qemu_transparent_relay_test.py
```

This exercises real lwIP and relay code in QEMU but uses a test-only synthetic netif, not a physical AP. Physical AP+STA validation, target-side half-close behavior and long-term endurance testing remain unfinished.

## Experimental DNS-over-TCP relay

Downstream UDP port 53 queries are captured before IPv4 forwarding, validated, and queued for a VMess TCP session to the configured resolver on port 53. `CONFIG_PROXY_DNS_RESOLVER` defaults to `223.5.5.5` and can be set to another unicast IPv4 address, such as `8.8.8.8`, in `idf.py menuconfig` under Proxy development options. This is a build-time setting, not an NVS or web setting. An invalid address prevents gateway startup, leaving the AP provisioning page available and direct forwarding disabled. `tests/espemu_wifi_fail_closed_test.py` injects a TCP SYN and UDP NTP packet into the simulated AP with an invalid resolver; neither reaches the upstream fixtures, while a subsequent local ICMP echo and the management page remain available. This specific test is included in `run_wifi_suite.py`. Responses are sent from the address the client originally queried. The queue has eight entries and two workers; malformed queries, invalid UDP checksums, queue overflow, connection failures, and responses with mismatched IDs, opcode, question name, type or class are dropped. Question names are compared case-insensitively. Two stalled upstream queries can still occupy both workers until their timeouts. Replies larger than the client's advertised EDNS size (capped at 1,232 bytes, or 512 without EDNS) produce a truncated DNS response only after its question is checked. The client can then retry over TCP; TCP port 53 queries, including queries addressed to the AP or a private DNS address, are redirected to the same configured resolver. Queries may contain zero or one question. The first question name must be uncompressed: in this supported form there is no earlier domain name in the message for a compression pointer to reference. Self-referencing, cyclic and DNS-header pointers in that question are rejected. For record names in queries, compression pointers are checked for backward references into the DNS body, bounded label expansion and loops, including nested pointers.

The `sdkconfig.dns-google-test` QEMU profile selects `8.8.8.8`; both UDP DNS-over-TCP and TCP DNS retry passed over VMess TCP and WS, with the destination checked in Xray logs. The `sdkconfig.dns-invalid-test` Wi-Fi simulator profile verifies that an invalid resolver leaves NAPT off and management available; it is a test-only invalid configuration.

The management status exposes the compiled address as `dns_resolver` and the startup validation result as `dns_resolver_valid`. The page displays both via its status view, including when a malformed resolver prevents gateway startup. They are informational; changing the resolver still requires a firmware configuration and rebuild.

The Wi-Fi simulator also passed TCP and WS using `8.8.8.8`, an actual lwIP SNTP callback against the local fixture, direct and fragmented NTP, upstream LAN bypass, and concurrent DNS/HTTP proxy traffic. The injected DNS queries addressed both the AP and upstream LAN; Xray logs were checked for the configured resolver. Minimum free heap was 122,572 bytes for TCP and 121,472 bytes for WS. The default resolver was separately retested with simulated AP/STA. These are emulator tests and do not establish physical radio behavior.

```sh
SDKCONFIG_DEFAULTS='sdkconfig.defaults;sdkconfig.relay-test' idf.py -B build-relay-test -D SDKCONFIG=sdkconfig.relay-test.generated build
XRAY=/path/to/xray QEMU_ESP32=/path/to/qemu-system-xtensa python tests/qemu_dns_relay_test.py
XRAY=/path/to/xray QEMU_ESP32=/path/to/qemu-system-xtensa python tests/qemu_dns_concurrency_test.py
```

The relay test injects UDP queries into the synthetic downstream interface and verifies DNS-over-TCP through Xray, source address and transaction ID preservation, a zero-question DNS Cookie exchange, rejection of a response with the wrong question count, out-of-order and overlapping fragments, rejection of a forged ID and bad UDP checksum, and oversized-response truncation. The concurrency test holds one DNS response and verifies that the second completes before the first is released, for both VMess transports. A separate synthetic two-interface QEMU test validates UDP 123 NAPT in both directions; it does not establish physical Wi-Fi connectivity.

`tests/qemu_dns_queue_saturation_test.py` holds both DNS workers, fills all eight queue entries and submits four excess queries. An ICMP marker confirms the queued packet inputs were processed before the workers are released. The test requires exactly the ten accepted replies, no replies for the four excess queries, a subsequent successful DNS query, and heap recovery within 8 KiB. It passed TCP and WS against the unmodified Xray test server; this is a finite overload test, not a proof against all resource failures.

Hardware startup waits for the AP netif, then enables the gateway only for a syntactically valid node configuration. STA address acquisition starts SNTP with `pool.ntp.org`, `time.google.com`, and the numeric Cloudflare time address `162.159.200.1` in that order; the final address avoids a DNS dependency during bootstrap. lwIP switches servers after a receive timeout, but Internet filtering, stale addresses, or unavailable upstream DNS and NTP can still prevent synchronization. VMess connections require a plausible synchronized clock. `CONFIG_LWIP_SNTP_MAX_SERVERS=3` is set in `sdkconfig.defaults`; existing `sdkconfig` files created before this change must be updated to three servers (for example via `idf.py menuconfig`) before rebuilding. The status endpoint distinguishes network, clock and latest authenticated proxy-response state. The lwIP and Wi-Fi tasks are configured for core 0, and proxy/DNS tasks for core 1. These hardware paths still require real-device validation.

Proxy outcomes are associated with the upstream network generation. After a disconnect, IP loss or new IP acquisition, prior success/failure is cleared; the status becomes `not yet tested` after reconnection until a new DNS or proxy session receives an authenticated response. Late results from sessions started on an earlier network generation cannot overwrite the new status. The QEMU relay self-test checks both stale success and failure, and `PROXY_TEST_STATUS_RECONNECT=1` with the local-SNTP Wi-Fi profile verifies `connected` → reconnect → `not yet tested` → successful DNS → `connected` in both transports. This test uses simulated Wi-Fi, not physical RF.

If gateway attachment succeeds but NAPT cannot be enabled, the status reports `NAPT unavailable` rather than reporting proxy connectivity as if direct forwarding were working. The AP input gate continues to block nonlocal unicast while NAPT is disabled. Reboot after correcting the underlying resource or configuration problem.

The fixed AP subnet cannot share addresses with the upstream subnet. After STA DHCP, the firmware checks for overlap with the AP, including differently sized masks. On conflict it disconnects the STA, suspends reconnect attempts until reboot, and keeps the SoftAP available for provisioning; `/api/status` reports `subnet_conflict: true` and `upstream subnet overlaps AP`. Change the upstream router's subnet or select another upstream Wi-Fi, then save and restart. `tests/espemu_wifi_subnet_conflict_test.py` verifies the conflicting-subnet path and subsequent management access in the Wi-Fi simulator; it does not verify real radio behavior.

Gateway startup prepares its listening socket and worker tasks before attaching the redirect hook; the listener is gated until attachment succeeds. Failures before attachment release those resources so startup can be retried. The relay QEMU self-test injects five failures in the actual attachment callback, checks that heap returns within 2 KiB, then restarts on the same listening port and sends traffic. This does not cover every possible allocation failure. NAPT is enabled after attachment; if NAPT activation fails, the proxy can remain active but direct NAT traffic will not work, and the status reports `napt_enabled: false`.

## Flash and PSRAM profiles

The default build uses 4 MB flash with PSRAM disabled. Select a profile that matches the module wiring and capacity; quad and octal PSRAM are not interchangeable. The following separate build directories were compiled with ESP-IDF v5.4.2, but have not been tested on boards:

```sh
SDKCONFIG_DEFAULTS='sdkconfig.defaults;sdkconfig.psram2-quad' idf.py -B build-psram2 -D SDKCONFIG=sdkconfig.psram2.generated set-target esp32s3 build
SDKCONFIG_DEFAULTS='sdkconfig.defaults;sdkconfig.flash8;sdkconfig.psram8-octal' idf.py -B build-psram8 -D SDKCONFIG=sdkconfig.psram8.generated set-target esp32s3 build
```

These profiles select 2 MB quad PSRAM with 4 MB flash and 8 MB octal PSRAM with 8 MB flash respectively, both at 40 MHz. Other board combinations require matching settings in `menuconfig`. A wrong PSRAM mode or capacity can prevent boot.

For emulator-only Wi-Fi stress tests with these PSRAM configurations, combine each profile with the injection test option. The test asserts that VMess's receive buffer was actually allocated in PSRAM and reports both internal and external minimum free heap. It does not verify physical PSRAM timing or real AES DMA:

```sh
SDKCONFIG_DEFAULTS='sdkconfig.defaults;sdkconfig.psram2-quad;sdkconfig.wifi-inject-test' idf.py -B build-wifi-psram2 -D SDKCONFIG=sdkconfig.wifi-psram2.generated set-target esp32s3 build
ESP_EMU=/path/to/esp-emu XRAY=/path/to/xray WIFI_TEST_BUILD=build-wifi-psram2 WIFI_TEST_PSRAM=2M python tests/espemu_wifi_stress_test.py
SDKCONFIG_DEFAULTS='sdkconfig.defaults;sdkconfig.flash8;sdkconfig.psram8-octal;sdkconfig.wifi-inject-test' idf.py -B build-wifi-psram8 -D SDKCONFIG=sdkconfig.wifi-psram8.generated set-target esp32s3 build
ESP_EMU=/path/to/esp-emu XRAY=/path/to/xray WIFI_TEST_BUILD=build-wifi-psram8 WIFI_TEST_PSRAM=8M WIFI_TEST_FLASH_SIZE=8MB python tests/espemu_wifi_stress_test.py
```

With the current 1,024-entry flow table, a four-round run passed TCP and WS for both capacities, forwarding 13 connections per run. Minimum internal heap was 136,695/130,495 bytes for 2 MB and 136,235/131,695 bytes for 8 MB (TCP/WS). After the run, total free heap was within 2,700 bytes of its starting value in each case. An earlier build with a 256-entry table also passed 64 rounds per mode and capacity. Heap-capability minimums are recorded per memory region and need not have occurred simultaneously. Set `PROXY_STRESS_ROUNDS=64` for a longer run.

With `CONFIG_PROXY_MAX_RELAY_CONNECTIONS=4`, a separate four-round Wi-Fi simulation also passed for both PSRAM capacities and transports: each run forwarded 17 connections and rejected the fifth concurrent client. Minimum internal heap was 120,339/115,323 bytes for 2 MB and 119,203/113,979 bytes for 8 MB (TCP/WS); total heap after each run recovered within 2,520 bytes of the starting sample. These runs inject downstream IP packets and do not include concurrent DNS traffic or physical RF. To reproduce, add `sdkconfig.relay4-test` to the corresponding test build's `SDKCONFIG_DEFAULTS`, then set `PROXY_STRESS_CONNECTIONS=4` along with the existing Wi-Fi test variables.

With `WIFI_STRESS_DNS=1`, the same test holds all HTTP targets open while two DNS-over-TCP requests run concurrently on each of four rounds. It validates both DNS responses, the HTTP payloads and excess-connection rejection. With four HTTP relays and the current 8 KiB upload stacks, the 2 MB and 8 MB PSRAM simulations passed in TCP and WS modes; minimum internal heap was 120,579/111,383 bytes and 117,723/113,203 bytes respectively. Minimum upload-task free stack was 2,528/2,272 bytes in both capacities. The default three-relay build without PSRAM also passed, with minimum free heap of 51,620/65,264 bytes (TCP/WS). This is a finite simulator test using injected downstream IP packets, not a guarantee of available memory or radio performance on a physical board. Rebuilt with the current sources and four relay slots, the TCP/WS runs measured minimum internal heap of 120,375/113,551 bytes with 2 MB PSRAM and 117,099/111,979 bytes with 8 MB PSRAM; minimum relay stack was 1,996/2,176 and 1,980/1,972 bytes respectively. Rebuild an existing test directory with its complete `SDKCONFIG_DEFAULTS` and `idf.py ... reconfigure build` when configuration options change, rather than relying on an older cached configuration. A subsequent instrumented no-PSRAM run also measured the relay download and DNS worker stacks: minimum free stack was 1,992/1,952 bytes for relay tasks and 3,700/3,696 bytes for DNS workers (TCP/WS). The separate HTTP-plus-DNS test exercised a 2,048-byte WS upload read and measured at least 2,200 bytes relay and 3,700 bytes DNS stack. Instrumentation is compiled only in self-test profiles; these finite measurements do not prove stack bounds for every input.

The reassembly cache accepts at most two simultaneous IPv4 TCP/UDP datagrams shared across the downstream and upstream interfaces, grows each payload buffer on demand up to the IPv4 total-length limit, expires incomplete entries after 15 seconds, and rejects overlaps and malformed fragments. Upstream fragments addressed to the interface are assembled before ESP-IDF's NAPT lookup, then delivered through the normal NAPT or local-input path; the QEMU test checks both a fragmented NAPT reply and a locally addressed UDP datagram. The reassembly self-test also interleaves two datagrams with the same source, destination, protocol and ID on AP and STA interfaces, uses different payloads and opposite fragment order, and verifies both reconstructed payloads remain separate. The assembled packet retains the minimum TTL among its fragments so a later fragment at TTL 1 cannot be forwarded merely because the first fragment had a larger TTL. The QEMU test checks both arrival orders and the resulting ICMP Time Exceeded on a forwarded UDP datagram. Reassembly preserves the first fragment's IPv4 options and permits later fragments to have a different header length. A QEMU self-test reconstructs a 65,535-byte IP datagram with the last fragment arriving first and checks the payload and subsequent heap recovery. It also injects failures at slot allocation, initial allocation, buffer growth and completed-pbuf allocation, checking cleanup and a subsequent successful datagram. Reassembled pbufs reserve link-layer headroom so direct NAPT traffic can be emitted; the NTP forwarding test requires that headroom on its synthetic upstream. Reassembly requires memory for both the cached payload and the completed pbuf, so an allocation failure drops the datagram; two simultaneous large packets can consume substantial memory.

The IPv4 forwarding hook silently drops packets arriving with TTL 0 before ESP-IDF 5.4.2 decrements that unsigned field. It runs after the NAPT forwarding decision and does not affect packets delivered to the device itself. The QEMU test covers unfragmented and fragmented TTL 0 packets in both forwarding directions and verifies that a TTL 0 UDP packet addressed to the device is still received.

Reassembly retains a congestion-experienced (CE) mark from any ECN-capable fragment; a mixture of Not-ECT and ECN-capable fragments is dropped. For mixed ECT(0)/ECT(1), it selects ECT(1), while preserving the first fragment's DSCP. This follows the congestion-preservation rule in [RFC 3168 section 5.3](https://www.rfc-editor.org/rfc/rfc3168.html#section-5.3) and adopts the mixed-codepoint handling described for outer fragments in [RFC 9601 section 5](https://www.rfc-editor.org/rfc/rfc9601.html#section-5). The QEMU test exercises all 16 pairs of ECN codepoints in both arrival orders, including the resulting IP header checksum.

## Connection lifetime and concurrency tests

`tests/qemu_ws_test.py` splits a frame header across a pause longer than the socket poll interval and verifies configured inactivity expiry. It also sets a 2.5-second inactivity limit, sends eight client frames at 600 ms intervals while the server is silent, and verifies the response arrives after the initial limit; the reader and writer run in separate FreeRTOS tasks. This specifically tests the WebSocket transport activity timer, not a ten-minute production relay run. The VMess crypto self-test additionally uses loopback TCP sockets with a 2.5-second limit: eight encrypted one-byte writes spaced 600 ms apart keep a concurrent reader alive until a peer reply, and subsequent inactivity expires. Test helper tasks and the shortened limit are absent from production; this is not an end-to-end ten-minute test. `tests/qemu_vmess_xray_test.py` delays TCP and WebSocket responses across multiple receive polls; its temporary Xray config raises `downlinkOnly` to 30 seconds.

`tests/qemu_relay_concurrency_test.py` performs four rounds of three simultaneous relays in each transport, checks that a fourth connection is rejected, resets a downstream connection while its upstream is idle, and requires heap after the run to recover within 8 KiB of the initial reading. This is a bounded regression, not proof of leak-free indefinite operation.

`tests/qemu_duplex_test.py` sends 32,768 bytes in each direction through one relay and verifies both payloads. The target starts transmitting after receiving only the first 512 upload bytes, and the test asserts that response data arrives while the upload is still in progress. In a QEMU run the minimum free heap was 205,236 bytes for TCP and 176,268 bytes for WS; these include the test profile's infrastructure and are not hardware endurance figures.

With `PROXY_DUPLEX_BYTES=1048576 PROXY_DUPLEX_TIMEOUT=300`, the same integrity test passed 1 MiB in each direction over TCP and WS using unmodified Xray. An earlier run with 6 KiB upload stacks completed in 86.9 and 81.1 seconds, with minimum free heap 131,776 and 145,068 bytes respectively; after each run the heap recovered within 8 KiB of its initial sample. A subsequent run with the current 8 KiB upload stacks passed in 73.5 seconds (TCP) and 86.8 seconds (WS), with minimum free heap of 142,984/144,292 bytes and minimum upload stack of 2,268/2,276 bytes; the WS test observed a 2,048-byte upload read. These times include host packet injection and emulation and are not hardware throughput measurements. A later run of the current source passed 2 MiB in each direction in 158.8 seconds (TCP) and 169.8 seconds (WS), with minimum free heap of 140,928 and 130,004 bytes and minimum upload stack of 2,232 and 2,260 bytes; each heap sample recovered within 8 KiB. A finite test cannot prove absence of leaks or unlimited stream size.

With `PROXY_STRESS_ROUNDS=16`, both TCP and WS completed 49 forwarded connections per run, with an additional rejected fourth client each round. The TCP run reported 308,184 bytes free before, 305,356 after and a 147,972-byte minimum; the WS run reported 308,184, 305,552 and 144,632 bytes respectively. These are QEMU test-profile readings and include test infrastructure.

After the in-place receive-buffer change, a 64-round run forwarded 193 connections in each mode while rejecting one excess client per round. TCP reported 299,508 bytes free before, 296,488 after and a 189,108-byte minimum; WS reported 299,476 before, 296,880 after and a 180,768-byte minimum. This remains a finite test, not proof of zero leaks under all failures.

```sh
XRAY=/path/to/xray QEMU_ESP32=/path/to/qemu-system-xtensa python tests/qemu_relay_concurrency_test.py
XRAY=/path/to/xray QEMU_ESP32=/path/to/qemu-system-xtensa python tests/qemu_duplex_test.py
PROXY_STRESS_ROUNDS=16 XRAY=/path/to/xray QEMU_ESP32=/path/to/qemu-system-xtensa python tests/qemu_relay_concurrency_test.py
PROXY_STRESS_ROUNDS=64 XRAY=/path/to/xray QEMU_ESP32=/path/to/qemu-system-xtensa python tests/qemu_relay_concurrency_test.py
PROXY_TEST_IDLE_SECONDS=35 PROXY_TEST_MODES=TW XRAY=/path/to/xray QEMU_ESP32=/path/to/qemu-system-xtensa python tests/qemu_transparent_relay_test.py
```

The idle test sets its temporary Xray server's `downlinkOnly` to 120 seconds. Some servers use a one-second default after request EOF, which can close a valid slow response independently of the firmware. The observed Xray freedom outbound also does not propagate a TCP write-half-close to a destination waiting for EOF.

## Wi-Fi startup simulation

For a repeatable Wi-Fi simulation report, export ESP-IDF and run:

```sh
ESP_EMU=/path/to/esp-emu XRAY=/path/to/xray python tests/run_wifi_suite.py
```

The runner builds five test profiles and executes provisioning, maximum-length Wi-Fi settings, two concurrent clients, node-hostname DNS retry, concurrent DNS, active-disconnect and status recovery, invalid-resolver fail-closed behavior, and NTP/LAN/proxy integration. Set `WIFI_SUITE_PSRAM=1` to additionally build and stress the 4 MB Flash/2 MB PSRAM and 8 MB Flash/8 MB PSRAM profiles, each with four concurrent relays and two DNS queries. The test checks that VMess receive buffers are actually allocated in PSRAM and that the observed PSRAM free heap is consistent with the selected capacity. Set `PROXY_SUITE_PUBLIC=1` to add public DNS, HTTP and NTP tests in TCP and WS modes, using injected AP-side IP packets, the simulated Wi-Fi STA and host Xray; the suite runs local-fixture, production public-server and controlled failover clock synchronization profiles. These tests need working Internet access and remain dependent on public endpoints. It records logs and heap/stack samples under `test-results/<timestamp>-wifi/report.json` and fails if an expected PASS sample is absent. The NTP fixture uses an isolated Linux user/network namespace to bind UDP 123; `unshare`, `mount`, `ip`, and permission to create user, mount and network namespaces are required. The runner uses a local SNTP fixture and injected downstream IP packets where noted, and does not validate physical RF.

As a supplement to the QEMU packet-injection tests, `tests/espemu_wifi_test.py` runs the actual hardware Wi-Fi build under Espressif `esp-emu` 1.2.0. It provisions a disposable flash through the real AP management interface, checks that the simulated downstream station receives `192.168.4.2`, waits for the STA to obtain `10.0.2.2`, and verifies NVS persistence, NAPT activation and SNTP time within 120 seconds of the host clock. The test needs Internet/DNS access for SNTP and the Espressif emulator on the host:

```sh
idf.py build
ESP_EMU=/path/to/esp-emu python tests/espemu_wifi_test.py
ESP_EMU=/path/to/esp-emu python tests/espemu_wifi_config_bounds_test.py
AP_TEST_MATCH_PASSPHRASE=1 ESP_EMU=/path/to/esp-emu python tests/espemu_wifi_config_bounds_test.py
```

A separate `tests/espemu_wifi_hostname_test.py` provisions `proxy-node.test` as the VMess address and uses a DNS fixture in an isolated Linux user, mount and network namespace. The fixture deliberately drops node DNS queries for eight seconds, then returns the emulator gateway; the test requires the TCP run to log a failed lookup and retry before validating HTTP and DNS through Xray. It also exercises WS. When both emulator runs reused one host network namespace, some WS runs timed out despite the retry. Test-only tracing showed the STA issued DNS queries to `10.0.2.1` during one failure, but the local DNS fixture did not receive the corresponding queries. The test now gives each transport a separate namespace and its own DNS fixture; three successive runs passed in both modes, with each mode independently experiencing the simulated outage and executing the retry. This narrows the earlier failure to the simulated network path but does not establish its root cause or guarantee physical-network behavior. A separate `HOSTNAME_TEST_RECOVERY=1` variant holds node DNS unavailable through both lookup attempts, verifies the client connection terminates, its relay slot is released and status reports failure, then restores DNS and checks new HTTP/DNS traffic and a connected status in TCP and WS. It uses local SNTP and compares heap with a sample taken after the test bridge is active. The fixture temporarily overlays `/etc/resolv.conf` only within the isolated mount namespace. Build its dedicated diagnostic profile before running:

```sh
SDKCONFIG_DEFAULTS='sdkconfig.defaults;sdkconfig.wifi-inject-test;sdkconfig.wifi-dns-trace-test' idf.py -B build-wifi-dns-trace -D SDKCONFIG=sdkconfig.wifi-dns-trace.generated set-target esp32s3 build
ESP_EMU=/path/to/esp-emu XRAY=/path/to/xray python tests/espemu_wifi_hostname_test.py
# For the persistent-failure/recovery variant, also build wifi-sntp-proxy as below:
HOSTNAME_TEST_RECOVERY=1 ESP_EMU=/path/to/esp-emu XRAY=/path/to/xray python tests/espemu_wifi_hostname_test.py
```

For a deterministic SNTP test without public-network access, build the emulator-only profile below and run a local UDP fixture. It tests the same STA, lwIP SNTP and sync callback, with the server address changed to the emulator gateway and the port changed to 19123. The fixture sends an invalid-mode response and a response with a mismatched originate timestamp; the test verifies that the clock remains unsynchronized before allowing a valid response. Production and test builds enable lwIP's `SNTP_CHECK_RESPONSE=2`, checking the server address, port and echoed request timestamp. This is not authenticated NTP: an on-path attacker may still forge time responses. This profile must not be flashed to hardware and does not test access to `pool.ntp.org`.

```sh
SDKCONFIG_DEFAULTS='sdkconfig.defaults;sdkconfig.wifi-sntp-test' idf.py -B build-wifi-sntp -D SDKCONFIG=sdkconfig.wifi-sntp.generated set-target esp32s3 build
WIFI_TEST_BUILD=build-wifi-sntp WIFI_TEST_LOCAL_SNTP=1 ESP_EMU=/path/to/esp-emu python tests/espemu_wifi_test.py
```

`tests/espemu_wifi_config_bounds_test.py` additionally provisions 32-byte AP and STA SSIDs and 63-byte passwords, restarts the emulator with the saved flash and new AP password, and verifies that the simulated downstream client reconnects and the upstream STA obtains an address. Its `AP_TEST_MATCH_PASSPHRASE=1` case configures the AP with a 64-character hexadecimal key equal to the PMK independently derived from the simulated client's passphrase; that handshake succeeds. In a test-only Wi-Fi build, the internal AP PMK also matched the decoded 64-character key. By contrast, when the simulated client is given that hexadecimal text directly (`AP_TEST_HEX_PSK=1`), its handshake fails. These results indicate an emulator-client input compatibility issue, but do not establish physical-device interoperability; verify 64-character hexadecimal keys on the actual hardware and client. Ordinary AP passphrases of 8–63 bytes avoid this ambiguity.

For an upstream configured with a 64-character hexadecimal WPA2 PSK, the normal build connected to a simulated WPA2-only AP but could not connect to a WPA2/WPA3 transition AP, where ESP-IDF selects WPA3 SAE. If the original passphrase is available, configure that passphrase instead. Otherwise, the optional profile below disables WPA3 SAE for the station so the same raw key can connect to the simulated transition AP using WPA2. This build cannot connect to WPA3-only networks; it has not been tested on a physical board.

```sh
SDKCONFIG_DEFAULTS='sdkconfig.defaults;sdkconfig.wpa2-only' idf.py -B build-wpa2-only -D SDKCONFIG=sdkconfig.wpa2-only.generated set-target esp32s3 build
WIFI_TEST_BUILD=build-wpa2-only STA_TEST_HEX_PSK=1 STA_TEST_WIFI_AUTH=wpa2-wpa3 ESP_EMU=/path/to/esp-emu python tests/espemu_wifi_config_bounds_test.py
```

A separate `wifi-inject-test` build combined with `sdkconfig.wpa2-only` also passed simulated DNS and HTTP proxy traffic in TCP and WS modes. That test used a normal upstream passphrase and host-supplied time; the raw-key test above separately verified association and DHCP.

To check the PMK comparison without printing the key, build the `wifi-inject-test` profile shown below, then run `WIFI_TEST_BUILD=build-wifi-inject AP_TEST_HEX_PSK=1 AP_TEST_INSPECT_ONLY=1 ESP_EMU=/path/to/esp-emu python tests/espemu_wifi_config_bounds_test.py`. The PMK inspection uses a private ESP-IDF symbol and is compiled only into this test profile.

The Wi-Fi simulator and QEMU synthetic-netif tests exercise different aspects; neither is physical RF or a hardware endurance test. A separate public-network test uses the **production build** and the emulator's associated SoftAP station without compiling the packet-injection bridge. The host opens TCP via `hostfwd` to `192.168.4.1:53`; the firmware transparently redirects that TCP DNS stream through VMess to `223.5.5.5`. It checks real DNS response contents, TCP and WS transports, public SNTP, the client DHCP address, active session cleanup and heap recovery. With `AP_CLIENT_TEST_HTTP=1`, the same production-firmware/AP-station path sends a 5,079-byte HTTP request through the TCP/53 tunnel; Xray redirects that tunnel to a local HTTP fixture, which checks the request and returns a 4,156-byte response checked in full. Both TCP and WS passed with the active connection count returning to zero. This payload test uses port 53 and a server-side redirect; it does not validate transparent interception of an arbitrary external HTTP destination over the emulator station. In an explicit capability probe on esp-emu 1.2.0, a hostfwd rule specifying guest address `8.8.8.8:80` returned the firmware AP management response instead, so it cannot be used as evidence of an external TCP destination. `tests/espemu_hostfwd_capability_test.py` records this behavior; it is a version-specific probe, not a required firmware test. `hostfwd` reaches the gateway's port, so this test does not demonstrate ordinary downstream UDP DNS or arbitrary external HTTP without IP injection. Espressif documents this hostfwd-to-SoftAP behavior in its [networking guide](https://github.com/espressif/esp-emulator/blob/main/docs/guides/NETWORKING.md). Run it after building production firmware:

```sh
ESP_EMU=/path/to/esp-emu XRAY=/path/to/xray python tests/espemu_ap_client_dns_test.py
```

This test exposed an important RX-buffer difference: Wi-Fi receives externally backed pbufs for which ordinary `pbuf_add_header` cannot restore a removed header. The redirect now uses `pbuf_add_header_force` only to restore the exact header it just removed. An optional QEMU profile sends TCP and UDP DNS through externally backed `PBUF_REF` buffers, including fragmentation and failure checks:

```sh
SDKCONFIG_DEFAULTS='sdkconfig.defaults;sdkconfig.relay-test;sdkconfig.relay-ref-test' idf.py -B build-relay-ref-test -D SDKCONFIG=sdkconfig.relay-ref-test.generated set-target esp32s3 build
PROXY_TEST_BUILD=build-relay-ref-test PROXY_TEST_REQUIRE_REF=1 XRAY=/path/to/xray QEMU_ESP32=/path/to/qemu-system-xtensa python tests/qemu_transparent_relay_test.py
PROXY_TEST_BUILD=build-relay-ref-test PROXY_TEST_REQUIRE_REF=1 XRAY=/path/to/xray QEMU_ESP32=/path/to/qemu-system-xtensa python tests/qemu_dns_relay_test.py
```

Set `PROXY_SUITE_REF=1` to include that profile in the full QEMU suite, or `PROXY_SUITE_PUBLIC=1` to include the real AP-client test in the Wi-Fi suite. Both public-network tests require network access and use the host's Xray server.


An additional **test-only** Wi-Fi profile injects packets for synthetic clients `192.168.4.3` and `192.168.4.4` at the actual simulated SoftAP lwIP input, captures their IP responses, and uses the simulated Wi-Fi STA for the VMess connection. It preserves the emulator's ordinary AP client at `192.168.4.2` for management. By default the host test bridge supplies time independently of SNTP. `tests/espemu_wifi_proxy_test.py` provisions the device over the simulated AP and checks DNS-over-TCP while a separate 5,000-byte HTTP request remains open, then verifies the 4,096-byte HTTP response, through a real host Xray server in both TCP and WS modes. Xray is checked for both original destinations. `tests/espemu_wifi_multi_client_test.py` concurrently drives both injected clients using the same source port and destination, verifies distinct responses in TCP and WS modes, waits for the test bridge to finish, and checks heap recovery. This covers more of the Wi-Fi integration than the QEMU synthetic netif but deliberately injects at IP level and does not establish radio or physical-device behavior. Do not flash the test profile onto a real device.

An optional `tests/espemu_wifi_public_network_test.py` sends a real `example.com` DNS query through the configured public resolver over VMess, then connects to the returned IPv4 address through the same tunnel and validates the complete HTTP response. Both TCP and WS passed using a host Xray with no destination redirect. The same test first sends a downstream NTP request directly to `time.cloudflare.com:123` through NAPT, validates the reply and timestamp, and checks that no VMess connection was opened for it. The downstream NTP destination is resolved on the host. The test has two clock modes: the default synchronizes firmware against a local SNTP fixture; the public-SNTP profile instead waits for a production SNTP callback and rejects host-supplied bridge time. Both modes passed in TCP and WS. They use injected AP-side IP packets and the simulated Wi-Fi STA, not physical RF. The test requires outbound Internet access. For the public-SNTP profile:

```sh
SDKCONFIG_DEFAULTS='sdkconfig.defaults;sdkconfig.wifi-inject-test;sdkconfig.wifi-public-sntp-test' idf.py -B build-wifi-public-sntp -D SDKCONFIG=sdkconfig.wifi-public-sntp.generated set-target esp32s3 build
WIFI_TEST_PUBLIC_SNTP=1 WIFI_TEST_BUILD=build-wifi-public-sntp ESP_EMU=/path/to/esp-emu XRAY=/path/to/xray python tests/espemu_wifi_public_network_test.py
```

The default test instead uses the local-SNTP injection profile described below. To test failover deterministically, the test-only profile sends SNTP to two unresponsive TEST-NET addresses and then to the local fixture; packet tracing verifies the order before the public proxy tests run:

```sh
SDKCONFIG_DEFAULTS='sdkconfig.defaults;sdkconfig.wifi-inject-test;sdkconfig.wifi-sntp-test;sdkconfig.wifi-dns-trace-test;sdkconfig.wifi-sntp-failover-test' idf.py -B build-wifi-sntp-failover -D SDKCONFIG=sdkconfig.wifi-sntp-failover.generated set-target esp32s3 build
WIFI_TEST_SNTP_FAILOVER=1 WIFI_TEST_BUILD=build-wifi-sntp-failover ESP_EMU=/path/to/esp-emu XRAY=/path/to/xray python tests/espemu_wifi_public_network_test.py
```

This validates fallback across three controlled addresses, not the availability of every production server. A separate test uses the production firmware in independent rootless `pasta` network namespaces with a private DNS fixture that returns NXDOMAIN for both production SNTP hostnames. With public UDP/123 still available, the firmware synchronizes time and the emulator's associated SoftAP client completes public TCP DNS over both VMess transports. The fixture records both failed hostname lookups, and an isolated `pasta` packet capture confirms a matching NTP request and response to the configured numeric third server `162.159.200.1:123`. The capture is checked locally and discarded after the test; the report retains only the verification result. `pasta`, `unshare`, `mount`, rootless namespace support and outbound Internet are required. The private resolver mount does not modify the host's resolver:

```sh
ESP_EMU=/path/to/esp-emu XRAY=/path/to/xray python tests/espemu_sntp_dns_outage_test.py
```

Set `PROXY_SUITE_DNS_OUTAGE=1` to add this separate Internet-dependent test to the Wi-Fi suite. A prior mount-only attempt was inconclusive because the host redirected DNS; the test uses separate network namespaces and disables `pasta` automatic port forwarding to isolate its DNS fixture.


To verify the same proxy sequence after actual lwIP SNTP synchronization, combine the injection and local-SNTP profiles. In this mode the bridge sends a zero time value, which the firmware ignores; the test requires the SNTP callback and an accurate system clock before opening VMess connections. The time fixture remains on the host and the AP client packets are injected at IP level.

```sh
SDKCONFIG_DEFAULTS='sdkconfig.defaults;sdkconfig.wifi-inject-test;sdkconfig.wifi-sntp-test' idf.py -B build-wifi-sntp-proxy -D SDKCONFIG=sdkconfig.wifi-sntp-proxy.generated set-target esp32s3 build
WIFI_TEST_BUILD=build-wifi-sntp-proxy WIFI_TEST_LOCAL_SNTP=1 ESP_EMU=/path/to/esp-emu XRAY=/path/to/xray python tests/espemu_wifi_proxy_test.py
```

Setting `WIFI_TEST_NTP_DIRECT=1` adds two NTP UDP/123 round trips from the injected AP client to a host fixture via the simulated Wi-Fi STA and NAPT before any VMess session is opened. The second request is split into IPv4 fragments and injected last fragment first. Both verify the original client port, destination address and complete response payload. Before the valid requests, the same test injects a marked NTP packet with an off-subnet source; the fixture fails if it sees that payload. This passed for TCP and WS proxy modes; a separately built control without the source guard delivered the marked packet to the fixture. IPv4 permits the emulator's zero UDP checksum; nonzero checksums are verified. Binding UDP port 123 requires suitable permission. On Linux with user namespaces enabled, it can be tested without changing the host network using an isolated namespace:

```sh
unshare --user --map-root-user --net bash -c 'ip link set lo up; WIFI_TEST_NTP_DIRECT=1 WIFI_TEST_LAN_DIRECT=1 WIFI_TEST_BUILD=build-wifi-sntp-proxy WIFI_TEST_LOCAL_SNTP=1 ESP_EMU=/path/to/esp-emu XRAY=/path/to/xray python tests/espemu_wifi_proxy_test.py'
```

`WIFI_TEST_LAN_DIRECT=1` adds a complete TCP exchange to the simulated upstream LAN gateway before VMess starts, checking the TCP checksum and request/response integrity. It also sends a DNS query addressed to that same upstream IP and requires it to reach the public resolver through VMess; this checks the DNS exception to LAN bypass while an HTTP proxy connection is open.

After the subnet-conflict and NAPT status changes, the combined local-SNTP, direct-NTP, LAN bypass, DNS and HTTP test passed in both modes without PSRAM. Minimum free heap was 126,088 bytes for TCP and 119,912 bytes for WS. The local time server and packet injection remain test fixtures; they do not demonstrate public SNTP reachability or physical RF.

```sh
SDKCONFIG_DEFAULTS='sdkconfig.defaults;sdkconfig.wifi-inject-test' idf.py -B build-wifi-inject -D SDKCONFIG=sdkconfig.wifi-inject.generated set-target esp32s3 build
ESP_EMU=/path/to/esp-emu XRAY=/path/to/xray python tests/espemu_wifi_proxy_test.py
PROXY_TEST_RECOVERY=1 ESP_EMU=/path/to/esp-emu XRAY=/path/to/xray python tests/espemu_wifi_proxy_test.py
PROXY_TEST_WIFI_RECONNECT=1 ESP_EMU=/path/to/esp-emu XRAY=/path/to/xray python tests/espemu_wifi_proxy_test.py
ESP_EMU=/path/to/esp-emu XRAY=/path/to/xray python tests/espemu_wifi_stress_test.py
ESP_EMU=/path/to/esp-emu python tests/espemu_wifi_reconnect_test.py
ESP_EMU=/path/to/esp-emu XRAY=/path/to/xray python tests/espemu_wifi_active_disconnect_test.py
```

In one concurrent DNS and HTTP run the TCP and WS profiles reported minimum free heaps of 152,124 and 148,876 bytes, respectively. These measurements include the test bridge and emulator-specific state.

The optional recovery run begins with both VMess ports verified closed, opens a downstream connection and confirms it terminates, checks that free heap remains within 16 KiB of the earlier sample, then starts Xray and verifies subsequent concurrent DNS and HTTP traffic. When SNTP state is available it also checks the status transition from `last connection failed` to `connected`. This verifies node recovery, not an upstream Wi-Fi disconnection and reconnection.

The separate reconnect test uses an endpoint compiled only into the Wi-Fi injection profile to call `esp_wifi_disconnect()`. The ordinary Wi-Fi event handler reconnects the STA; the test verifies a new connection event, restored IP and NAPT state, retained configuration, and management responses during the cycle. With `PROXY_TEST_WIFI_RECONNECT=1`, the proxy test triggers the same reconnect first and then verifies concurrent DNS and HTTP payloads over both VMess transports. `tests/espemu_wifi_active_disconnect_test.py` additionally disconnects the STA while three relay sessions are active, checks that `active_connections` returns from three to zero and heap recovers, and then verifies a new HTTP connection after reconnect for TCP and WS. It does not claim that an already-open connection survives the disconnect. The test endpoints and injection bridge are absent from the default production build.

With the 1,024-entry flow table and no PSRAM, the active-disconnect test passed in both modes. Free heap before active connections and after reconnect was 208,044/206,492 bytes for TCP and 208,060/206,488 bytes for WS. The injected packet bridge can receive retransmissions from the old flows after it restarts, so the new-connection test filters unrelated TCP ports while still checking the selected flow's packet checksums and payload. These measurements cover a simulated disconnect, not physical radio behavior. In the extended test, the disconnect occurs with all three relay slots and both DNS workers occupied. After reconnect, both new DNS requests must reach their target before either receives a reply, demonstrating that both workers can run again. TCP/WS runs measured baseline free heap 207,820/207,828 bytes, active free heap 48,508/50,624, and recovered free heap 205,900/205,928.

The Wi-Fi stress test reuses the synthetic client to perform four rounds of three simultaneous relays, verifies rejection of a fourth and cleanup after a reset, and checks heap recovery. With `PROXY_STRESS_ROUNDS=100 WIFI_STRESS_DNS=1`, both transports passed 100 rounds with three held HTTP relays plus two DNS queries per round, followed by heap recovery. TCP/WS each forwarded 301 HTTP sessions and 200 DNS sessions; free heap before/after was 207,856/205,056 and 207,828/205,692 bytes, and the minimum was 47,648 and 46,048 bytes. This no-PSRAM run samples minimum and endpoints rather than a continuous heap trend. In one run it forwarded 13 connections in each mode; minimum free heap reached 103,592 bytes for TCP and 101,584 bytes for WS, and the status samples after the run recovered to within 16 KiB of their baseline. This limited test does not prove indefinite operation. The VMess receiver authenticates each AES-GCM chunk in its input buffer before exposing plaintext, avoiding a second 16 KiB buffer per session; the ESP-IDF hardware AES implementation still needs verification on physical silicon.

## Half-close tests

`tests/qemu_halfclose_test.py` makes the destination close its response direction first, then sends more data from the downstream after a configurable delay. The relay waits for its upload task using the session's activity-based idle limit, rather than a fixed 30-second wait. Its temporary Xray policy raises the server's one-way idle timeouts.

`tests/qemu_vmess_halfclose_mock_test.py` uses a small independent host-side VMess AEAD/AES-GCM fixture for TCP and WS. It authenticates the firmware's request and empty end chunk, calls `shutdown(SHUT_WR)` on a host target, and verifies a target that waits for EOF before responding. This proves that the firmware sends the VMess request-end marker and that a cooperating server can propagate it; it does not change the documented Xray freedom outbound behavior.

The WebSocket case also sends a ping after the request-end chunk and requires a masked pong before returning the response. `tests/qemu_vmess_auth_failure_test.py` sends four independently generated response headers with altered authentication tags while each downstream upload remains open. It checks that no unauthenticated response reaches the downstream, the relays terminate, a subsequent valid session succeeds, and free heap returns within 8 KiB of the test baseline. Both TCP and WebSocket modes are exercised. A separate `PROXY_TEST_LATE_FRAME_FAILURE=1` case sends one valid authenticated response chunk followed by a forged chunk; it checks that only the valid bytes reach the client, the proxy state changes to failure, and a subsequent valid relay restores success. A downstream-reset case also checks that a known client abort is not recorded as a node failure. Set `PROXY_TEST_FAILURE_COUNT=32` to repeat the failure-and-cleanup cycle; a QEMU run passed 32 forged response tags in each transport and 32 invalid WS frames (`PROXY_TEST_WS_FRAME_FAILURE=1`), followed each time by a successful relay. Free heap before/after was 267,200/263,552 bytes (TCP tags), 267,200/263,748 (WS tags), and 267,224/263,548 (WS frames). The 8 KiB recovery threshold is a finite-test check, not proof that all failure paths are leak-free.

With `PROXY_TEST_WS_FRAME_FAILURE=1`, the same QEMU fixture instead sends four invalid WS frames while each downstream upload remains open. It checks the masked Close statuses 1002, 1007, 1009 and 1003, verifies each downstream connection is released without response data, and then requires a valid VMess relay and heap recovery. The default QEMU suite includes this recovery case.

`tests/qemu_server_halfclose_test.py` runs the same EOF-dependent target against a real sing-box server. Set `SING_BOX=/path/to/sing-box` to run its TCP case; if `SING_BOX` is set, the full QEMU suite includes it. `PROXY_EOF_SERVER=xray` or `PROXY_TEST_MODES=W` can be used to reproduce the server/transport limitations above; those exploratory cases time out and fail rather than being treated as passing tests. The server configuration limits sing-box's direct route to the test destination and redirects it to a loopback target.

For sing-box 1.14.4 (revision `c005f353`), the bundled sing-vmess revision `a0c58542` [decrypts an authenticated empty chunk to zero bytes without returning EOF](https://github.com/SagerNet/sing-vmess/blob/a0c58542bd9d99b00ea0c3cfacce6f03cf8a4017/chunk_aead.go#L38-L50), while its [chunk reader treats a zero wire length as EOF](https://github.com/SagerNet/sing-vmess/blob/a0c58542bd9d99b00ea0c3cfacce6f03cf8a4017/chunk_length_stream.go#L51-L61). A diagnostic-only host shim adds such a zero length after the firmware's authenticated end chunk; the EOF-dependent WS target then responds, whereas the unmodified WS path times out. This probe is deliberately **not standard AES-GCM VMess**, so it is not present in firmware and must not be used for real traffic. To reproduce only the diagnostic, set `PROXY_EOF_SERVER=sing-box PROXY_TEST_MODES=W PROXY_TEST_SINGBOX_TRAILER=1` for `tests/qemu_server_halfclose_test.py`. The standard TCP sing-box test and the cooperating WS server's ping/pong test still pass without the shim. The diagnostic supports the parser hypothesis but does not fix the server or establish behavior for other versions.

For a server under your control, `tests/server_patches/sing-vmess-authenticated-eof.patch` is an experimental server-side fix against sing-vmess `a0c58542bd9d99b00ea0c3cfacce6f03cf8a4017`. It authenticates the end chunk first, then returns persistent EOF for both reader APIs; the supplied Go regression test also checks that a forged end tag is rejected. A locally built sing-box `c005f35300ce76427dc285481ec5695f5b179cd2` with this patch passed the EOF-dependent target over both TCP and WS using the unmodified firmware and no diagnostic shim. This is not an upstream release or a security audit; an existing unpatched server retains the documented limitation. To reproduce with Go 1.26.10:

```sh
PROJECT="$PWD"
git clone https://github.com/SagerNet/sing-vmess.git /tmp/proxy-sing-vmess
git -C /tmp/proxy-sing-vmess checkout a0c58542bd9d99b00ea0c3cfacce6f03cf8a4017
git -C /tmp/proxy-sing-vmess apply "$PROJECT/tests/server_patches/sing-vmess-authenticated-eof.patch"
cp "$PROJECT/tests/server_patches/aead_eof_regression_test.go" /tmp/proxy-sing-vmess/
(cd /tmp/proxy-sing-vmess && go test -run '^TestAuthenticatedEOF$' ./...)
git clone https://github.com/SagerNet/sing-box.git /tmp/proxy-sing-box
git -C /tmp/proxy-sing-box checkout c005f35300ce76427dc285481ec5695f5b179cd2
(cd /tmp/proxy-sing-box && go mod edit -replace=github.com/sagernet/sing-vmess=/tmp/proxy-sing-vmess && go build -o /tmp/proxy-sing-box-fixed ./cmd/sing-box)
SING_BOX=/tmp/proxy-sing-box-fixed PROXY_TEST_MODES=TW python tests/qemu_server_halfclose_test.py
```

The full QEMU suite can also check both experimental builds without replacing its normal Xray server: set `XRAY_EOF_FIXED=/path/to/proxy-xray-fixed` and `SING_BOX_EOF_FIXED=/path/to/proxy-sing-box-fixed` before running `python tests/run_qemu_suite.py`. Each supplied binary is tested in TCP and WebSocket mode against the EOF-dependent target. The variables identify locally built experimental servers; their presence does not patch a deployed node. The Wi-Fi suite also accepts `XRAY_EOF_FIXED=/path/to/patched-xray`; this adds a TCP and WS test where the injected downstream client half-closes after a 5,000-byte request, the target waits for actual EOF before sending its 4,096-byte response, and a DNS request completes concurrently. This uses simulated Wi-Fi and IP injection, not physical RF. For that case alone, after building the local-SNTP injection profile, run:

```sh
PROXY_TEST_TARGET_EOF=1 WIFI_TEST_BUILD=build-wifi-sntp-proxy WIFI_TEST_LOCAL_SNTP=1 ESP_EMU=/path/to/esp-emu XRAY=/path/to/patched-xray python tests/espemu_wifi_proxy_test.py
```


For V2Ray 5.56.0 revision `ec5ce8ba78e8a70167b5b1f003287f1340ecc19a`, `tests/server_patches/v2ray-freedom-tcp-halfclose.patch` similarly half-closes only a direct TCP socket after a successful request copy, unwrapping its standard statistics wrapper. The local experimental build passed the EOF-dependent target over TCP and WS with outbound statistics both disabled and enabled, plus ordinary HTTP, DNS and opposite-direction half-close tests. Other wrapped target connections are not covered. This is not an upstream release or a security audit; existing unpatched servers retain the limitation. To reproduce with Go 1.27.3:

```sh
git clone https://github.com/v2fly/v2ray-core.git /tmp/proxy-v2ray
git -C /tmp/proxy-v2ray checkout ec5ce8ba78e8a70167b5b1f003287f1340ecc19a
git -C /tmp/proxy-v2ray apply "$PWD/tests/server_patches/v2ray-freedom-tcp-halfclose.patch"
(cd /tmp/proxy-v2ray && go build -o /tmp/proxy-v2ray-fixed ./main)
V2RAY_EOF_FIXED=/tmp/proxy-v2ray-fixed python tests/run_qemu_suite.py
```

An experimental server-side patch for the tested Xray 26.11.9 revision `676eaf66f8f05d4d558ee7a74b4736623d3feeb9` is also available as `tests/server_patches/xray-freedom-tcp-halfclose.patch`. Once request copying ends normally, it half-closes the target write side only when the direct connection is a TCP socket (including the standard statistics wrapper). The patched server passed the EOF-dependent target over TCP and WS, plus normal HTTP, DNS and the opposite half-close direction. TLS or other wrapped target transports are not covered; this patch is not an upstream release or a security audit. Unpatched Xray retains the limitation above. To build the tested revision with Go 1.27.3:

```sh
PROJECT="$PWD"
git clone https://github.com/XTLS/Xray-core.git /tmp/proxy-xray
git -C /tmp/proxy-xray checkout 676eaf66f8f05d4d558ee7a74b4736623d3feeb9
git -C /tmp/proxy-xray apply "$PROJECT/tests/server_patches/xray-freedom-tcp-halfclose.patch"
(cd /tmp/proxy-xray && go build -o /tmp/proxy-xray-fixed ./main)
XRAY=/tmp/proxy-xray-fixed PROXY_EOF_SERVER=xray PROXY_TEST_MODES=TW python tests/qemu_server_halfclose_test.py
```

```sh
XRAY=/path/to/xray QEMU_ESP32=/path/to/qemu-system-xtensa python tests/qemu_halfclose_test.py
PROXY_TEST_HALFCLOSE_DELAY=35 XRAY=/path/to/xray QEMU_ESP32=/path/to/qemu-system-xtensa python tests/qemu_halfclose_test.py
QEMU_ESP32=/path/to/qemu-system-xtensa python tests/qemu_vmess_halfclose_mock_test.py
```

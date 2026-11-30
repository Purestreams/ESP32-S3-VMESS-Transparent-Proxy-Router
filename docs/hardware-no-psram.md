# Physical ESP32-S3 without PSRAM: build, flash and acceptance

This image has not run on physical hardware yet. All results below come from
esp-emu with simulated Wi-Fi; RF, real Wi-Fi driver buffering and board power
are not covered.

## Build

```bash
. $IDF_PATH/export.sh            # ESP-IDF v5.4.2 (lwIP patches are SHA-pinned to it)
scripts/build-profile.sh hardware-no-psram
```

Layers: `configs/sdkconfig.defaults`, `configs/sdkconfig.defaults.experimental`,
`configs/sdkconfig.hardware-no-psram`. The build runs
`tests/check_hardware_no_psram_build.py`, which fails unless:

| Item | Value / source |
| --- | --- |
| PSRAM | `CONFIG_SPIRAM` unset; no `esp_psram_*` symbol linked |
| Shared worker | `CONFIG_PROXY_EXPERIMENTAL_SHARED_WORKER=y` |
| TCP sessions | `CONFIG_PROXY_MAX_RELAY_CONNECTIONS=12` |
| TCP MSS / send buffer / receive window | `CONFIG_LWIP_TCP_MSS=1440`, `CONFIG_LWIP_TCP_SND_BUF_DEFAULT=5760`, `CONFIG_LWIP_TCP_WND_DEFAULT=2880` |
| AEAD pool budget | `POOL_BUDGET 44068` in `main/experimental/shared_vmess_worker.c` |
| Mapping slots | `CONFIG_PROXY_FLOW_CAPACITY=1024` |
| lwIP PCB lifecycle fixes | `patched_lwip/api_msg.c` (LAST_ACK/TIME_WAIT half-close) and `patched_lwip/tcp.c` (TIME_WAIT reclaim notifies netconn), both compiled instead of stock |
| SO_LINGER 0 abort | `CONFIG_PROXY_SHARED_ABORTIVE_CLOSE_TEST=y`, as in the simulated no-PSRAM build; worker aborts send RST |
| PCB tracer, simulated Wi-Fi, fault injection, self-tests | all `PROXY_TEST_*`, `*_SELFTEST`, `*_TRACE`, `*_TEST` (except abortive close) unset; no `__wrap_memp_*`, `wifi_inject_*` symbols |
| Dynamic pressure policy / budget admission | `CONFIG_PROXY_SHARED_MEMORY_PRESSURE_TEST`, `CONFIG_PROXY_SHARED_BUDGET_ADMISSION_TEST` unset |
| Assertions, watchdogs | `CONFIG_COMPILER_OPTIMIZATION_ASSERTIONS_ENABLE`, `CONFIG_LWIP_CHECK_THREAD_SAFETY`, task and interrupt WDT, stack canary |

Compared with the simulated `simulation-nopsram` image, the only configuration
differences are the emulator hooks (Wi-Fi injection, PCB diagnostics, local
SNTP fixture and its 60 s update interval). `.dram0.bss` is 42008 bytes
(simulation 42104). Flash size is configured as 4 MB, which also runs on
larger flash.

## Flash

```bash
idf.py -B build-profiles/hardware-no-psram \
  -D SDKCONFIG=$PWD/build-profiles/sdkconfig.hardware-no-psram \
  -p /dev/ttyACM0 flash monitor | tee hardware-no-psram-serial.log
```

To flash the archived image instead (SHA-256 in
`docs/simulation-rc/final-rc/SHA256SUMS`; app ELF `85d72d8b…`):

```bash
cd docs/simulation-rc/final-rc/hardware-no-psram
python -m esptool --chip esp32s3 -p /dev/ttyACM0 -b 460800 \
  --before default_reset --after hard_reset write_flash @flash_args
```

Keep the complete serial log for every acceptance run. Configure the node
through the SoftAP web page as usual; provisioning restarts the device once.

## Acceptance on the board

Read `/api/status` from the AP side before, during (all slots held) and after
each load. The serial log is the source for resets and panics: count
`rst:` boot lines, `Guru Meditation`, `assert failed`, `abort()`,
`task_wdt` and `CORRUPT HEAP` occurrences.

| Target | Measured by | Simulated no-PSRAM result |
| --- | --- | --- |
| 12 concurrent connections all work | client side; `peak_connections`=12, `capacity_rejections` only for the 13th | 20 rounds × 12 pass, 13th rejected each round |
| 4 slow + 8 fast recover fully | client side; all sessions finish after slow windows reopen | pass, `final_active`=0 |
| Minimum internal free heap ≥ 32 KiB | `internal_heap_minimum` | 68,280 B (4+8), 80,592 B (12 concurrent) |
| Largest free block covers largest allocation plus margin | `internal_heap_largest` during load; largest frame-pool allocation is 16,402 B + overhead | ≥ 40,960 B while 12 held |
| DMA memory for Wi-Fi | without PSRAM, internal heap is the DMA-capable pool; watch for `wifi` or `esp_wifi` allocation errors on serial | not representative: simulated Wi-Fi does not use the driver's DMA buffers |
| 0 allocation failures under normal load | `allocation_failed_attempts`, `memory_rejections` | 0 |
| 0 heap asserts, 0 watchdog/panic, 0 unexpected reboots | serial log; `uptime_seconds` must never decrease after provisioning | 0 |
| DNS and Web management stay available at full load | DNS lookups and the management page while 12 sessions are held | pass |
| PSRAM use 0 B | `/api/device` `psram_bytes`=0 | 0 |

If the board runs short of memory with 12 connections, measure Wi-Fi driver
buffers (`CONFIG_ESP_WIFI_*_BUFFER_NUM`), lwIP send buffers, relay objects and
the frame pool before considering PSRAM. PSRAM is an optional performance
improvement, not a requirement of this build.

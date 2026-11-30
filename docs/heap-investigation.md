# MQTT/TLS close: heap investigation

Status: **root cause proven and fixed in simulation**. The fixed image passed
the 20-round reproduction (75/75) and a 45-minute 4-session MQTT/TLS run
(`docs/simulation-rc/final-rc/`). The 24/72-hour gates are no longer required.
No physical hardware result exists. The original simulated failure and its limitations are documented in
[mqtt-heap-failure.md](simulation-rc/mqtt-heap-failure.md).

## Root cause (2026-11-27)

The defect is in esp-lwIP `api_msg.c` (`lwip_netconn_do_close_internal`), not
in the application. A receive shutdown is promoted to a full close only in
`FIN_WAIT_1`, `FIN_WAIT_2` and `CLOSING`. In `LAST_ACK` and `TIME_WAIT` our FIN
has also been sent, but lwIP takes the `tcp_shutdown(pcb, 1, 0)` branch. It sets
`TF_RXCLOSED` and leaves `conn->pcb.tcp`, `callback_arg` and `errf` in place.

`netconn_recv` issues that `NETCONN_SHUT_RD` automatically when `recv()`
returns 0. The shared worker sends `shutdown(down, SHUT_WR)` when the VMess
response ends, so a downstream socket can be in `CLOSE_WAIT`. Then:

1. `SHUT_WR` moves the PCB to `LAST_ACK`.
2. `recv()` reads EOF, and the automatic `SHUT_RD` leaves the netconn attached.
3. The final ACK arrives. `tcp_input_delayed_close` skips `errf` because
   `TF_RXCLOSED` is set, and it frees the PCB.
4. `close(down)` makes `do_delconn` call `tcp_close_ext` on the freed PCB,
   which triggers the `tlsf_free` assert, or writes into a TLSF free list.

The `TIME_WAIT` variant leaves the netconn on a PCB that `tcp_slowtmr` (2·MSL)
or `tcp_kill_timewait` frees without notification.

Evidence, all on the unchanged frozen ELF under GDB (`docs/simulation-rc/gdb-frozen/`):

- `rich-b`, `rich-c`, `rich-d`: three assert stops. Each crashing pointer is
  the PCB of a port-15000 downstream socket whose session had `down_eof`,
  `up_shutdown`, `response_eof` and `down_shutdown` set. The block is linked
  into the TLSF free list, and the PCB had passed through `tcp_pcb_remove`.
- `trace-t1/run-08` and `trace-t4/run-08`: the first free of the crashing PCB
  is `tcp_pcb_remove` from `tcp_input_delayed_close`. At that point the state
  is `LAST_ACK`, `arg` is the still-open netconn, `errf=err_tcp`, `flags=0x30`.
- `trace2-*`: all 17 automatic `SHUT_RD` calls in `LAST_ACK`/`TIME_WAIT`
  reached `tcp_shutdown(rx=1)` with the netconn still attached.

## Fix

`cmake/lwip_patches.cmake` is now included for every profile, including
production. It copies the SHA-256-pinned IDF `api_msg.c` into the build
directory and adds `LAST_ACK` and `TIME_WAIT` to the `shut_rx` full-close
states. The build fails if the pinned source or the expected text changes.
The test-only `SO_LINGER 0` change is still applied only with
`CONFIG_PROXY_SHARED_ABORTIVE_CLOSE_TEST`. TCP window, MSS, relay count and
asserts are unchanged.

The PCB allocation tracer (`--wrap=memp_malloc/memp_free`, about 28 KiB of
`.bss`) is now behind `CONFIG_PROXY_TCP_PCB_FREE_TRACE`, default off. With it
compiled in, the current tree reset or timed out host connections in most
20-round runs, with or without the lwIP fix
(`fixed-lastack-timewait/tracer-build-ab/`). The tracer-free
`simulation-nopsram` `.dram0.bss` is 42104 bytes, the same as the frozen
image. Why the tracer causes those resets is not established.

Verification (`docs/simulation-rc/fixed-lastack-timewait/`, same tree and
sdkconfig, differing only in the lwIP change, 4 clients × 20 rounds, no GDB):

| Build | ELF SHA-256 | Runs | Pass | Heap failures |
| --- | --- | --- | --- | --- |
| `fixed/` | `4b0fdb79…` | 75 | 75 | 0 |
| `nofix/` | `692e413e…` | 16 | 12 | 3 `tlsf_free` asserts, 1 `StoreProhibited` in `tlsf_malloc` |

GDB on the fixed ELF (`fixed/trace2-*`): all 24 automatic `SHUT_RD` calls in
`LAST_ACK`/`TIME_WAIT` went straight to `tcp_close_ext` with `arg=(nil)`, and
none left the netconn attached. GDB-attached runs fail the host test's timing
on both ELFs (`/api/status` timeouts), so they serve only as traces.

## TIME_WAIT reclamation with unread EOF (2026-11-27)

A netconn also stays attached to a `TIME_WAIT` PCB when the application shut
down TX, the peer closed, and EOF has not been read. `tcp_abandon` (reached
from `tcp_kill_timewait` when `tcp_alloc` hits the 64-PCB cap) and the
`tcp_slowtmr` 2·MSL sweep freed that PCB without calling `errf`.

`tests/espemu_timewait_unread_test.py` (profile `simulation-timewait-test`,
`main/timewait_selftest.c`) does this over loopback and inspects
`conn->pcb.tcp` from the tcpip thread. Before the fix, both paths left it
dangling (`docs/simulation-rc/timewait-unread/before-fix/`). After 63 churned
connections, the next scenario's PCB was allocated at the same address, so a
stale socket could have closed someone else's connection.

`cmake/lwip_patches.cmake` now also patches the pinned `core/tcp.c` (SHA-256
`add73171…`). Both TIME_WAIT frees save `errf`/`callback_arg` and call
`TCP_EVENT_ERR(..., ERR_CLSD)` after freeing, like every other PCB free. In
`after-fix/`, both scenarios detach the netconn. The first `recv()` returns 0
as in an unreclaimed control socket, and `close()` and
`heap_caps_check_integrity_all()` succeed. A second read after EOF returns -1
in both cases, with `ECONNRESET` instead of the control's `ENOTCONN`.

## Backtrace attribution (2026-11-27)

The failing log prints app ELF SHA-256 prefix `dc4dd7e54` and compile time
`Nov 26 2026 16:46:47`. That exact image was not kept. The preserved
no-PSRAM ELF from the same timestamp
(`docs/simulation-rc/mqtt-nopsram-30min-repro/firmware.elf`, app SHA-256
prefix `c79e9baa`) is therefore not byte-identical. Every backtrace PC still
lands in the same function, and two of them land in the first instructions:

| PC | Function |
| --- | --- |
| `0x40381ca9` | `tlsf_free` (`tlsf.c:630`, block already free) |
| `0x40381b65` | `multi_heap_free_impl` |
| `0x40376451` | `heap_caps_free` |
| `0x40383f69` | `free` |
| `0x42020d20` | `mem_free` |
| `0x42020e22` | `memp_free` |
| `0x42023f09` | `tcp_close_shutdown` |
| `0x4202400a` | `tcp_close_ext` |
| `0x42032ebc` | `lwip_netconn_do_close_internal` |
| `0x420335ca` | `lwip_netconn_do_delconn` |
| `0x42020839` | `tcpip_thread_handle_msg` |

`memp_free` in this image frees through libc `free`. The `movi a10, 2` site
inside `tcp_close_shutdown` is `MEMP_TCP_PCB` (RAW and UDP pools occupy 0
and 1). The fault is a second free of a TCP PCB while the tcpip thread is
closing a socket. It is not an application `malloc` block and not the frame
pool. The FIN path does not free the PCB here; the immediate free is the
branch taken when `refused_data` is set or `rcv_wnd` is not 2880, after
`tcp_rst` and `tcp_pcb_purge`. The saved program counter is inside that
function, not on a `call8` to `memp_free`, so the instruction is not a
substitute for a matching ELF.

The last PCB snapshot before the original assert still showed nine established
PCBs, `rcv_wnd=2880`, and empty send queues. The double free happened in the
close that followed, not during the idle snapshots.

## Exact short reproduction (2026-11-27)

`docs/simulation-rc/mqtt-close-rounds-20/` is a real failure of the preserved
no-PSRAM image (`ELF file SHA256: 00c79e9ba`, the same file as
`mqtt-nopsram-30min-repro/firmware.elf`). Four clients, 20 connect/ping/close
rounds, crashed at firmware time about 15.1 s:

```
assert failed: tlsf_free tlsf.c:630 (!block_is_free(block) && "block already marked as free")
Backtrace: 0x40375ca5 0x4037c2e1 0x40383f11 0x40381ca9 0x40381b65 0x40376451 0x40383f69
           0x42020d54 0x42020e56 0x42023f3d 0x4202403e 0x42032ef0 0x420335fe 0x4202086d
```

Disassembly of that ELF puts `0x42023f3d` on the `call8 memp_free` after
`tcp_rst`, `tcp_pcb_purge`, and `TCP_RMV_ACTIVE` in `tcp_close_shutdown`.
`0x42032ef0` is `tcp_close_ext(pcb, 1)` from the linger `< 1` arm of
`lwip_netconn_do_close_internal`, which is the normal linger `-1` close, not
the test-only `SO_LINGER 0` abort. The freed pool is `MEMP_TCP_PCB`.

The snapshot 20 ms earlier had an established port-15000 PCB with one unacked
segment and `rcv_wnd=2880`, plus earlier port-80 PCBs at `rcv_wnd=2648`
(2880−232). Either a reduced window or `refused_data` selects this free. A
later 40-round log (`mqtt-close-rounds-trace3`) also showed an upstream PCB
`local_port=53397 remote_port=19001` still ESTABLISHED with `rcv_wnd=428`, so
the immediate-free condition is reachable on the VMess socket as well as HTTP.
That run did not assert: three host MQTT sockets hit their 90 s timeout while
the firmware kept accepting. It is a failed run, not a pass, and it is not the
heap assert.

The same frozen image was repeated eight times
(`docs/simulation-rc/pcb-repro-baseline/`, ELF still
`00c79e9baaaf954008879bd3a957757ef998df13104f7f433be34f4ed3a1340f`). Seven
runs passed. Run 4 asserted again, with the same backtrace PCs, at about 11 s.
That is one reproduction in eight identical runs. A pass is not evidence that
the PCB is safe.

A simulation-only allocator wrap now keeps a fixed live table and a 512-entry
ring of TCP PCB allocation and free records, including generation, caller,
task, netconn pointer, and the TCP state captured before the first free. A
second free is reported only when that address has not been allocated again.
It still calls the real free. Wrapped runs that pass do not clear this bug:
the wrap changes timing, and a full ring is counted as an overwrite. The
31-minute failure and these short failures share the assert site and are not
yet shown to be the same trigger.

No application double-free was found by inspection. (The first free was later
identified; see "Root cause".)

## External stop of the frozen image (2026-11-27)

esp-emu 1.2.0 can serve a GDB stub (`--gdb`). A software breakpoint at
`__assert_func` (`0x40383e28`) stops the frozen image before it reboots.
A hardware watchpoint is listed while the CPU is halted at reset, but the
stub then refuses to insert it (`Could not insert hardware watchpoint`).
Memory watchpoints are not usable on this emulator build.

Seven debugger-attached 20-round runs of the unchanged ELF are in
`docs/simulation-rc/gdb-frozen/attached/`. Six completed the MQTT script.
Run 7 stopped inside `tlsf_free` at `tlsf.c:630` with the block already
marked free. The pointer being freed was `0x3fcab8e0`. GDB showed that same
address as the `tcp_pcb` argument of `tcp_close_shutdown` at `tcp.c:370`
(`rst_on_unacked_data=1`), the `mem` argument of `memp_free` for
`memp_TCP_PCB`, and the `ptr` argument of `tlsf_free`. The caller was
`lwip_netconn_do_close_internal` with `conn=0x3fcab87c`, on `tcpip_thread`.
The netconn still supplied this pointer, so whatever marked the block free
did not clear that netconn reference first. This stop does not show the
earlier free or an earlier store to the block header. The address belongs
to this run only.

## Tracer build is a different program

`.dram0.bss` is 42104 bytes in the frozen ELF and 70296 bytes in the
lifecycle-tracer ELF. The heap start moves up by 28192 bytes. One passing
frozen run had internal free 178232 and largest block 45056. One passing
tracer run had 150028 and 31744. The tracer's eight runs were 2 passes and
6 host-side connection resets or TLS EOFs, with no heap assert and no
`pcb duplicate` line. The frozen eight runs had 1 assert and 0 of those
connection failures. The extra failures are a separate observation. They
are not evidence that the heap assert is fixed, and the table-full counters
were never printed on those runs, so overflow is not established either.

## Ownership audit (source inspection, not proof of safety)

| Resource | Intended owner / cleanup | Open question |
| --- | --- | --- |
| Accepted downstream socket | Listener until successful queue submission; shared worker thereafter | Socket/PCB close path under simultaneous shutdown and peer reset. |
| Upstream VMess socket | Shared session; `close_one()` closes it | Exact order of half-close, peer EOF, and socket deletion. |
| Relay token | Listener allocates; worker completion callback releases mapping, token and admission slot | Whether every exceptional path invokes the callback exactly once. |
| Shared session state | Fixed session array, owned by shared worker | Worker cleanup and hand-off on startup failure. |
| VMess transmit frame | `tx_buffer` owned by shared session and freed after send or cleanup; frame state wipes but does not free it | A stale or mismatched buffer would be a serious fault; no occurrence established. |
| VMess receive frame | Frame pool owns allocation; session borrows it; cancellation returns it | Cleanup wipes via frame state and releases via pool; no duplicate free established by inspection. |
| lwIP PCB/netconn/pbuf | lwIP owns these; worker owns socket descriptors only | Original assertion occurs during an apparent TCP-close path when decoded with an unmatched ELF. Exact allocation and free origin remain unproven. |
| PCB snapshots | Posted to lwIP core; diagnostic counters are static | Snapshot load changes timing; its effect on reproduction needs comparison. |

The diagnostic build changes allocator memory use and scheduling. A passing
diagnostic run cannot alone clear a failure in the baseline build.

## Reproduction and artifact preservation

`scripts/build-profile.sh` archives firmware ELF, MAP, binary, sdkconfig,
sdkconfig.h, bootloader, partition table, source snapshot and SHA-256 manifest
under ignored `test-results/heap-builds/`. MQTT test runs also preserve the
matching ELF, MAP, binary and sdkconfig under their output directory.

The baseline run uses simulated Wi-Fi inside an unshared network namespace,
four MQTT/TLS sessions, 60 s keepalive, 37 pings per session, and 50 s real
time between pings. The separate `simulation-heap-forensics` build adds ESP-IDF
light heap poisoning, periodic `heap_caps_check_integrity_all()`, and bounded
standalone heap tracing activated before concurrent socket close. Trace dumps
include record counts and overflow status. These diagnostics are disabled in
normal and production builds.

Short forensic checks have passed, but the root cause and the two real-time
31-minute outcomes remain unknown. See `test-results/heap-investigation/` for
local raw logs and full build artifacts; that directory is intentionally not
committed to the repository.

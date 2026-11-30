# MQTT/TLS long-session heap assertion

Status: **unresolved release blocker**. The 30-minute test did not pass.

- Four simultaneous TLS-verified MQTT sessions were established in simulated
  Wi-Fi, with MQTT keepalive 60 s and a PINGREQ roughly every 50 s.
- At firmware uptime 1,862,770 ms, near the end of the test, the simulator
  reported `assert failed: tlsf_free ... block already marked as free` and
  rebooted. The host reported connection resets/EOF. See
  [firmware log](mqtt-nopsram-30min/firmware.log) and
  [test log](mqtt-nopsram-30min.log).
- The ROM boot markers show the expected provisioning reboot and a further
  reboot after the assertion. No inference is made about actual hardware.
- Address decoding against the preserved no-PSRAM ELF with the same compile
  timestamp (`Nov 26 2026 16:46:47`, app SHA-256 prefix `c79e9baa`, not the
  crash image's `dc4dd7e54`) places every PC in
  `tlsf_free` → `memp_free` → `tcp_close_shutdown` → `tcp_close_ext` →
  `lwip_netconn_do_close_internal` → `lwip_netconn_do_delconn` on the tcpip
  thread. See [heap-investigation.md](../heap-investigation.md). The images
  are not byte-identical, so this is strong function attribution, not a
  line-exact match. The freed object is a TCP PCB.
- The same preserved ELF (`00c79e9ba`) later failed for real in
  [mqtt-close-rounds-20](mqtt-close-rounds-20/firmware.log): 4 clients, 20
  close rounds, assert at about 15 s. Those PCs are `call8` sites. The free is
  `memp_free(MEMP_TCP_PCB)` on the immediate RST branch of
  `tcp_close_shutdown`, reached from a normal linger `-1` close. See
  [heap-investigation.md](../heap-investigation.md).
- Five short simultaneous-close runs, one 55-second run, and later 20- and
  40-round runs of a simulation-only PCB-free tracer passed without printing
  `pcb duplicate`. A further 40-round tracer run
  ([mqtt-close-rounds-trace3](mqtt-close-rounds-trace3/firmware.log)) did not
  assert either: three host sockets timed out while the firmware kept
  accepting. None of these clear the 15 s or 31 min failures.
- Four sessions sending the same 37 MQTT heartbeats each at a short interval
  also passed ([log](mqtt-37-pings-fast.log)); heartbeat count alone did not
  reproduce the failure.
- A repeat on the current unmodified baseline and another repeat using a
  separate heap-poisoning diagnostic build have been started. Both require
  real elapsed time; their results are not yet known.

Do not start the 24-hour release gate or claim a stable candidate until the
failure is reproduced or otherwise explained, fixed, and the affected tests
and regression matrix are rerun against recorded firmware artifacts.

#!/usr/bin/env python3
"""Ensure the hardware laboratory build contains no simulated fault hooks."""
import re
from pathlib import Path
root=Path(__file__).resolve().parents[1]
config=(root/'build-profiles/hardware-lab/config/sdkconfig.h').read_text()
for name in re.findall(r'^config (PROXY_\w+)',(root/'main/Kconfig.projbuild').read_text(),re.M):
    if name!='PROXY_SHARED_ABORTIVE_CLOSE_TEST' and (name.startswith('PROXY_TEST_') or name.endswith('_SELFTEST') or name.endswith('_TEST')):
        assert not re.search(rf'^#define CONFIG_{name} 1$',config,re.M),name
for name in ('PROXY_QEMU_OPENETH','PROXY_NETWORK_BENCHMARK','PROXY_DIRECT_VMESS_BENCHMARK','PROXY_SHARED_PCB_DIAGNOSTICS'):
    assert not re.search(rf'^#define CONFIG_{name} 1$',config,re.M),name
for name in ('PROXY_EXPERIMENTAL_SHARED_WORKER','PROXY_SHARED_ABORTIVE_CLOSE_TEST'):
    assert re.search(rf'^#define CONFIG_{name} 1$',config,re.M),name
print('PASS: hardware laboratory uses shared worker and pinned abortive close without simulation/fault-injection options; no physical test')

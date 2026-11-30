#!/usr/bin/env python3
"""Check the hardware-no-psram image before it is flashed to a physical board.

Static configuration and ELF checks only; this is not a hardware result.
"""
import os
import re
import subprocess
from pathlib import Path

root=Path(__file__).resolve().parents[1]
build=Path(os.environ.get('PROXY_HARDWARE_BUILD',root/'build-profiles/hardware-no-psram'))
config=(build/'config/sdkconfig.h').read_text()
defined=lambda name:re.search(rf'^#define CONFIG_{name} ',config,re.M) is not None
value=lambda name:(re.search(rf'^#define CONFIG_{name} (\S+)$',config,re.M) or [None,None])[1]

expected={'PROXY_MAX_RELAY_CONNECTIONS':'12','LWIP_TCP_MSS':'1440','LWIP_TCP_SND_BUF_DEFAULT':'5760',
          'LWIP_TCP_WND_DEFAULT':'2880','PROXY_FLOW_CAPACITY':'1024','LWIP_MAX_ACTIVE_TCP':'64'}
for name,want in expected.items():assert value(name)==want,f'{name}={value(name)}, expected {want}'
for name in ('PROXY_EXPERIMENTAL_SHARED_WORKER','PROXY_SHARED_ABORTIVE_CLOSE_TEST','COMPILER_OPTIMIZATION_ASSERTIONS_ENABLE',
             'ESP_TASK_WDT_EN','ESP_TASK_WDT_INIT','ESP_INT_WDT','LWIP_CHECK_THREAD_SAFETY','FREERTOS_CHECK_STACKOVERFLOW_CANARY'):
    assert defined(name),f'{name} must be enabled'
assert not defined('SPIRAM'),'PSRAM must be disabled'
assert not defined('COMPILER_OPTIMIZATION_ASSERTIONS_DISABLE'),'assertions must be enabled'
kconfig=(root/'main/Kconfig.projbuild').read_text()
for name in re.findall(r'^config (PROXY_\w+)',kconfig,re.M):
    if name=='PROXY_SHARED_ABORTIVE_CLOSE_TEST':continue
    if name.startswith('PROXY_TEST_') or name.endswith(('_SELFTEST','_TEST','_TRACE','_BENCHMARK')) or name in (
            'PROXY_QEMU_OPENETH','PROXY_SHARED_PCB_DIAGNOSTICS','PROXY_HEAP_FORENSICS','PROXY_SHARED_BOUNDARY_EOF_COMPAT'):
        assert not defined(name),f'{name} must be disabled on hardware'
for name in ('HEAP_TRACING_STANDALONE','HEAP_POISONING_LIGHT','HEAP_POISONING_COMPREHENSIVE'):
    assert not defined(name),f'{name} changes memory use; not part of this build'

assert value('PROXY_FRAME_POOL_BUDGET')=='44068','AEAD pool budget changed'
assert value('PROXY_FRAME_POOL_LARGE')=='2','large frame slots changed'
assert value('PROXY_SHARED_UP_CHUNK')=='1024','shared worker chunk changed'

patched=build/'patched_lwip'
api=(patched/'api_msg.c').read_text();tcp=(patched/'tcp.c').read_text()
assert '(tpcb->state == LAST_ACK) ||' in api and '(tpcb->state == TIME_WAIT))) {' in api,'api_msg.c half-close fix missing'
assert tcp.count('TCP_EVENT_ERR(TIME_WAIT, tw_errf, tw_arg, ERR_CLSD);')==2,'tcp.c TIME_WAIT notification missing'
ninja=(build/'build.ninja').read_text()
for name in ('api_msg.c','tcp.c'):
    assert f'patched_lwip/{name}' in ninja,f'patched {name} not compiled'
    assert not re.search(rf'lwip/src/(api|core)/{re.escape(name)}\b',ninja),f'stock lwIP {name} still compiled'

elf=build/'esp32_transparent_proxy.elf'
nm=os.environ.get('NM','xtensa-esp32s3-elf-nm')
symbols=set(line.split()[-1] for line in subprocess.run([nm,str(elf)],check=True,capture_output=True,text=True).stdout.splitlines() if line.strip())
for forbidden in ('__wrap_memp_malloc','__wrap_memp_free','wifi_inject_prepare','timewait_selftest_start',
                  'esp_psram_init','esp_psram_get_size','memory_pressure_step'):
    assert forbidden not in symbols,f'{forbidden} linked into hardware image'
for required in ('shared_vmess_worker_start','shared_vmess_abort_fd'):
    assert any(s==required or s.startswith(required) for s in symbols),f'{required} missing'
print('PASS: hardware-no-psram: PSRAM off, shared worker 12x MSS 1440 SND 5760 WND 2880, pool 44068, '
      'mappings 1024, lwIP close fixes compiled, no simulation/injection/tracer/pressure, asserts and watchdogs on; '
      'static check only, no physical test')

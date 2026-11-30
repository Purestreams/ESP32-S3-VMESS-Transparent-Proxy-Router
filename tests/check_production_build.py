#!/usr/bin/env python3
"""Check ESP32-S3 build settings and AES linkage; not a silicon runtime test."""
import os
from pathlib import Path
import re
import subprocess

ROOT=Path(__file__).resolve().parents[1]
build=ROOT/os.environ.get('PROXY_PRODUCTION_BUILD','build')
config=(build/'config/sdkconfig.h').read_text()
required={'CONFIG_IDF_TARGET_ESP32S3':'1','CONFIG_LWIP_IP_FORWARD':'1',
          'CONFIG_LWIP_IPV4_NAPT':'1','CONFIG_LWIP_MAX_SOCKETS':'32','CONFIG_LWIP_SNTP_MAX_SERVERS':'3',
          'CONFIG_LWIP_TCP_SND_BUF_DEFAULT':'16384','CONFIG_LWIP_TCP_WND_DEFAULT':'16384',
          'CONFIG_COMPILER_OPTIMIZATION_PERF':'1','CONFIG_MBEDTLS_HARDWARE_AES':'1',
          'CONFIG_ESP_WIFI_TASK_PINNED_TO_CORE_0':'1','CONFIG_LWIP_TCPIP_TASK_AFFINITY_CPU0':'1'}
for key,value in required.items():
    assert re.search(rf'^#define {key} {value}$',config,re.M),f'{key} is not {value}'
stack=re.search(r'^#define CONFIG_LWIP_TCPIP_TASK_STACK_SIZE (\d+)$',config,re.M)
assert stack and int(stack.group(1))>=4096, 'CONFIG_LWIP_TCPIP_TASK_STACK_SIZE must be at least 4096 bytes'
mailbox=re.search(r'^#define CONFIG_LWIP_TCP_RECVMBOX_SIZE (\d+)$',config,re.M)
assert mailbox and int(mailbox.group(1))>=16, 'CONFIG_LWIP_TCP_RECVMBOX_SIZE must be at least 16'
for forbidden in ('CONFIG_PROXY_HEAP_FORENSICS','CONFIG_HEAP_TRACING_STANDALONE','CONFIG_PROXY_SHARED_ABORTIVE_CLOSE_TEST','CONFIG_PROXY_TEST_EVENT_VMESS','CONFIG_PROXY_TEST_SHARED_RELAY_CORE','CONFIG_PROXY_TEST_WS_PSRAM_HANDSHAKE','CONFIG_FREERTOS_UNICORE','CONFIG_PROXY_QEMU_OPENETH','CONFIG_PROXY_NETWORK_BENCHMARK','CONFIG_PROXY_DIRECT_VMESS_BENCHMARK','CONFIG_PROXY_TEST_BRIDGE_NODELAY','CONFIG_PROXY_TEST_RAW_RELAY','CONFIG_PROXY_TEST_RELAY_PROFILE','CONFIG_PROXY_TEST_MBOX_TRACE','CONFIG_PROXY_WIFI_INJECT_SELFTEST','CONFIG_PROXY_TEST_LOCAL_SNTP','CONFIG_PROXY_TEST_PUBLIC_SNTP','CONFIG_PROXY_TEST_SNTP_FAILOVER'):
    assert not re.search(rf'^#define {forbidden} 1$',config,re.M),f'{forbidden} enabled'
for name in re.findall(r'^config (PROXY_\w+)',(ROOT/'main/Kconfig.projbuild').read_text(),re.M):
    if name.startswith('PROXY_TEST_') or name.endswith('_SELFTEST') or name.endswith('_TEST'):
        assert not re.search(rf'^#define CONFIG_{name} 1$',config,re.M),f'CONFIG_{name} enabled in production'
for name in ('PROXY_EXPERIMENTAL_SHARED_WORKER','PROXY_SHARED_BOUNDARY_EOF_COMPAT','PROXY_SHARED_PCB_DIAGNOSTICS'):
    assert not re.search(rf'^#define CONFIG_{name} 1$',config,re.M),f'CONFIG_{name} enabled in production'
obj=build/'esp-idf/main/CMakeFiles/__idf_main.dir/vmess_crypto.c.obj'
gcm=list((build/'esp-idf/mbedtls').rglob('esp_aes_gcm.c.obj'))
assert len(gcm)==1, f'expected one IDF AES GCM object, got {gcm}'
def undefined(path):
    output=subprocess.check_output(['xtensa-esp32s3-elf-nm','-u',str(path)],text=True)
    return {line.split()[-1] for line in output.splitlines() if line.strip()}
crypto=undefined(obj)
for symbol in ('esp_aes_gcm_setkey','esp_aes_gcm_crypt_and_tag','esp_aes_gcm_auth_decrypt','esp_aes_crypt_ecb'):
    assert symbol in crypto, f'VMess object does not reference {symbol}'
gcm_refs=undefined(gcm[0])
for symbol in ('esp_aes_crypt_ctr','esp_aes_crypt_ecb'):
    assert symbol in gcm_refs, f'IDF GCM object does not reference {symbol}'
print('PASS: ESP32-S3 production config, dual-core affinity, lwIP tuning and VMess references to IDF hardware AES/GCM paths')
print('Scope: static build evidence only; AES peripheral execution on physical silicon is not verified')

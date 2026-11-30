#!/usr/bin/env python3
"""Verify the N16R8 production image and its effective build settings."""
import os
from pathlib import Path
import re
import subprocess

root=Path(__file__).resolve().parents[1]
build=root/os.environ.get('PROXY_PRODUCTION_BUILD','build-n16r8')
header=(build/'config/sdkconfig.h').read_text()
required={'CONFIG_IDF_TARGET_ESP32S3':'1','CONFIG_ESPTOOLPY_FLASHSIZE_16MB':'1',
          'CONFIG_ESPTOOLPY_FLASHMODE_DIO':'1','CONFIG_PARTITION_TABLE_SINGLE_APP_LARGE':'1',
          'CONFIG_SPIRAM':'1','CONFIG_SPIRAM_MODE_OCT':'1','CONFIG_SPIRAM_TYPE_ESPPSRAM64':'1',
          'CONFIG_SPIRAM_SPEED_40M':'1','CONFIG_SPIRAM_USE_MALLOC':'1',
          'CONFIG_PROXY_MAX_RELAY_CONNECTIONS':'6','CONFIG_PROXY_TX_CHUNK_BYTES':'8192',
          'CONFIG_LWIP_MAX_ACTIVE_TCP':'24'}
for key,value in required.items():
    assert re.search(rf'^#define {key} {value}$',header,re.M),f'{key} is not {value}'
assert not re.search(r'^#define CONFIG_PROXY_WIFI_INJECT_SELFTEST 1$',header,re.M)
subprocess.run(['python',str(root/'tests/check_production_build.py')],check=True,
               env={**os.environ,'PROXY_PRODUCTION_BUILD':str(build)})
print('PASS: N16R8 16 MB flash, octal PSRAM, partition and relay settings; test bridge disabled')
print('Scope: effective build settings and static crypto linkage; physical hardware not tested')

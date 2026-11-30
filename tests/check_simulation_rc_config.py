#!/usr/bin/env python3
"""Fail closed if an RC simulation build does not use the frozen baseline."""
import argparse
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument('sdkconfig', type=Path)
parser.add_argument('--psram', choices=('none', '8m'), required=True)
parser.add_argument('--send-mss', choices=('2', '4'), default='4')
args = parser.parse_args()
config = {}
for line in args.sdkconfig.read_text().splitlines():
    if line.startswith('CONFIG_') and '=' in line:
        key, value = line.split('=', 1)
        config[key] = value

required = {
    'CONFIG_IDF_TARGET': '"esp32s3"',
    'CONFIG_PROXY_EXPERIMENTAL_SHARED_WORKER': 'y',
    'CONFIG_PROXY_MAX_RELAY_CONNECTIONS': '12',
    'CONFIG_PROXY_FLOW_CAPACITY': '1024',
    'CONFIG_LWIP_TCP_MSS': '1440',
    'CONFIG_LWIP_TCP_SND_BUF_DEFAULT': '5760' if args.send_mss == '4' else '2880',
    'CONFIG_LWIP_TCP_WND_DEFAULT': '2880',
    'CONFIG_LWIP_TCP_RECVMBOX_SIZE': '16',
    'CONFIG_LWIP_TCPIP_RECVMBOX_SIZE': '32',
    'CONFIG_LWIP_TCP_OOSEQ_MAX_PBUFS': '4',
    'CONFIG_ESP_WIFI_DYNAMIC_RX_BUFFER_NUM': '32',
    'CONFIG_ESP_WIFI_DYNAMIC_TX_BUFFER_NUM': '32',
    'CONFIG_PROXY_WIFI_INJECT_SELFTEST': 'y',
    'CONFIG_ESPTOOLPY_FLASHSIZE': '"16MB"' if args.psram == '8m' else '"4MB"',
}
if args.psram == '8m':
    required.update(CONFIG_SPIRAM='y', CONFIG_SPIRAM_MODE_OCT='y')
else:
    required['CONFIG_SPIRAM'] = None
required['CONFIG_LWIP_IPV6_FORWARD'] = None
errors = [f'{key}: expected {expected}, got {config.get(key)}'
          for key, expected in required.items() if config.get(key) != expected]
if errors:
    raise SystemExit('\n'.join(errors))
print(f'PASS: {args.sdkconfig}: send={args.send_mss} MSS, receive=2 MSS, psram={args.psram}')

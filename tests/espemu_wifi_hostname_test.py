#!/usr/bin/env python3
"""Exercise a DNS-named VMess node with an isolated host DNS fixture."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]


def main():
    with tempfile.TemporaryDirectory(prefix='esp32-hostname-dns-') as d:
        resolv=Path(d)/'resolv.conf';resolv.write_text('nameserver 127.0.0.1\n')
        env=os.environ.copy();env['PROXY_TEST_NODE_ADDRESS']='proxy-node.test'
        recovery=env.get('HOSTNAME_TEST_RECOVERY')=='1'
        env['WIFI_TEST_BUILD']='build-wifi-sntp-proxy' if recovery else 'build-wifi-dns-trace'
        env.pop('DNS_FIXTURE_DROP_FIRST',None)
        env['PROXY_TEST_EXPECT_LOOKUP_RETRY']='1'
        if recovery:
            env['WIFI_TEST_LOCAL_SNTP']='1';env['PROXY_TEST_DNS_NODE_RECOVERY']='1'
            env['DNS_FIXTURE_DROP_FOR_SECONDS']='0'
        else:env['DNS_FIXTURE_DROP_FOR_SECONDS']='8'
        cmd=['unshare','--user','--map-root-user','--mount','--net','sh','-c',
             'mount --make-rprivate / && mount --bind "$1" /etc/resolv.conf && ip link set lo up && shift && exec "$@"',
             'hostname-test',str(resolv),sys.executable,'-u',str(ROOT/'tests/hostname_dns_fixture.py'),
             sys.executable,'-u',str(ROOT/'tests/espemu_wifi_proxy_test.py')]
        # Separate namespaces also isolate each emulator's DNS forwarder.
        for mode in ('T','W'):
            env['PROXY_TEST_MODES']=mode
            if recovery:env['DNS_FIXTURE_GATE_FILE']=str(Path(d)/f'gate-{mode}')
            subprocess.run(cmd,cwd=ROOT,env=env,check=True)

if __name__=='__main__':main()

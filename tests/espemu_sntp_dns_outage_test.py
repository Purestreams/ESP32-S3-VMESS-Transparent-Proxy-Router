#!/usr/bin/env python3
"""Test production numeric SNTP fallback in isolated per-mode namespaces.

Requires rootless pasta, unshare, mount, Internet UDP/123 and TCP/53 access.
Each child uses a private resolv.conf and DNS fixture; host DNS is unchanged.
"""
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]


def check_ntp_capture(path):
    """Check a matching NTP request/reply in pasta's Ethernet pcap."""
    raw=path.read_bytes()
    if len(raw)<24:raise ValueError('short pcap header')
    magic=raw[:4]
    if magic in (b'\xd4\xc3\xb2\xa1',b'\x4d\x3c\xb2\xa1'):endian='<'
    elif magic in (b'\xa1\xb2\xc3\xd4',b'\xa1\xb2\x3c\x4d'):endian='>'
    else:raise ValueError('unsupported pcap magic')
    if struct.unpack_from(endian+'I',raw,20)[0]!=1:raise ValueError('pcap is not Ethernet')
    target=socket.inet_aton('162.159.200.1');requests=set();replies=set();pos=24
    while pos<len(raw):
        if pos+16>len(raw):raise ValueError('truncated pcap record')
        _,_,captured,_=struct.unpack_from(endian+'IIII',raw,pos);pos+=16
        if captured>len(raw)-pos:raise ValueError('truncated pcap packet')
        frame=raw[pos:pos+captured];pos+=captured
        if len(frame)<34 or frame[12:14]!=b'\x08\x00':continue
        ip=frame[14:];ihl=(ip[0]&15)*4
        if ip[0]>>4!=4 or ihl<20 or len(ip)<ihl+56 or ip[9]!=17:continue
        udp=ip[ihl:];sport,dport,udp_len,_=struct.unpack('!HHHH',udp[:8])
        if udp_len!=56:continue
        payload=udp[8:56]
        if ip[16:20]==target and dport==123 and payload[0]&7==3:
            requests.add((sport,payload[40:48]))
        if ip[12:16]==target and sport==123 and payload[0]&7==4:
            replies.add((dport,payload[24:32]))
    if not requests.intersection(replies):raise AssertionError('no matching numeric-server NTP exchange captured')
    return len(requests.intersection(replies))
for command in ('pasta','unshare','mount'):
    if not shutil.which(command):raise SystemExit(f'{command} executable not found')
with tempfile.TemporaryDirectory(prefix='sntp-dns-outage-') as d:
    temp=Path(d);resolv=temp/'resolv.conf'
    resolv.write_text('nameserver 127.50.0.2\noptions timeout:1 attempts:1\n')
    for mode in ('T','W'):
        capture=temp/f'{mode}.log';pcap=temp/f'{mode}.pcap';env=os.environ.copy()
        env.update(SNTP_ISOLATED_DNS='1',SNTP_CAPTURE_PATH=str(capture),PROXY_TEST_MODES=mode,AP_CLIENT_STARTUP_TIMEOUT='240')
        command=['pasta','-f','-q','--runas',f'{os.getuid()}:{os.getgid()}','--config-net','-t','none','-u','none','-T','none','-U','none','-p',str(pcap),'--',
                 'unshare','--mount','sh','-c',
                 'mount --make-rprivate / && mount --bind "$1" /etc/resolv.conf && shift && exec "$@"',
                 'sntp-test',str(resolv),sys.executable,'-u',str(ROOT/'tests/sntp_dns_outage_fixture.py'),
                 sys.executable,'-u',str(ROOT/'tests/espemu_ap_client_dns_test.py')]
        try:completed=subprocess.run(command,cwd=ROOT,env=env,timeout=300)
        except subprocess.TimeoutExpired as exc:raise RuntimeError(f'{mode}: isolated test timed out') from exc
        output=capture.read_text(errors='replace') if capture.exists() else ''
        print(output,end='',flush=True)
        if completed.returncode or 'PASS: both SNTP names returned NXDOMAIN before numeric fallback succeeded' not in output:
            raise RuntimeError(f'{mode}: DNS outage fixture failed ({completed.returncode})')
        count=check_ntp_capture(pcap)
        print(f'PASS {mode}: captured {count} matching NTP request/reply pair(s) with 162.159.200.1:123',flush=True)

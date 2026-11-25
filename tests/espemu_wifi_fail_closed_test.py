#!/usr/bin/env python3
"""Invalid resolver keeps management available and blocks forwarded traffic."""
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import tempfile
import time
import espemu_wifi_test as wifi
import espemu_wifi_proxy_test as traffic
import qemu_transparent_relay_test as base

BUILD=base.ROOT/os.environ.get('WIFI_TEST_BUILD','build-wifi-dns-invalid-inject')


def management_ping():
    src=socket.inet_aton('192.168.4.3');dst=socket.inet_aton('192.168.4.1')
    icmp=struct.pack('!BBHHH',8,0,0,0x1234,1)+b'check'
    icmp=icmp[:2]+struct.pack('!H',base.checksum(icmp))+icmp[4:]
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(icmp),123,0,64,1,0,src,dst)
    ip=ip[:10]+struct.pack('!H',base.checksum(ip))+ip[12:]
    return ip+icmp


def check_ping(c):
    c.settimeout(10);size=struct.unpack('!H',base.read_exact(c,2))[0];p=base.read_exact(c,size)
    ihl=(p[0]&15)*4
    assert p[9]==1 and p[12:16]==socket.inet_aton('192.168.4.1') and p[16:20]==socket.inet_aton('192.168.4.3')
    assert base.checksum(p[:ihl])==0 and base.checksum(p[ihl:])==0 and p[ihl:ihl+2]==b'\x00\x00' and p[ihl+8:]==b'check'


def main():
    config=(BUILD/'config/sdkconfig.h').read_text()
    assert '#define CONFIG_PROXY_DNS_RESOLVER "not-an-ip"' in config
    assert '#define CONFIG_PROXY_WIFI_INJECT_SELFTEST 1' in config
    with socket.socket() as s:s.bind(('127.0.0.1',0));web=s.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix='esp32-fail-closed-') as d:
        temp=Path(d);flash=temp/'flash.bin';log=temp/'firmware.log'
        subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB',
                        '0x0',str(BUILD/'bootloader/bootloader.bin'),'0x8000',str(BUILD/'partition_table/partition-table.bin'),
                        '0x10000',str(BUILD/'esp32_transparent_proxy.bin')],check=True)
        with base.make_listener(19004) as bridge,base.make_listener(19006) as tcp,socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp,log.open('wb') as out:
            udp.bind(('127.0.0.1',123))
            # Confirm both host fixtures are listening before probing the firmware.
            with socket.create_connection(('127.0.0.1',19006),timeout=2):pass
            tcp.accept()[0].close()
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as probe:probe.sendto(b'fixture',('127.0.0.1',123))
            assert udp.recvfrom(32)[0]==b'fixture'
            proc=subprocess.Popen([wifi.EMU,'--chip','esp32s3','--firmware',str(flash),'--net',f'user,net=10.0.2.0/24,hostfwd=tcp:127.0.0.1:{web}-:80',
                                   '--wifi-ssid','myssid','--wifi-password','mypassword','--wifi-fw-ap-password','configure-me','--save-state'],
                                  stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT)
            try:
                wifi.wait_for(web,proc,'/api/config',lambda c:True)
                assert b'Saved' in wifi.request(web,'/api/config',wifi.CONFIG)
                status=wifi.wait_for(web,proc,'/api/status',lambda s:s.get('sta_connected'),timeout=90)
                assert not status['napt_enabled'] and not status['dns_resolver_valid'] and status['proxy']=='not started'
                assert b'Bridge starting' in wifi.request(web,'/api/test/bridge-start',{})
                with bridge.accept()[0] as c:
                    c.sendall(int(time.time()).to_bytes(8,'big'))
                    base.send_frame(c,traffic.lan_packet(0x12345678,0,2))
                    base.send_frame(c,traffic.direct_ntp_packet())
                    # A reply to a following local packet proves the injection
                    # path processed the earlier packets and is still alive.
                    base.send_frame(c,management_ping());check_ping(c)
                    assert not select.select([tcp,udp],[],[],3)[0], 'an AP packet reached the upstream fixture'
                    assert json.loads(wifi.request(web,'/api/config'))==wifi.CONFIG
                    after=json.loads(wifi.request(web,'/api/status'))
                    assert after['sta_connected'] and not after['napt_enabled'] and after['proxy']=='not started'
                print(json.dumps({'result':'PASS','tcp_forwarded':False,'ntp_forwarded':False,'management_available':True,
                                  'free_heap':after['free_heap'],'scope':'invalid resolver; IP injected at simulated SoftAP; no physical RF'}))
            except BaseException:
                out.flush();print(log.read_text(errors='replace')[-6000:]);raise
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:proc.kill();proc.wait()

if __name__=='__main__':main()

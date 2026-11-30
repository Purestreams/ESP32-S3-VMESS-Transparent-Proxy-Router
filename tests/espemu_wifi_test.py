#!/usr/bin/env python3
"""Exercise the hardware Wi-Fi build in Espressif esp-emu with a disposable flash.

This supplements the required QEMU tests. It verifies simulated AP/STA, DHCP,
management access, NVS persistence, NAPT and SNTP; it does not test physical RF.
The optional local SNTP fixture does not test public-server reachability.
"""
import json
import auth_test_support as auth
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT=Path(__file__).resolve().parents[1]
BUILD=ROOT/os.environ.get('WIFI_TEST_BUILD','build')
EMU=os.environ.get('ESP_EMU','esp-emu')
LOCAL_SNTP=os.environ.get('WIFI_TEST_LOCAL_SNTP')=='1'
CONFIG={'sta_ssid':'myssid','sta_password':'mypassword','ap_ssid':'ESP32-Proxy-AP',
        'ap_password':'','address':'10.0.2.1','port':19001,
        'uuid':'01234567-89ab-cdef-0123-456789abcdef','transport':'tcp','path':'/','host':''}

def ntp_fixture(sock,stop,requests,invalid_sent,release_valid):
    sock.settimeout(.2)
    while not stop.is_set():
        try:data,peer=sock.recvfrom(512)
        except socket.timeout:continue
        except OSError:return
        if len(data)!=48 or (data[0]&7)!=3:continue
        response=bytearray(48);response[0]=0x24;response[1]=1
        response[24:32]=data[40:48]
        timestamp=int((time.time()+2208988800)*2**32)
        struct.pack_into('!Q',response,32,timestamp);struct.pack_into('!Q',response,40,timestamp)
        invalid=bytearray(response);invalid[0]=0x23
        struct.pack_into('!Q',invalid,40,(2208988800+1577836800)<<32)
        wrong_origin=bytearray(invalid);wrong_origin[0]=0x24;wrong_origin[31]^=1
        sock.sendto(invalid,peer);sock.sendto(wrong_origin,peer);invalid_sent.set();requests.append(1)
        if not release_valid.wait(30):return
        try:sock.sendto(response,peer)
        except OSError:return


def request(port,path,payload=None,content_type='application/json',host='192.168.4.1'):
    data=None if payload is None else json.dumps(payload).encode()
    req=urllib.request.Request(f'http://127.0.0.1:{port}{path}',data=data,headers={'Content-Type':content_type,'Host':host,**auth.header(port)})
    with urllib.request.urlopen(req,timeout=3) as r:return r.read()


def wait_for(port,proc,path,predicate,timeout=50):
    deadline=time.monotonic()+timeout;last=None
    while time.monotonic()<deadline:
        if proc.poll() is not None: raise RuntimeError(f'esp-emu exited {proc.returncode}')
        auth.discover(port,proc)
        try:
            value=json.loads(request(port,path));last=value
            if predicate(value): return value
        except (OSError,ValueError,urllib.error.URLError):pass
        time.sleep(.3)
    raise TimeoutError(f'{path} did not reach expected state; last={last}')


def main():
    # The production DHCP server inserts its interface address as option 6
    # under this IDF setting; fail rather than silently testing a stale build.
    assert '#define CONFIG_LWIP_DHCPS_ADD_DNS 1' in (BUILD/'config/sdkconfig.h').read_text()
    assert ('#define CONFIG_PROXY_TEST_LOCAL_SNTP 1' in (BUILD/'config/sdkconfig.h').read_text())==LOCAL_SNTP
    with socket.socket() as s:
        s.bind(('127.0.0.1',0)); port=s.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix='esp32-wifi-') as d:
        temp=Path(d); flash=temp/'flash.bin'; logpath=temp/'firmware.log'
        subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB',
            '0x0',str(BUILD/'bootloader/bootloader.bin'),'0x8000',str(BUILD/'partition_table/partition-table.bin'),
            '0x10000',str(BUILD/'esp32_transparent_proxy.bin')],check=True)
        ntp_sock=None;ntp_stop=threading.Event();ntp_requests=[];ntp_thread=None
        invalid_sent=threading.Event();release_valid=threading.Event()
        if LOCAL_SNTP:
            ntp_sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);ntp_sock.bind(('127.0.0.1',19123))
            ntp_thread=threading.Thread(target=ntp_fixture,args=(ntp_sock,ntp_stop,ntp_requests,invalid_sent,release_valid),daemon=True);ntp_thread.start()
        with logpath.open('wb') as log:
            proc=subprocess.Popen([EMU,'--chip','esp32s3','--firmware',str(flash),'--net',
                f'user,net=10.0.2.0/24,hostfwd=tcp:127.0.0.1:{port}-:80',
                '--wifi-ssid','myssid','--wifi-password','mypassword','--wifi-fw-ap-password','','--save-state'],
                stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
            try:
                initial=wait_for(port,proc,'/api/status',lambda x:x.get('proxy')=='not started')
                old=json.loads(request(port,'/api/config'))
                assert old['ap_ssid'].startswith('ESP32-Proxy-') and len(old['ap_ssid'])==20 and old['ap_password']=='' and old['sta_ssid']==''
                try:
                    request(port,'/api/config',dict(CONFIG,ap_ssid='unexpected'),'text/plain')
                    raise AssertionError('text/plain configuration write accepted')
                except urllib.error.HTTPError as exc:
                    assert exc.code==400
                assert json.loads(request(port,'/api/config'))==old
                assert b'Saved' in request(port,'/api/config',CONFIG)
                if LOCAL_SNTP:
                    before_ntp=wait_for(port,proc,'/api/status',lambda x:x.get('sta_connected') and x.get('napt_enabled'),timeout=60)
                    assert invalid_sent.wait(10),'SNTP fixture received no request'
                    time.sleep(.5)
                    after_invalid=json.loads(request(port,'/api/status'))
                    assert not before_ntp['time_synced'] and not after_invalid['time_synced'], 'invalid NTP response set the clock'
                    release_valid.set()
                status=wait_for(port,proc,'/api/status',lambda x:x.get('sta_connected') and x.get('napt_enabled') and x.get('time_synced'),timeout=90)
                saved=wait_for(port,proc,'/api/config',lambda x:x.get('sta_ssid')=='myssid')
                assert saved==auth.redacted(CONFIG) and status['sta_ip']=='10.0.2.2'
                assert abs(status['unix_time']-int(time.time()))<120
                if LOCAL_SNTP:assert ntp_requests, 'SNTP fixture received no request'
                log.flush(); text=logpath.read_text(errors='replace')
                assert text.count('DHCP server started on interface WIFI_AP_DEF with IP: 192.168.4.1')>=2
                assert text.count('DHCP server assigned IP to a client, IP is: 192.168.4.2')>=2
                assert 'wifi:connected with myssid' in text and 'transparent_proxy: listener ready on 15000' in text
                print(json.dumps({'result':'PASS','ap':'192.168.4.1','downstream_dhcp':'192.168.4.2',
                    'sta_ip':status['sta_ip'],'napt_enabled':status['napt_enabled'],
                    'time_synced':status['time_synced'],'proxy_status':status['proxy'],
                    'heap_before':initial['free_heap'],'heap_after':status['free_heap'],
                    'sntp_source':'local UDP fixture' if LOCAL_SNTP else 'public server',
                    'sntp_requests':len(ntp_requests) if LOCAL_SNTP else None,
                    'scope':'esp-emu Wi-Fi simulation and SNTP; no physical RF or proxy payload'},indent=2))
            except BaseException:
                log.flush();print(logpath.read_text(errors='replace')[-8000:]);raise
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:proc.kill();proc.wait()
                if ntp_sock:
                    ntp_stop.set();release_valid.set();ntp_sock.close();ntp_thread.join(timeout=2)

if __name__=='__main__':main()

#!/usr/bin/env python3
"""Provision boundary-size Wi-Fi settings and reconnect the simulated AP client."""
import json
import hashlib
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.error
import espemu_wifi_test as wifi
wifi.BUILD=wifi.ROOT/os.environ.get('WIFI_TEST_BUILD','build')


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:proc.wait(timeout=10)
        except subprocess.TimeoutExpired:proc.kill();proc.wait()


def main():
    with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix='esp32-wifi-bounds-') as d:
        temp=Path(d);flash=temp/'flash.bin';logpath=temp/'firmware.log'
        subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB',
            '0x0',str(wifi.BUILD/'bootloader/bootloader.bin'),'0x8000',str(wifi.BUILD/'partition_table/partition-table.bin'),
            '0x10000',str(wifi.BUILD/'esp32_transparent_proxy.bin')],check=True)
        upstream_ssid='U'*32;upstream_password='p'*63;ap_ssid='A'*32
        sta_password=(hashlib.pbkdf2_hmac('sha1',upstream_password.encode(),upstream_ssid.encode(),4096,32).hex()
                      if os.environ.get('STA_TEST_HEX_PSK') else upstream_password)
        if os.environ.get('AP_TEST_MATCH_PASSPHRASE'):
            ap_password=hashlib.pbkdf2_hmac('sha1',b'known-test-passphrase',ap_ssid.encode(),4096,32).hex()
        else:
            ap_password='0123456789abcdef'*4 if os.environ.get('AP_TEST_HEX_PSK') else 'P'*63
        new=dict(wifi.CONFIG,sta_ssid=upstream_ssid,sta_password=sta_password,ap_ssid=ap_ssid,ap_password=ap_password)
        def start(password,log):
            return subprocess.Popen([wifi.EMU,'--chip','esp32s3','--firmware',str(flash),'--net',
                f'user,net=10.0.2.0/24,hostfwd=tcp:127.0.0.1:{port}-:80','--wifi-ssid',upstream_ssid,
                '--wifi-password',upstream_password,'--wifi-auth',os.environ.get('STA_TEST_WIFI_AUTH','wpa2-wpa3'),
                '--wifi-fw-ap-password',password,'--save-state'],
                stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
        with logpath.open('wb') as log:
            proc=start('configure-me',log)
            try:
                old=wifi.wait_for(port,proc,'/api/config',lambda c:c.get('ap_ssid')=='ESP32-Proxy-AP')
                assert old['sta_ssid']==''
                try:
                    wifi.request(port,'/api/config',host='attacker.example')
                    raise AssertionError('unexpected Host accepted')
                except urllib.error.HTTPError as exc:
                    assert exc.code==403
                try:
                    wifi.request(port,'/api/config',dict(new,ap_ssid='unexpected'),'text/plain')
                    raise AssertionError('text/plain configuration write accepted')
                except urllib.error.HTTPError as exc:
                    assert exc.code==400
                assert wifi.wait_for(port,proc,'/api/config',lambda c:True)==old
                assert b'Saved' in wifi.request(port,'/api/config',new)
                deadline=time.monotonic()+30
                while time.monotonic()<deadline:
                    log.flush();text=logpath.read_text(errors='replace')
                    if text.count('DHCP server started on interface WIFI_AP_DEF with IP: 192.168.4.1')>=2:break
                    if proc.poll() is not None:raise RuntimeError(f'emulator exited {proc.returncode}')
                    time.sleep(.2)
                else:raise TimeoutError('saved maximum-size AP did not restart')
                if os.environ.get('AP_TEST_INSPECT_ONLY'):
                    marker='wifi_test: AP 64-hex key equals raw PMK:'
                    deadline=time.monotonic()+10
                    while time.monotonic()<deadline:
                        log.flush();text=logpath.read_text(errors='replace')
                        if marker in text:
                            line=next(line for line in text.splitlines() if marker in line)
                            assert line.endswith(': yes'),line
                            print(line);return
                        time.sleep(.1)
                    raise TimeoutError('test firmware did not report AP PMK comparison')
            except BaseException:
                log.flush();print(logpath.read_text(errors='replace')[-8000:]);raise
            finally:stop(proc)
            client_password='known-test-passphrase' if os.environ.get('AP_TEST_MATCH_PASSPHRASE') else os.environ.get('AP_CLIENT_PASSWORD',ap_password)
            proc=start(client_password,log)
            try:
                saved=wifi.wait_for(port,proc,'/api/config',lambda c:c.get('ap_ssid')==ap_ssid,timeout=30)
                assert saved==wifi.auth.redacted(new)
                status=wifi.wait_for(port,proc,'/api/status',lambda s:s.get('sta_connected') and s.get('napt_enabled'),timeout=int(os.environ.get('STA_TEST_TIMEOUT','90')))
                log.flush();text=logpath.read_text(errors='replace')
                assert 'DHCP server assigned IP to a client, IP is: 192.168.4.2' in text
                print(json.dumps({'result':'PASS','ap_ssid_bytes':len(ap_ssid),'ap_password_bytes':len(ap_password),
                    'sta_ssid_bytes':len(upstream_ssid),'sta_password_bytes':len(sta_password),
                    'client_uses_equivalent_passphrase':bool(os.environ.get('AP_TEST_MATCH_PASSPHRASE')),
                    'sta_ip':status['sta_ip'],'free_heap':status['free_heap'],
                    'scope':'esp-emu Wi-Fi; simulated AP client reconnect after persistent restart; no physical RF'}))
            except BaseException:
                log.flush();print(logpath.read_text(errors='replace')[-8000:]);raise
            finally:stop(proc)
if __name__=='__main__':main()

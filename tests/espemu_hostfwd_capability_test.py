#!/usr/bin/env python3
"""Characterize the emulator's guest-address hostfwd behavior.

This checks the public emulator behavior rather than modifying firmware. The
explicit external address must not be mistaken for a real external TCP test.
"""
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import espemu_wifi_test as wifi


def main():
    with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix='esp-hostfwd-probe-') as d:
        temp=Path(d);flash=temp/'flash.bin';logpath=temp/'firmware.log'
        subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB','0x0',str(wifi.BUILD/'bootloader/bootloader.bin'),'0x8000',str(wifi.BUILD/'partition_table/partition-table.bin'),'0x10000',str(wifi.BUILD/'esp32_transparent_proxy.bin')],check=True)
        with logpath.open('wb') as log:
            net=f'user,net=10.0.2.0/24,hostfwd=tcp:127.0.0.1:{port}-8.8.8.8:80'
            proc=subprocess.Popen([wifi.EMU,'--chip','esp32s3','--firmware',str(flash),'--net',net,'--wifi-fw-ap-password','configure-me'],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
            try:
                deadline=time.monotonic()+30
                while time.monotonic()<deadline:
                    log.flush()
                    if 'DHCP server assigned IP to a client, IP is: 192.168.4.2' in logpath.read_text(errors='replace'):break
                    if proc.poll() is not None:raise RuntimeError('emulator exited before AP client DHCP')
                    time.sleep(.2)
                else:raise TimeoutError('AP client DHCP did not complete')
                status=wifi.wait_for(port,proc,'/api/status',lambda s:'proxy' in s,timeout=20)
                assert status['proxy']=='not started' and status['dns_resolver_valid']
                print(json.dumps({'result':'PASS','specified_guest':'8.8.8.8:80','observed':'firmware AP management response','scope':'emulator hostfwd capability probe; not an external TCP transfer'}))
            except BaseException:
                log.flush();print(logpath.read_text(errors='replace')[-5000:]);raise
            finally:
                proc.terminate()
                try:proc.wait(timeout=5)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()

if __name__=='__main__':main()

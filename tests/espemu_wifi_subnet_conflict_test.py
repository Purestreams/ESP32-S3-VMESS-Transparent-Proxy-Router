#!/usr/bin/env python3
"""Provision a simulated AP/STA with overlapping upstream and AP subnets."""
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import http.client
import espemu_wifi_test as wifi


def main():
    config=dict(wifi.CONFIG)
    if os.environ.get('WIFI_TEST_EMPTY_NODE')=='1':
        config.update(address='',port=0,uuid='')
    with socket.socket() as s:
        s.bind(('127.0.0.1',0));port=s.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix='esp32-subnet-conflict-') as directory:
        temp=Path(directory);flash=temp/'flash.bin';logpath=temp/'firmware.log'
        subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB',
                        '0x0',str(wifi.BUILD/'bootloader/bootloader.bin'),
                        '0x8000',str(wifi.BUILD/'partition_table/partition-table.bin'),
                        '0x10000',str(wifi.BUILD/'esp32_transparent_proxy.bin')],check=True)
        with logpath.open('wb') as log:
            proc=subprocess.Popen([wifi.EMU,'--chip','esp32s3','--firmware',str(flash),'--net',
                f'user,net=192.168.4.0/24,hostfwd=tcp:127.0.0.1:{port}-:80',
                '--wifi-ssid','myssid','--wifi-password','mypassword','--wifi-fw-ap-password','configure-me','--save-state'],
                stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
            try:
                initial=wifi.wait_for(port,proc,'/api/status',lambda s:s.get('proxy')=='not started')
                assert initial['subnet_conflict'] is False
                assert b'Saved' in wifi.request(port,'/api/config',config)
                deadline=time.monotonic()+90;status={}
                while time.monotonic()<deadline:
                    if proc.poll() is not None:raise RuntimeError(f'esp-emu exited {proc.returncode}')
                    try:status=json.loads(wifi.request(port,'/api/status'))
                    except (OSError,ValueError,http.client.HTTPException):pass
                    if status.get('subnet_conflict') and not status.get('sta_connected'):break
                    time.sleep(.3)
                else:raise TimeoutError(f'conflict recovery not observed: {status}')
                assert status['proxy']=='upstream subnet overlaps AP'
                assert json.loads(wifi.request(port,'/api/config'))==wifi.auth.redacted(config)
                print(json.dumps({'result':'PASS','sta_ip':status['sta_ip'],'proxy':status['proxy'],
                                  'subnet_conflict':status['subnet_conflict'],'node_configured':bool(config['address']),
                                  'scope':'simulated AP/STA DHCP and management; no physical RF'}))
            except BaseException:
                log.flush();print(logpath.read_text(errors='replace')[-8000:]);raise
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:proc.kill();proc.wait()


if __name__=='__main__':main()

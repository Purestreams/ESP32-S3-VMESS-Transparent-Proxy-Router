#!/usr/bin/env python3
"""Invalid build-time DNS resolver must not activate the gateway."""
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import espemu_wifi_test as wifi


def main():
    with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix='esp32-invalid-dns-') as directory:
        temp=Path(directory);flash=temp/'flash.bin';logpath=temp/'firmware.log'
        subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB',
                        '0x0',str(wifi.BUILD/'bootloader/bootloader.bin'),
                        '0x8000',str(wifi.BUILD/'partition_table/partition-table.bin'),
                        '0x10000',str(wifi.BUILD/'esp32_transparent_proxy.bin')],check=True)
        with logpath.open('wb') as log:
            proc=subprocess.Popen([wifi.EMU,'--chip','esp32s3','--firmware',str(flash),'--net',
                f'user,net=10.0.2.0/24,hostfwd=tcp:127.0.0.1:{port}-:80',
                '--wifi-ssid','myssid','--wifi-password','mypassword','--wifi-fw-ap-password','configure-me','--save-state'],
                stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
            try:
                wifi.wait_for(port,proc,'/api/status',lambda s:s.get('proxy')=='not started')
                assert b'Saved' in wifi.request(port,'/api/config',wifi.CONFIG)
                status=wifi.wait_for(port,proc,'/api/status',lambda s:s.get('sta_connected'),timeout=90)
                assert not status['napt_enabled'] and status['proxy']=='not started'
                assert status['dns_resolver']=='not-an-ip' and status['dns_resolver_valid'] is False
                assert json.loads(wifi.request(port,'/api/config'))==wifi.CONFIG
                log.flush();assert 'Gateway not fully active: ESP_ERR_INVALID_ARG' in logpath.read_text(errors='replace')
                print(json.dumps({'result':'PASS','sta_ip':status['sta_ip'],'proxy':status['proxy'],
                                  'napt_enabled':status['napt_enabled'],'management_available':True,
                                  'scope':'invalid compiled resolver; simulated AP/STA; no physical RF'}))
            except BaseException:
                log.flush();print(logpath.read_text(errors='replace')[-8000:]);raise
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:proc.kill();proc.wait()


if __name__=='__main__':main()

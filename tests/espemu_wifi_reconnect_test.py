#!/usr/bin/env python3
"""Trigger STA disconnection and check the production event reconnect handler."""
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import espemu_wifi_test as wifi

ROOT=Path(__file__).resolve().parents[1];BUILD=ROOT/'build-wifi-inject'


def main():
    with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix='esp32-wifi-reconnect-') as d:
        temp=Path(d);flash=temp/'flash.bin';logpath=temp/'firmware.log'
        subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB','0x0',str(BUILD/'bootloader/bootloader.bin'),'0x8000',str(BUILD/'partition_table/partition-table.bin'),'0x10000',str(BUILD/'esp32_transparent_proxy.bin')],check=True)
        with logpath.open('wb') as log:
            proc=subprocess.Popen([wifi.EMU,'--chip','esp32s3','--firmware',str(flash),'--net',f'user,net=10.0.2.0/24,hostfwd=tcp:127.0.0.1:{port}-:80','--wifi-ssid','myssid','--wifi-password','mypassword','--wifi-fw-ap-password','configure-me','--save-state'],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
            try:
                wifi.wait_for(port,proc,'/api/config',lambda x:True)
                assert b'Saved' in wifi.request(port,'/api/config',wifi.CONFIG)
                before=wifi.wait_for(port,proc,'/api/status',lambda s:s.get('sta_connected') and s.get('napt_enabled'),timeout=90)
                log.flush();initial=logpath.read_text(errors='replace')
                connects=initial.count('wifi:connected with myssid');disconnects=initial.count('wifi_manager: STA disconnected')
                assert connects>=1
                assert b'Cycling' in wifi.request(port,'/api/test/wifi-cycle',{})
                deadline=time.monotonic()+35;management_replies=0
                while time.monotonic()<deadline:
                    if proc.poll() is not None:raise RuntimeError(f'esp-emu exited {proc.returncode}')
                    try:
                        status=json.loads(wifi.request(port,'/api/status'));management_replies+=1
                    except (OSError,ValueError):status={}
                    log.flush();text=logpath.read_text(errors='replace')
                    if text.count('wifi_manager: STA disconnected')>disconnects and text.count('wifi:connected with myssid')>connects and status.get('sta_connected') and status.get('napt_enabled'):break
                    time.sleep(.1)
                else:raise TimeoutError(f'STA did not reconnect; last status={status}')
                assert management_replies>=1 and status['sta_ip']=='10.0.2.2'
                assert json.loads(wifi.request(port,'/api/config'))==wifi.CONFIG
                print(json.dumps({'result':'PASS','sta_before':before['sta_ip'],'sta_after':status['sta_ip'],'napt_enabled':status['napt_enabled'],'management_replies_during_cycle':management_replies,'heap_before':before['free_heap'],'heap_after':status['free_heap'],'scope':'Wi-Fi simulator, injected disconnect; no physical RF or proxy payload'}))
            except BaseException:
                log.flush();print(logpath.read_text(errors='replace')[-9000:]);raise
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:proc.kill();proc.wait()
if __name__=='__main__':main()

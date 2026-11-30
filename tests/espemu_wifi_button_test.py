#!/usr/bin/env python3
"""Exercise BOOT actions through the test-only GPIO event shim and real NVS."""
import json, os, socket, subprocess, tempfile, time
from pathlib import Path
import espemu_wifi_test as wifi


def main():
    with socket.socket() as s:
        s.bind(('127.0.0.1',0)); port=s.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix='esp32-button-') as d:
        flash=Path(d)/'flash.bin'; logpath=Path(d)/'serial.log'
        subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB',
            '0x0',str(wifi.BUILD/'bootloader/bootloader.bin'),'0x8000',str(wifi.BUILD/'partition_table/partition-table.bin'),
            '0x10000',str(wifi.BUILD/'esp32_transparent_proxy.bin')],check=True,stdout=subprocess.DEVNULL)
        with logpath.open('wb') as log:
            proc=subprocess.Popen([wifi.EMU,'--chip','esp32s3','--firmware',str(flash),'--net',
                f'user,net=10.0.2.0/24,hostfwd=tcp:127.0.0.1:{port}-:80',
                '--wifi-ssid','myssid','--wifi-password','mypassword','--wifi-fw-ap-password','','--save-state'],
                stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
            try:
                first=wifi.wait_for(port,proc,'/api/config',lambda c:True)
                assert first['ap_ssid'].startswith('ESP32-Proxy-') and len(first['ap_ssid'])==20
                assert first['ap_password']=='' and not first['ap_password_set']
                assert wifi.wait_for(port,proc,'/api/status',lambda s:s.get('mode')=='proxy')['mode']=='proxy'
                def button(pressed): wifi.request(port,'/api/test/button?pressed='+str(int(pressed)),{})
                def short():
                    button(True); time.sleep(.18); button(False)
                short(); wifi.wait_for(port,proc,'/api/status',lambda s:s.get('mode')=='direct')
                short(); wifi.wait_for(port,proc,'/api/status',lambda s:s.get('mode')=='proxy')
                assert b'Saved' in wifi.request(port,'/api/config',wifi.CONFIG)
                wifi.wait_for(port,proc,'/api/config',lambda c:c.get('sta_ssid')=='myssid')
                wifi.wait_for(port,proc,'/api/status',lambda s:s.get('sta_connected') and s.get('napt_enabled'),timeout=90)
                short(); wifi.wait_for(port,proc,'/api/status',lambda s:s.get('mode')=='direct')
                old_password=wifi.auth.passwords[port]
                button(True); time.sleep(10.3)
                try: button(False)
                except Exception: pass # Restart can interrupt the test HTTP response.
                deadline=time.monotonic()+50
                while time.monotonic()<deadline:
                    wifi.auth.discover(port,proc)
                    if wifi.auth.passwords.get(port)!=old_password: break
                    if proc.poll() is not None: raise RuntimeError('emulator exited')
                    time.sleep(.2)
                else: raise TimeoutError('factory reset did not regenerate administrator credentials')
                reset=wifi.wait_for(port,proc,'/api/config',lambda c:c.get('sta_ssid')=='')
                status=wifi.wait_for(port,proc,'/api/status',lambda s:s.get('mode')=='proxy')
                assert reset['address']=='' and reset['ap_password']=='' and reset['ap_ssid'].startswith('ESP32-Proxy-')
                assert len(reset['ap_ssid'])==20 and not reset['uuid_set']
                print(json.dumps({'result':'PASS','short_press':'proxy → direct → proxy',
                    'factory_reset':'settings and administrator credentials erased','boot_mode':status['mode'],
                    'initial_ssid':first['ap_ssid'],'reset_ssid':reset['ap_ssid'],
                    'scope':'esp-emu; simulated button events, not physical GPIO or RF'}))
            except BaseException:
                log.flush(); print(logpath.read_text(errors='replace')[-10000:]); raise
            finally:
                proc.terminate()
                try:proc.wait(timeout=5)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()

if __name__=='__main__': main()

#!/usr/bin/env python3
"""Run the QEMU duplex packet client through simulated Wi-Fi AP/STA."""
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import threading
import time

import espemu_wifi_test as wifi
import qemu_transparent_relay_test as base
import qemu_duplex_test as duplex

ROOT=Path(__file__).resolve().parents[1]
BUILD=ROOT/os.environ.get('WIFI_TEST_BUILD','build-wifi-inject')
FLASH_SIZE=os.environ.get('WIFI_TEST_FLASH_SIZE','4MB')
PSRAM=os.environ.get('WIFI_TEST_PSRAM','')
base.SRC=socket.inet_aton('192.168.4.3')


def run(mode,temp):
    with socket.socket() as s:s.bind(('127.0.0.1',0));web_port=s.getsockname()[1]
    config={'log':{'loglevel':'warning'},'policy':{'levels':{'0':{'downlinkOnly':120}}},'inbounds':[
        {'listen':'127.0.0.1','port':19001,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]}},
        {'listen':'127.0.0.1','port':19002,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]},
         'streamSettings':{'network':'ws','wsSettings':{'path':'/vmess'}}}],
        'outbounds':[{'protocol':'freedom','settings':{'redirect':'127.0.0.1:19003','finalRules':[{'action':'allow'}]}}]}
    cfg=temp/'xray.json';cfg.write_text(json.dumps(config));flash=temp/f'flash-{mode}.bin';logpath=temp/'firmware.log';xlogpath=temp/'xray.log'
    subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size',FLASH_SIZE,
        '0x0',str(BUILD/'bootloader/bootloader.bin'),'0x8000',str(BUILD/'partition_table/partition-table.bin'),
        '0x10000',str(BUILD/'esp32_transparent_proxy.bin')],check=True)
    with base.make_listener(19003) as target,base.make_listener(19004) as bridge,logpath.open('wb') as log,xlogpath.open('wb') as xlog:
        errors=[];worker=threading.Thread(target=duplex.target,args=(target,errors),daemon=True);worker.start()
        xray=subprocess.Popen([base.XRAY,'run','-config',str(cfg)],stdout=xlog,stderr=subprocess.STDOUT);proc=None
        try:
            cmd=[wifi.EMU,'--chip','esp32s3','--firmware',str(flash),'--net',
                f'user,net=10.0.2.0/24,hostfwd=tcp:127.0.0.1:{web_port}-:80',
                '--wifi-ssid','myssid','--wifi-password','mypassword','--wifi-fw-ap-password','','--save-state']
            if PSRAM:cmd+=['--psram-size',PSRAM]
            proc=subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
            wifi.wait_for(web_port,proc,'/api/config',lambda c:True)
            settings=dict(wifi.CONFIG,port=19002 if mode=='W' else 19001,transport='ws' if mode=='W' else 'tcp',path='/vmess',host='example.test')
            assert b'Saved' in wifi.request(web_port,'/api/config',settings)
            before=wifi.wait_for(web_port,proc,'/api/status',lambda s:s.get('sta_connected') and s.get('napt_enabled'),timeout=90)
            assert b'Bridge starting' in wifi.request(web_port,'/api/test/bridge-start',{})
            bridge.settimeout(30)
            with bridge.accept()[0] as c:
                c.sendall(int(time.time()).to_bytes(8,'big'))
                started=time.monotonic();duplex.downstream(c);elapsed=time.monotonic()-started
            worker.join(20)
            if errors or worker.is_alive():raise AssertionError(f'target: {errors}')
            deadline=time.monotonic()+10;match=None
            while time.monotonic()<deadline:
                log.flush();match=re.search(r'wifi_inject_test: DONE heap_free=(\d+) heap_min=(\d+) internal_min=(\d+) psram_min=(\d+) upload_stack_min=(\d+) upload_read_max=(\d+) relay_stack_min=(\d+) dns_stack_min=(\d+) lwip_stack_min=(\d+)',logpath.read_text(errors='replace'))
                if match:break
                time.sleep(.1)
            if not match:raise TimeoutError('Wi-Fi test bridge did not report heap')
            assert int(match.group(5))>=1536 and int(match.group(7))>=1536 and int(match.group(9))>=768,match.group(0)
            status=wifi.wait_for(web_port,proc,'/api/status',lambda s:s.get('forwarded_connections')==1)
            assert status['free_heap']+16384>=before['free_heap'],(before['free_heap'],status['free_heap'])
            xlog.flush();assert 'accepted tcp:8.8.8.8:80' in xlogpath.read_text(errors='replace')
            print(json.dumps({'result':'PASS','mode':mode,'bytes_each_direction':duplex.SIZE,'dropped_first_segment':duplex.DROP_ONCE,
                'elapsed_seconds':round(elapsed,3),'aggregate_mbps':round(2*duplex.SIZE*8/elapsed/1e6,4),
                'heap_before':before['free_heap'],'heap_after':status['free_heap'],'minimum_free_heap':int(match.group(2)),'minimum_internal_heap':int(match.group(3)),
                'scope':'simulated Wi-Fi AP/STA; injected downstream IP; host time; no physical RF'}))
        except BaseException:
            log.flush();xlog.flush();print(logpath.read_text(errors='replace')[-9000:]);print(xlogpath.read_text(errors='replace')[-3000:]);raise
        finally:
            for p in (proc,xray):
                if p and p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=5)
                    except subprocess.TimeoutExpired:p.kill();p.wait()


def main():
    with tempfile.TemporaryDirectory(prefix='esp32-wifi-duplex-') as directory:
        for mode in os.environ.get('PROXY_TEST_MODES','TW'):run(mode,Path(directory))


if __name__=='__main__':main()

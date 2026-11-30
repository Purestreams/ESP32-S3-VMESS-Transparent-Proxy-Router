#!/usr/bin/env python3
"""Two injected AP clients share a TCP source port through simulated Wi-Fi."""
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
import espemu_wifi_test as wifi
import qemu_transparent_relay_test as base
import qemu_multi_client_test as multi

BUILD=base.ROOT/os.environ.get('WIFI_TEST_BUILD','build-wifi-inject')
multi.CLIENTS=[socket.inet_aton('192.168.4.3'),socket.inet_aton('192.168.4.4')]
multi.REQUESTS={multi.CLIENTS[0]:b'client-A-request',multi.CLIENTS[1]:b'client-B-request'}
multi.RESPONSES={ip:b'reply:'+payload for ip,payload in multi.REQUESTS.items()}


def run(mode,temp):
    with socket.socket() as s:s.bind(('127.0.0.1',0));web=s.getsockname()[1]
    config={'log':{'loglevel':'warning'},'policy':{'levels':{'0':{'downlinkOnly':30}}},'inbounds':[
        {'listen':'127.0.0.1','port':19001,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]}},
        {'listen':'127.0.0.1','port':19002,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]},'streamSettings':{'network':'ws','wsSettings':{'path':'/vmess'}}}],
        'outbounds':[{'protocol':'freedom','settings':{'redirect':'127.0.0.1:19003','finalRules':[{'action':'allow'}]}}]}
    cfg=temp/'xray.json';cfg.write_text(json.dumps(config));flash=temp/f'{mode}.bin';log=temp/'firmware.log';xlog=temp/'xray.log'
    subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB',
                    '0x0',str(BUILD/'bootloader/bootloader.bin'),'0x8000',str(BUILD/'partition_table/partition-table.bin'),
                    '0x10000',str(BUILD/'esp32_transparent_proxy.bin')],check=True)
    with base.make_listener(19003) as target,base.make_listener(19004) as bridge,log.open('wb') as out,xlog.open('wb') as xo:
        errors=[];worker=threading.Thread(target=multi.service,args=(target,errors),daemon=True);worker.start()
        xray=subprocess.Popen([base.XRAY,'run','-config',str(cfg)],stdout=xo,stderr=subprocess.STDOUT);proc=None
        try:
            proc=subprocess.Popen([wifi.EMU,'--chip','esp32s3','--firmware',str(flash),'--net',f'user,net=10.0.2.0/24,hostfwd=tcp:127.0.0.1:{web}-:80',
                                   '--wifi-ssid','myssid','--wifi-password','mypassword','--wifi-fw-ap-password','','--save-state'],
                                  stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT)
            wifi.wait_for(web,proc,'/api/config',lambda c:True)
            node=dict(wifi.CONFIG,port=19002 if mode=='W' else 19001,transport='ws' if mode=='W' else 'tcp',path='/vmess',host='example.test')
            assert b'Saved' in wifi.request(web,'/api/config',node)
            before=wifi.wait_for(web,proc,'/api/status',lambda s:s.get('sta_connected') and s.get('napt_enabled'),timeout=90)
            assert b'Bridge starting' in wifi.request(web,'/api/test/bridge-start',{})
            with bridge.accept()[0] as c:
                c.sendall(int(time.time()).to_bytes(8,'big'));multi.downstream(c)
            worker.join(10)
            if worker.is_alive() or errors:raise AssertionError(f'target: {errors}')
            deadline=time.monotonic()+10
            while time.monotonic()<deadline:
                out.flush()
                if 'wifi_inject_test: DONE' in log.read_text(errors='replace'):break
                time.sleep(.1)
            else:raise TimeoutError('test bridge did not finish cleanup')
            after=wifi.wait_for(web,proc,'/api/status',lambda s:s.get('forwarded_connections')==2 and s.get('active_connections')==0 and s.get('free_heap',0)+8192>=before['free_heap'],timeout=20)
            if os.environ.get('WIFI_EXPECT_SHARED')=='1':
                shared_count=log.read_text(errors='replace').count('shared_vmess: accepted transparent VMess TCP session')
                assert shared_count==(2 if mode=='T' else 0),shared_count
            xo.flush();assert xlog.read_text(errors='replace').count('accepted tcp:8.8.8.8:80')==2
            print(json.dumps({'mode':mode,'result':'PASS','forwarded':2,'heap_before':before['free_heap'],
                              'heap_after':after['free_heap'],'scope':'two injected AP IP clients; simulated Wi-Fi STA; no physical RF'}),flush=True)
        except BaseException:
            out.flush();xo.flush();print(log.read_text(errors='replace')[-6000:]);print(xlog.read_text(errors='replace')[-3000:]);raise
        finally:
            for p in (proc,xray):
                if p and p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=5)
                    except subprocess.TimeoutExpired:p.kill();p.wait()


def main():
    with tempfile.TemporaryDirectory(prefix='esp32-wifi-multiclient-') as d:
        for mode in ('T','W'):run(mode,Path(d))
if __name__=='__main__':main()

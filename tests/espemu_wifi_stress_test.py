#!/usr/bin/env python3
"""Repeated concurrent relays through the simulated Wi-Fi AP and STA."""
import json
import os
import re
import struct
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
import espemu_wifi_test as wifi
import qemu_transparent_relay_test as base
import qemu_relay_concurrency_test as stress
import qemu_dns_relay_test as dns

ROOT=Path(__file__).resolve().parents[1];BUILD=ROOT/os.environ.get('WIFI_TEST_BUILD','build-wifi-inject')
PSRAM=os.environ.get('WIFI_TEST_PSRAM','')
FLASH_SIZE=os.environ.get('WIFI_TEST_FLASH_SIZE','4MB')
WITH_DNS=os.environ.get('WIFI_STRESS_DNS')=='1'
base.SRC=socket.inet_aton('192.168.4.3')
dns.SRC=base.SRC


def dns_server(listener,errors):
    try:
        for round_no in range(stress.ROUNDS):
            barrier=threading.Barrier(2,timeout=15);workers=[]
            def serve(c):
                try:
                    with c:
                        c.settimeout(15)
                        length=struct.unpack('!H',base.read_exact(c,2))[0]
                        q=base.read_exact(c,length)
                        assert q in (dns.query(0x4000+round_no*2),dns.query(0x4001+round_no*2))
                        barrier.wait()
                        response=dns.answer(q);c.sendall(struct.pack('!H',len(response))+response)
                except BaseException as e:errors.append(e)
            for _ in range(2):
                c,_=listener.accept();t=threading.Thread(target=serve,args=(c,),daemon=True);t.start();workers.append(t)
            for t in workers:t.join(20)
            if any(t.is_alive() for t in workers):raise TimeoutError('DNS target worker stuck')
    except BaseException as e:errors.append(e)


def query_during_relay(c,round_no):
    server=socket.inet_aton('8.8.8.8');expected={}
    for i in range(2):
        port=53000+round_no*2+i;q=dns.query(0x4000+round_no*2+i)
        expected[port]=dns.answer(q);base.send_frame(c,dns.udp_packet(server,port,q))
    while expected:
        n=struct.unpack('!H',base.read_exact(c,2))[0];p=base.read_exact(c,n)
        if p[9]==6:
            ihl=(p[0]&15)*4;flags=p[ihl+13]
            assert not (flags&5) and len(p)==ihl+((p[ihl+12]>>4)*4), 'active relay terminated while DNS pending'
            continue
        source,port,response=dns.parse_udp(p)
        assert source==server and port in expected and response==expected.pop(port)


def run(mode,temp):
    with socket.socket() as s:s.bind(('127.0.0.1',0));web_port=s.getsockname()[1]
    config={'log':{'loglevel':'warning'},'policy':{'levels':{'0':{'downlinkOnly':30}}},'inbounds':[
        {'listen':'127.0.0.1','port':19001,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]}},
        {'listen':'127.0.0.1','port':19002,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]},'streamSettings':{'network':'ws','wsSettings':{'path':'/vmess'}}}],
        'outbounds':[{'protocol':'freedom','settings':{'redirect':'127.0.0.1:19003','finalRules':[{'action':'allow'}]}}]}
    if WITH_DNS:
        config['outbounds'][0]['tag']='http'
        config['outbounds'].append({'tag':'dns','protocol':'freedom','settings':{'redirect':'127.0.0.1:19005','finalRules':[{'action':'allow'}]}})
        config['routing']={'rules':[{'type':'field','ip':['223.5.5.5/32'],'port':'53','outboundTag':'dns'}]}
    cfg=temp/'xray.json';cfg.write_text(json.dumps(config));flash=temp/f'flash-{mode}.bin';logpath=temp/'firmware.log';xlogpath=temp/'xray.log'
    subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size',FLASH_SIZE,'0x0',str(BUILD/'bootloader/bootloader.bin'),'0x8000',str(BUILD/'partition_table/partition-table.bin'),'0x10000',str(BUILD/'esp32_transparent_proxy.bin')],check=True)
    with base.make_listener(19003) as target,base.make_listener(19004) as bridge,base.make_listener(19005) as dns_target,logpath.open('wb') as log,xlogpath.open('wb') as xlog:
        ready=[threading.Semaphore(0) for _ in range(stress.ROUNDS)];release=[threading.Event() for _ in range(stress.ROUNDS)]
        errors=[];abort_ready=threading.Event();abort_done=threading.Event()
        worker=threading.Thread(target=stress.serve,args=(target,ready,release,errors,abort_ready,abort_done),daemon=True);worker.start()
        dns_worker=threading.Thread(target=dns_server,args=(dns_target,errors),daemon=True) if WITH_DNS else None
        if dns_worker:dns_worker.start()
        xray=subprocess.Popen([base.XRAY,'run','-config',str(cfg)],stdout=xlog,stderr=subprocess.STDOUT);proc=None
        try:
            cmd=[wifi.EMU,'--chip','esp32s3','--firmware',str(flash),'--net',f'user,net=10.0.2.0/24,hostfwd=tcp:127.0.0.1:{web_port}-:80','--wifi-ssid','myssid','--wifi-password','mypassword','--wifi-fw-ap-password','configure-me','--save-state']
            if PSRAM:cmd+=['--psram-size',PSRAM]
            proc=subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
            wifi.wait_for(web_port,proc,'/api/config',lambda c:True)
            cfgdata=dict(wifi.CONFIG,port=19002 if mode=='W' else 19001,transport='ws' if mode=='W' else 'tcp',path='/vmess',host='example.test')
            assert b'Saved' in wifi.request(web_port,'/api/config',cfgdata)
            before=wifi.wait_for(web_port,proc,'/api/status',lambda s:s.get('sta_connected') and s.get('napt_enabled'),timeout=90)
            assert b'Bridge starting' in wifi.request(web_port,'/api/test/bridge-start',{})
            bridge.settimeout(30)
            with bridge.accept()[0] as c:
                c.sendall(int(time.time()).to_bytes(8,'big'))
                stress.stress(c,ready,release,abort_ready,abort_done,query_during_relay if WITH_DNS else None)
            worker.join(20)
            if errors or worker.is_alive():raise AssertionError(f'target: {errors}')
            if dns_worker:
                dns_worker.join(20)
                if errors or dns_worker.is_alive():raise AssertionError(f'DNS target: {errors}')
            deadline=time.monotonic()+10;match=None
            while time.monotonic()<deadline:
                log.flush();match=re.search(r'wifi_inject_test: DONE heap_free=(\d+) heap_min=(\d+) internal_min=(\d+) psram_min=(\d+) upload_stack_min=(\d+) upload_read_max=(\d+) relay_stack_min=(\d+) dns_stack_min=(\d+) lwip_stack_min=(\d+)',logpath.read_text(errors='replace'))
                if match:break
                time.sleep(.1)
            if not match:raise TimeoutError('Wi-Fi test bridge did not report heap')
            assert int(match.group(5))>=1536 and int(match.group(6))>0 and int(match.group(7))>=1536 and (not WITH_DNS or int(match.group(8))>=1536) and int(match.group(9))>=768,match.group(0)
            if PSRAM:
                assert 'RX buffer memory=PSRAM' in logpath.read_text(errors='replace'), 'PSRAM was requested but receive buffer was not allocated there'
                assert PSRAM in ('2M','8M'),f'unsupported test PSRAM capacity: {PSRAM}'
                expected_bytes=int(PSRAM[:-1])*1024*1024
                assert int(match.group(4))>=expected_bytes-256*1024,match.group(0)
            expected=stress.ROUNDS*stress.CONNECTIONS+1
            status=wifi.wait_for(web_port,proc,'/api/status',lambda s:s.get('forwarded_connections')==expected)
            assert status['free_heap']+16384>=before['free_heap'],(before['free_heap'],status['free_heap'])
            xlog.flush();assert xlogpath.read_text(errors='replace').count('accepted tcp:8.8.8.8:80')==expected
            if WITH_DNS:assert xlogpath.read_text(errors='replace').count('accepted tcp:223.5.5.5:53')==2*stress.ROUNDS
            print(json.dumps({'mode':mode,'result':'PASS','rounds':stress.ROUNDS,'concurrent':stress.CONNECTIONS,'dns_per_round':2 if WITH_DNS else 0,'forwarded':status['forwarded_connections'],'psram':PSRAM or 'disabled','heap_before':before['free_heap'],'heap_after':status['free_heap'],'minimum_free_heap':int(match.group(2)),'minimum_internal_heap':int(match.group(3)),'minimum_psram_heap':int(match.group(4)),'minimum_upload_stack':int(match.group(5)),'maximum_upload_read':int(match.group(6)),'minimum_relay_stack':int(match.group(7)),'minimum_dns_stack':int(match.group(8)),'minimum_lwip_stack':int(match.group(9)),'scope':'simulated Wi-Fi AP netif and STA; IP injection; host time; no physical RF'}))
        except BaseException:
            log.flush();xlog.flush();print(logpath.read_text(errors='replace')[-9000:]);print(xlogpath.read_text(errors='replace')[-3000:]);raise
        finally:
            for e in release:e.set()
            for p in (proc,xray):
                if p and p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=5)
                    except subprocess.TimeoutExpired:p.kill();p.wait()


def main():
    with tempfile.TemporaryDirectory(prefix='esp32-wifi-stress-') as d:
        for mode in stress.MODES:run(mode,Path(d))
if __name__=='__main__':main()

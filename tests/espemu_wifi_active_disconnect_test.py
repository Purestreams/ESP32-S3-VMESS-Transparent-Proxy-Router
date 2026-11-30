#!/usr/bin/env python3
"""Check active relay resources after a simulated STA disconnection."""
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import time
import espemu_wifi_test as wifi
import qemu_transparent_relay_test as base
import qemu_relay_concurrency_test as stress
import qemu_dns_relay_test as dns
from espemu_shared_backpressure_test import clock_fixture

ROOT=Path(__file__).resolve().parents[1];BUILD=ROOT/os.environ.get('WIFI_TEST_BUILD','build-wifi-inject')
FLASH_SIZE=os.environ.get('WIFI_TEST_FLASH_SIZE','4MB');PSRAM=os.environ.get('WIFI_TEST_PSRAM','')
base.SRC=socket.inet_aton('192.168.4.3')
dns.SRC=base.SRC


def run(mode,temp):
    with socket.socket() as s:s.bind(('127.0.0.1',0));webport=s.getsockname()[1]
    config={'log':{'loglevel':'warning'},'inbounds':[
        {'listen':'127.0.0.1','port':19001,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]}},
        {'listen':'127.0.0.1','port':19002,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]},'streamSettings':{'network':'ws','wsSettings':{'path':'/vmess'}}}],
        'outbounds':[{'protocol':'freedom','settings':{'redirect':'127.0.0.1:19003','finalRules':[{'action':'allow'}]}}]}
    config['outbounds'][0]['tag']='http'
    config['outbounds'].append({'tag':'dns','protocol':'freedom','settings':{'redirect':'127.0.0.1:19005','finalRules':[{'action':'allow'}]}})
    config['routing']={'rules':[{'type':'field','ip':['223.5.5.5/32'],'port':'53','outboundTag':'dns'}]}
    cfg=temp/'xray.json';cfg.write_text(json.dumps(config));flash=temp/f'{mode}.bin';logpath=temp/'firmware.log';xlogpath=temp/'xray.log'
    subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size',FLASH_SIZE,'0x0',str(BUILD/'bootloader/bootloader.bin'),'0x8000',str(BUILD/'partition_table/partition-table.bin'),'0x10000',str(BUILD/'esp32_transparent_proxy.bin')],check=True)
    with clock_fixture() as local_sntp,base.make_listener(19003) as target,base.make_listener(19004) as bridge,base.make_listener(19005) as dns_target,logpath.open('wb') as log,xlogpath.open('wb') as xlog:
        ready=threading.Semaphore(0);release=threading.Event();errors=[]
        def server():
            clients=[]
            try:
                for _ in range(3):
                    c,_=target.accept();c.settimeout(15);clients.append(c)
                    data=b''
                    while b'\r\n\r\n' not in data:
                        part=c.recv(4096)
                        if not part:raise EOFError('target request ended early')
                        data+=part
                    assert data==stress.REQUEST;ready.release()
                release.wait(30)
            except BaseException as e:errors.append(e)
            finally:
                for c in clients:c.close()
        dns_ready=threading.Semaphore(0);dns_release=threading.Event()
        def dns_server():
            clients=[]
            try:
                for _ in range(2):
                    c,_=dns_target.accept();c.settimeout(15);clients.append(c)
                    length=struct.unpack('!H',base.read_exact(c,2))[0]
                    base.read_exact(c,length);dns_ready.release()
                if not dns_release.wait(40):raise TimeoutError('DNS targets not released')
                for c in clients:c.close()
                clients.clear()
                queries=[]
                for _ in range(2):
                    c,_=dns_target.accept();c.settimeout(15);clients.append(c)
                    length=struct.unpack('!H',base.read_exact(c,2))[0]
                    queries.append(base.read_exact(c,length))
                # Do not answer either query until both workers are active.
                for c,q in zip(clients,queries):
                    response=dns.answer(q)
                    c.sendall(struct.pack('!H',len(response))+response)
                for c in clients:c.close()
                clients.clear()
            except BaseException as e:errors.append(e)
            finally:
                for c in clients:c.close()
        worker=threading.Thread(target=server,daemon=True);worker.start()
        dns_worker=threading.Thread(target=dns_server,daemon=True);dns_worker.start()
        xray=subprocess.Popen([base.XRAY,'run','-config',str(cfg)],stdout=xlog,stderr=subprocess.STDOUT);proc=None
        try:
            cmd=[wifi.EMU,'--chip','esp32s3','--firmware',str(flash),'--net',f'user,net=10.0.2.0/24,hostfwd=tcp:127.0.0.1:{webport}-:80','--wifi-ssid','myssid','--wifi-password','mypassword','--wifi-fw-ap-password','','--save-state']
            if PSRAM:cmd+=['--psram-size',PSRAM]
            proc=subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
            wifi.wait_for(webport,proc,'/api/config',lambda c:True)
            node=dict(wifi.CONFIG,port=19002 if mode=='W' else 19001,transport='ws' if mode=='W' else 'tcp',path='/vmess',host='example.test')
            assert b'Saved' in wifi.request(webport,'/api/config',node)
            baseline=wifi.wait_for(webport,proc,'/api/status',lambda s:s.get('sta_connected') and s.get('napt_enabled') and (not local_sntp or s.get('time_synced')),timeout=90)
            assert b'Bridge starting' in wifi.request(webport,'/api/test/bridge-start',{})
            with bridge.accept()[0] as c:
                c.settimeout(20);c.sendall(int(time.time()).to_bytes(8,'big'))
                peers={}
                for i in range(3):
                    port=52000+i;seq=0x20000000+i*4096;peers[port]=seq+1
                    base.send_frame(c,stress.packet(port,seq,0,2))
                while peers:
                    port,remote,ack,flags,data=stress.recv_packet(c)
                    if port not in peers:continue
                    seq=peers.pop(port);assert flags&0x12==0x12 and ack==seq
                    base.send_frame(c,stress.packet(port,seq,remote+1,0x10))
                    base.send_frame(c,stress.packet(port,seq,remote+1,0x18,stress.REQUEST))
                for _ in range(3):assert ready.acquire(timeout=20)
                for i in range(2):base.send_frame(c,dns.udp_packet(socket.inet_aton('8.8.8.8'),53000+i,dns.query(0x4000+i)))
                for _ in range(2):assert dns_ready.acquire(timeout=20), 'DNS worker did not reach target'
                active=wifi.wait_for(webport,proc,'/api/status',lambda s:s.get('forwarded_connections')==3 and s.get('active_connections')==3)
                log.flush();old=logpath.read_text(errors='replace');dis=old.count('wifi_manager: STA disconnected');con=old.count('wifi:connected with myssid')
                assert b'Cycling' in wifi.request(webport,'/api/test/wifi-cycle',{})
                deadline=time.monotonic()+35;restored=None
                while time.monotonic()<deadline:
                    log.flush();text=logpath.read_text(errors='replace')
                    try:s=json.loads(wifi.request(webport,'/api/status'))
                    except (OSError,ValueError):s={}
                    if text.count('wifi_manager: STA disconnected')>dis and text.count('wifi:connected with myssid')>con and s.get('sta_connected') and s.get('active_connections')==0 and s.get('free_heap',0)+20000>=baseline['free_heap']:
                        restored=s;break
                    time.sleep(.25)
                if not restored:raise TimeoutError(f'active relays did not release after reconnect; baseline={baseline}, active={active}, last={s}')
            # Restart only the test bridge; the production gateway stays up.
            release.set();dns_release.set();worker.join(10)
            if worker.is_alive() or errors:raise AssertionError(f'held target: {errors}')
            deadline=time.monotonic()+10
            while time.monotonic()<deadline:
                try:
                    if b'Bridge starting' in wifi.request(webport,'/api/test/bridge-start',{}):break
                except OSError:pass
                time.sleep(.2)
            else:raise TimeoutError('test bridge could not restart')
            next_worker=threading.Thread(target=base.http_service,args=(target,errors),daemon=True);next_worker.start()
            with bridge.accept()[0] as c:
                c.sendall(int(time.time()).to_bytes(8,'big'))
                base.downstream(c,ignore_other_flows=True)
                expected={53010+i:dns.answer(dns.query(0x4100+i)) for i in range(2)}
                for i in range(2):base.send_frame(c,dns.udp_packet(socket.inet_aton('8.8.8.8'),53010+i,dns.query(0x4100+i)))
                while expected:
                    n=struct.unpack('!H',base.read_exact(c,2))[0];packet=base.read_exact(c,n)
                    if packet[9]!=17:continue
                    source,port,response=dns.parse_udp(packet)
                    if port in expected:
                        assert source==socket.inet_aton('8.8.8.8') and response==expected.pop(port)
            dns_worker.join(10)
            if dns_worker.is_alive() or errors:raise AssertionError(f'DNS recovery: {errors}')
            next_worker.join(10)
            if next_worker.is_alive() or errors:raise AssertionError(f'new HTTP target: {errors}')
            after=wifi.wait_for(webport,proc,'/api/status',lambda s:s.get('forwarded_connections')==4 and s.get('active_connections')==0)
            print(json.dumps({'mode':mode,'result':'PASS','baseline_heap':baseline['free_heap'],'active_heap':active['free_heap'],'recovered_heap':restored['free_heap'],
                'baseline_internal':baseline.get('internal_heap_free'),'active_internal':active.get('internal_heap_free'),
                'recovered_internal':restored.get('internal_heap_free'),'recovered_largest':restored.get('internal_heap_largest'),'new_connection_forwarded':after['forwarded_connections']==4,'dns_workers_recovered':2,'scope':'Wi-Fi simulation; three active relays and two held DNS workers at STA disconnect; new HTTP and two concurrent DNS queries after reconnect; no physical RF'}))
        except BaseException:
            log.flush();xlog.flush();print(logpath.read_text(errors='replace')[-9000:]);print(xlogpath.read_text(errors='replace')[-3000:]);raise
        finally:
            release.set();dns_release.set()
            for p in (proc,xray):
                if p and p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=5)
                    except subprocess.TimeoutExpired:p.kill();p.wait()
            worker.join(3);dns_worker.join(3)
            if errors:print(f'target errors: {errors}')


def main():
    with tempfile.TemporaryDirectory(prefix='esp32-active-disconnect-') as d:
        for mode in os.environ.get('PROXY_TEST_MODES','TW'):run(mode,Path(d))
if __name__=='__main__':main()

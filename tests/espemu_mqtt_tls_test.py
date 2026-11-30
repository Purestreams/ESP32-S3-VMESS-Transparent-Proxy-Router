#!/usr/bin/env python3
"""Linux TLS/MQTT client -> TUN -> simulated AP -> VMess -> TLS broker.

Run inside a disposable user/network namespace. Uses a generated, verified
test CA certificate and a deliberately minimal MQTT 3.1.1 broker fixture.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time

import benchmark_tun as tun
import espemu_wifi_test as wifi
import qemu_transparent_relay_test as base
from espemu_shared_backpressure_test import clock_fixture

BUILD=base.ROOT/os.environ.get('WIFI_TEST_BUILD','build-profiles/simulation-nopsram')
OUTPUT=Path(os.environ.get('MQTT_TEST_OUTPUT','docs/simulation-rc/mqtt'))
PSRAM=os.environ.get('WIFI_TEST_PSRAM','')
FLASH_SIZE=os.environ.get('WIFI_TEST_FLASH_SIZE','4MB')
PING_COUNT=int(os.environ.get('MQTT_TEST_PINGS','3'))
CLIENTS=int(os.environ.get('MQTT_TEST_CLIENTS','1'))
ROUNDS=int(os.environ.get('MQTT_TEST_ROUNDS','1'))
PING_INTERVAL=float(os.environ.get('MQTT_TEST_PING_INTERVAL','0.5'))
FILE_BYTES=int(os.environ.get('MQTT_TEST_FILE_BYTES','0'))
HEAP_TRACE=os.environ.get('MQTT_TEST_HEAP_TRACE')=='1'
HEAP_CHECK=os.environ.get('MQTT_TEST_HEAP_CHECK')=='1'
assert 1<=PING_COUNT<=10000
assert 1<=CLIENTS<=12
assert 1<=ROUNDS<=1000
assert 0<=PING_INTERVAL<=55
assert 0<=FILE_BYTES<=8*1024*1024
if FILE_BYTES and ROUNDS!=1: raise SystemExit('HTTPS file download is a single round')

def mqtt_packet(sock,head=None):
    head=head or tun.read_exact(sock,1);length=0;factor=1
    for _ in range(4):
        value=tun.read_exact(sock,1)[0];length+=(value&127)*factor
        if not value&128:break
        factor*=128
    else:raise ValueError('invalid MQTT remaining length')
    if length>65536:raise ValueError('MQTT packet too large')
    return head[0],tun.read_exact(sock,length)

def main():
    OUTPUT.mkdir(parents=True,exist_ok=True)
    shutil.copy2(BUILD/'esp32_transparent_proxy.elf',OUTPUT/'firmware.elf')
    shutil.copy2(BUILD/'esp32_transparent_proxy.bin',OUTPUT/'firmware.bin')
    shutil.copy2(BUILD/'esp32_transparent_proxy.map',OUTPUT/'firmware.map')
    shutil.copy2(BUILD/'config/sdkconfig.h',OUTPUT/'sdkconfig.h')
    config_path=BUILD.parent/f'sdkconfig.{BUILD.name}'
    if not config_path.is_file():raise FileNotFoundError(f'missing corresponding sdkconfig: {config_path}')
    shutil.copy2(config_path,OUTPUT/'sdkconfig')
    hashes={name:hashlib.sha256((OUTPUT/name).read_bytes()).hexdigest() for name in ('firmware.elf','firmware.bin','firmware.map','sdkconfig','sdkconfig.h')}
    (OUTPUT/'artifacts.json').write_text(json.dumps({'sha256':hashes,'build':str(BUILD)},indent=2)+'\n')
    with tempfile.TemporaryDirectory(prefix='esp-mqtt-tls-') as directory:
        temp=Path(directory);cert=temp/'cert.pem';key=temp/'key.pem';flash=temp/'flash.bin';config=temp/'xray.json'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(key),'-out',str(cert),'-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        config.write_text(json.dumps({'log':{'loglevel':'warning'},'inbounds':[{'listen':'127.0.0.1','port':19001,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]}}], 'outbounds':[{'protocol':'freedom','settings':{'redirect':'127.0.0.1:19003','finalRules':[{'action':'allow'}]}}]}))
        subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size',FLASH_SIZE,'0x0',str(BUILD/'bootloader/bootloader.bin'),'0x8000',str(BUILD/'partition_table/partition-table.bin'),'0x10000',str(BUILD/'esp32_transparent_proxy.bin')],check=True,stdout=subprocess.DEVNULL)
        fd=os.open('/dev/net/tun',os.O_RDWR)
        name=fcntl.ioctl(fd,tun.TUNSETIFF,struct.pack('16sH',b'mqtt%d',tun.IFF_TUN|tun.IFF_NO_PI))[:16].split(b'\0',1)[0].decode()
        for args in (['addr','add','192.168.4.3/24','dev',name],['link','set',name,'up'],['route','add','8.8.8.8/32','dev',name]):
            subprocess.run(['ip',*args],check=True)
        with socket.socket() as free:free.bind(('127.0.0.1',0));web=free.getsockname()[1]
        with clock_fixture() as local_sntp,base.make_listener(19003) as target,base.make_listener(19004) as bridge,(OUTPUT/'firmware.log').open('wb') as log,(OUTPUT/'xray.log').open('wb') as xlog:
            errors=[];stop=threading.Event();done=threading.Event();counters={'to_guest':0,'from_guest':0};observed=[]
            def broker():
                workers=[]
                def session(raw):
                    try:
                        with raw,context.wrap_socket(raw,server_side=True) as conn:
                            conn.settimeout(max(90,PING_INTERVAL+30));first=tun.read_exact(conn,1)
                            if first==b'G' and FILE_BYTES:
                                request=first
                                while b'\r\n\r\n' not in request:
                                    request+=tun.read_exact(conn,1)
                                    if len(request)>1024:raise ValueError('HTTP request too large')
                                if request!=b'GET /file HTTP/1.1\r\nHost: localhost\r\n\r\n':raise ValueError('unexpected HTTP request')
                                block=bytes(range(256));data=(block*((FILE_BYTES+255)//256))[:FILE_BYTES]
                                conn.sendall(f'HTTP/1.1 200 OK\r\nContent-Length: {FILE_BYTES}\r\n\r\n'.encode()+data)
                                observed.append('file');return
                            head,body=mqtt_packet(conn,first)
                            if head!=0x10 or not body.startswith(b'\x00\x04MQTT\x04'):raise ValueError('invalid MQTT CONNECT')
                            observed.append('connect');conn.sendall(b'\x20\x02\x00\x00')
                            if mqtt_packet(conn)!=(0x82,b'\x00\x01\x00\x03cmd\x01'):raise ValueError('invalid SUBSCRIBE')
                            conn.sendall(b'\x90\x03\x00\x01\x01')
                            conn.sendall(b'\x32\x09\x00\x03cmd\x00\x02go')
                            if mqtt_packet(conn)!=(0x40,b'\x00\x02'):raise ValueError('invalid control PUBACK')
                            if mqtt_packet(conn)!=(0x30,b'\x00\x06statusok'):raise ValueError('invalid QoS0 status')
                            if mqtt_packet(conn)!=(0x32,b'\x00\x06status\x00\x03ok'):raise ValueError('invalid QoS1 status')
                            conn.sendall(b'\x40\x02\x00\x03');observed.append('qos')
                            for _ in range(PING_COUNT):
                                if mqtt_packet(conn)!=(0xc0,b''):raise ValueError('invalid MQTT PINGREQ')
                                observed.append('ping');conn.sendall(b'\xd0\x00')
                            if mqtt_packet(conn)!=(0xe0,b''):raise ValueError('invalid MQTT DISCONNECT')
                            observed.append('disconnect')
                    except BaseException as exc:errors.append(repr(exc))
                try:
                    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(cert,key)
                    target.settimeout(40)
                    for _ in range(CLIENTS*ROUNDS+(1 if FILE_BYTES else 0)):
                        worker=threading.Thread(target=session,args=(target.accept()[0],),daemon=True);worker.start();workers.append(worker)
                    for worker in workers:worker.join(ROUNDS*(90+PING_COUNT*PING_INTERVAL))
                    if any(worker.is_alive() for worker in workers):raise TimeoutError('MQTT broker worker stuck')
                except BaseException as exc:errors.append(repr(exc))
                finally:done.set()
            thread=threading.Thread(target=broker,daemon=True);thread.start()
            server=subprocess.Popen([base.XRAY,'run','-config',str(config)],stdout=xlog,stderr=subprocess.STDOUT)
            command=[wifi.EMU,'--chip','esp32s3','--firmware',str(flash),'--net',f'user,net=10.0.2.0/24,hostfwd=tcp:127.0.0.1:{web}-:80','--wifi-ssid','myssid','--wifi-password','mypassword','--wifi-fw-ap-password','','--save-state']
            if PSRAM:command+=['--psram-size',PSRAM]
            emulator=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT);pump=None
            integrity_stop=threading.Event();integrity_thread=None
            try:
                wifi.wait_for(web,emulator,'/api/config',lambda _:True)
                assert b'Saved' in wifi.request(web,'/api/config',dict(wifi.CONFIG,port=19001,transport='tcp'))
                before=wifi.wait_for(web,emulator,'/api/status',lambda s:s.get('sta_connected') and s.get('napt_enabled') and (not local_sntp or s.get('time_synced')),timeout=90)
                log.flush();baseline_boots=(OUTPUT/'firmware.log').read_text(errors='replace').count('ESP-ROM:esp32s3-')
                if HEAP_CHECK:
                    def monitor_heap():
                        while not integrity_stop.is_set():
                            try:
                                ok=b'Heap integrity OK' in wifi.request(web,'/api/test/heap-check',{})
                                with (OUTPUT/'integrity.jsonl').open('a') as evidence:
                                    evidence.write(json.dumps({'host_unix':time.time(),'ok':ok})+'\n')
                                if not ok:raise AssertionError('heap integrity endpoint failed')
                            except BaseException as exc:
                                errors.append(repr(exc));return
                            if integrity_stop.wait(60):return
                    integrity_thread=threading.Thread(target=monitor_heap,daemon=True);integrity_thread.start()
                assert b'Bridge starting' in wifi.request(web,'/api/test/bridge-start',{})
                bridge.settimeout(30)
                with bridge.accept()[0] as channel:
                    channel.sendall(int(time.time()).to_bytes(8,'big'))
                    pump=threading.Thread(target=tun.bridge_pump,args=(fd,channel,stop,errors,counters),daemon=True);pump.start()
                    context=ssl.create_default_context(cafile=str(cert));started=time.monotonic();latencies=[];file_hash=[];held=[]
                    def capture_active():
                        sample=json.loads(wifi.request(web,'/api/status'))
                        assert sample.get('active_connections',0)>=CLIENTS+(1 if FILE_BYTES else 0),sample
                        held.append({'active':sample['active_connections'],'internal_heap_free':sample.get('internal_heap_free'),'internal_heap_largest':sample.get('internal_heap_largest')})
                    barrier=threading.Barrier(CLIENTS+(1 if FILE_BYTES else 0),action=capture_active,timeout=30)
                    def start_trace():
                        assert b'Heap trace started' in wifi.request(web,'/api/test/heap-trace',{})
                    closing=threading.Barrier(CLIENTS,action=start_trace,timeout=30) if HEAP_TRACE else None
                    def client(index):
                        try:
                            for round_index in range(ROUNDS):
                                if round_index:
                                    idle=wifi.wait_for(web,emulator,'/api/status',lambda s:s.get('active_connections')==0,timeout=30)
                                    if index==0:held.append({'round':round_index,'active':idle.get('active_connections'),'internal_heap_free':idle.get('internal_heap_free'),'internal_heap_largest':idle.get('internal_heap_largest')})
                                with socket.create_connection(('8.8.8.8',8883),timeout=30) as raw,context.wrap_socket(raw,server_hostname='localhost') as conn:
                                    conn.settimeout(max(90,PING_INTERVAL+30));identity=f'esp32-sim-{index}'.encode();payload=b'\x00\x04MQTT\x04\x02\x00\x3c'+struct.pack('!H',len(identity))+identity
                                    conn.sendall(bytes([0x10,len(payload)])+payload)
                                    assert mqtt_packet(conn)==(0x20,b'\x00\x00')
                                    if round_index==0:barrier.wait()
                                    conn.sendall(b'\x82\x08\x00\x01\x00\x03cmd\x01')
                                    assert mqtt_packet(conn)==(0x90,b'\x00\x01\x01')
                                    assert mqtt_packet(conn)==(0x32,b'\x00\x03cmd\x00\x02go')
                                    conn.sendall(b'\x40\x02\x00\x02')
                                    conn.sendall(b'\x30\x0a\x00\x06statusok')
                                    conn.sendall(b'\x32\x0c\x00\x06status\x00\x03ok')
                                    assert mqtt_packet(conn)==(0x40,b'\x00\x03')
                                    for _ in range(PING_COUNT):
                                        begin=time.monotonic();conn.sendall(b'\xc0\x00');assert mqtt_packet(conn)==(0xd0,b'')
                                        latencies.append(round((time.monotonic()-begin)*1000,3));time.sleep(PING_INTERVAL)
                                    if closing and round_index+1==ROUNDS:closing.wait()
                                    conn.sendall(b'\xe0\x00')
                        except BaseException as exc:errors.append(repr(exc))
                    clients=[threading.Thread(target=client,args=(i,),daemon=True) for i in range(CLIENTS)]
                    def download():
                        try:
                            with socket.create_connection(('8.8.8.8',443),timeout=30) as raw,context.wrap_socket(raw,server_hostname='localhost') as conn:
                                conn.settimeout(90);barrier.wait();conn.sendall(b'GET /file HTTP/1.1\r\nHost: localhost\r\n\r\n')
                                header=b''
                                while not header.endswith(b'\r\n\r\n'):
                                    header+=tun.read_exact(conn,1)
                                    if len(header)>1024:raise ValueError('HTTP response header too large')
                                assert header==f'HTTP/1.1 200 OK\r\nContent-Length: {FILE_BYTES}\r\n\r\n'.encode()
                                data=tun.read_exact(conn,FILE_BYTES);expected=(bytes(range(256))*((FILE_BYTES+255)//256))[:FILE_BYTES]
                                if data!=expected:raise AssertionError('HTTPS file corrupted')
                                file_hash.append(hashlib.sha256(data).hexdigest())
                        except BaseException as exc:errors.append(repr(exc))
                    if FILE_BYTES:clients.append(threading.Thread(target=download,daemon=True))
                    for client_thread in clients:client_thread.start()
                    for client_thread in clients:client_thread.join(ROUNDS*(90+PING_COUNT*PING_INTERVAL))
                    if any(client_thread.is_alive() for client_thread in clients):raise TimeoutError('MQTT client stuck')
                    if not done.wait(15) or errors:raise AssertionError(errors)
                    status=wifi.wait_for(web,emulator,'/api/status',lambda s:s.get('forwarded_connections',0)>=CLIENTS*ROUNDS+(1 if FILE_BYTES else 0) and s.get('active_connections')==0,timeout=30)
                    log.flush();firmware=(OUTPUT/'firmware.log').read_text(errors='replace')
                    if baseline_boots<1 or firmware.count('ESP-ROM:esp32s3-')!=baseline_boots or 'assert failed:' in firmware or 'Guru Meditation Error' in firmware:raise AssertionError('unexpected firmware reboot or panic')
                    assert observed.count('connect')==observed.count('disconnect')==observed.count('qos')==CLIENTS*ROUNDS
                    assert observed.count('ping')==CLIENTS*ROUNDS*PING_COUNT
                    assert not FILE_BYTES or (observed.count('file')==1 and len(file_hash)==1)
                    report={'result':'PASS','scope':'simulated AP IP injection and Wi-Fi; host MQTT 3.1.1 over verified TLS via transparent VMess TCP; not a printer or physical RF','mqtt_connect':observed.count('connect'),'mqtt_ping':observed.count('ping'),'mqtt_qos0_qos1':observed.count('qos'),'mqtt_disconnect':observed.count('disconnect'),'rounds':ROUNDS,'https_file_bytes':FILE_BYTES,'https_file_sha256':file_hash[0] if file_hash else None,'ping_ms':latencies,'duration_seconds':round(time.monotonic()-started,3),'bridge_packets':counters,'held':held,'initial_internal':before.get('internal_heap_free'),'final_internal':status.get('internal_heap_free'),'minimum_internal':status.get('internal_heap_minimum'),'allocation_failed_attempts':status.get('allocation_failed_attempts')}
                    (OUTPUT/'result.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report),flush=True)
            finally:
                integrity_stop.set()
                if integrity_thread:integrity_thread.join(5)
                stop.set()
                if pump:pump.join(3)
                for proc in (emulator,server):
                    if proc.poll() is None:
                        proc.terminate()
                        try:proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:proc.kill();proc.wait()
                os.close(fd)

if __name__=='__main__':main()

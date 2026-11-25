#!/usr/bin/env python3
"""Two AP clients share the same TCP source port and external destination."""
import json
import os
import re
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import time
import qemu_transparent_relay_test as base

CLIENTS=[socket.inet_aton('192.168.4.2'),socket.inet_aton('192.168.4.3')]
PORT=50123
REQUESTS={CLIENTS[0]:b'client-A-request',CLIENTS[1]:b'client-B-request'}
RESPONSES={ip:b'reply:'+payload for ip,payload in REQUESTS.items()}


def packet(client,seq,ack,flags,data=b''):
    tcp=struct.pack('!HHIIBBHHH',PORT,80,seq,ack,5<<4,flags,32768,0,0)+data
    pseudo=client+base.DST+struct.pack('!BBH',0,6,len(tcp))
    tcp=tcp[:16]+struct.pack('!H',base.checksum(pseudo+tcp))+tcp[18:]
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(tcp),123,0x4000,64,6,0,client,base.DST)
    ip=ip[:10]+struct.pack('!H',base.checksum(ip))+ip[12:]
    return ip+tcp


def receive(c):
    size=struct.unpack('!H',base.read_exact(c,2))[0];p=base.read_exact(c,size)
    ihl=(p[0]&15)*4;assert p[0]>>4==4 and p[9]==6 and p[12:16]==base.DST
    assert p[16:20] in CLIENTS and base.checksum(p[:ihl])==0
    tcp=p[ihl:];assert base.checksum(p[12:20]+struct.pack('!BBH',0,6,len(tcp))+tcp)==0
    sp,dp,seq,ack,hlen,flags,_,_,_=struct.unpack('!HHIIBBHHH',tcp[:20])
    assert sp==80 and dp==PORT
    return p[16:20],seq,ack,flags,tcp[(hlen>>4)*4:]


def service(listener,errors):
    workers=[];barrier=threading.Barrier(2,timeout=15)
    def handle(c):
        try:
            with c:
                c.settimeout(15);req=base.read_exact(c,len(REQUESTS[CLIENTS[0]]))
                assert req in REQUESTS.values();barrier.wait();c.sendall(b'reply:'+req)
        except BaseException as exc:errors.append(exc)
    try:
        for _ in CLIENTS:
            c,_=listener.accept();worker=threading.Thread(target=handle,args=(c,),daemon=True);worker.start();workers.append(worker)
        for worker in workers:worker.join(15)
        if any(worker.is_alive() for worker in workers):raise TimeoutError('target worker stuck')
    except BaseException as exc:errors.append(exc)


def downstream(c):
    c.settimeout(20);peers={}
    for i,ip in enumerate(CLIENTS):
        seq=0x10000000+i*0x100000;peers[ip]={'seq':seq+1,'recv':None,'data':bytearray(),'done':False}
        base.send_frame(c,packet(ip,seq,0,2))
    deadline=time.monotonic()+30
    while time.monotonic()<deadline and not all(p['done'] for p in peers.values()):
        ip,seq,ack,flags,data=receive(c);p=peers[ip]
        if p['recv'] is None:
            assert flags&0x12==0x12 and ack==p['seq'] and not data
            p['recv']=seq+1;base.send_frame(c,packet(ip,p['seq'],p['recv'],0x10))
            req=REQUESTS[ip];base.send_frame(c,packet(ip,p['seq'],p['recv'],0x18,req));p['seq']+=len(req)
            base.send_frame(c,packet(ip,p['seq'],p['recv'],0x11));p['seq']+=1
        else:
            assert not flags&4,'unexpected reset'
            if data:
                if seq==p['recv']:p['data'].extend(data);p['recv']+=len(data)
                elif seq>p['recv']:raise AssertionError('out-of-order response')
                base.send_frame(c,packet(ip,p['seq'],p['recv'],0x10))
            if flags&1:
                if seq+len(data)==p['recv']:p['recv']+=1
                base.send_frame(c,packet(ip,p['seq'],p['recv'],0x10));p['done']=True
    assert all(p['done'] and bytes(p['data'])==RESPONSES[ip] for ip,p in peers.items()),peers


def run(mode,flash,temp):
    config={'log':{'loglevel':'warning'},'policy':{'levels':{'0':{'downlinkOnly':30}}},'inbounds':[
        {'listen':'127.0.0.1','port':19001,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]}},
        {'listen':'127.0.0.1','port':19002,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]},'streamSettings':{'network':'ws','wsSettings':{'path':'/vmess'}}}],
        'outbounds':[{'protocol':'freedom','settings':{'redirect':'127.0.0.1:19003','finalRules':[{'action':'allow'}]}}]}
    cfg=temp/'xray.json';cfg.write_text(json.dumps(config));log=temp/'qemu.log';xlog=temp/'xray.log'
    with base.make_listener(19000) as clock,base.make_listener(19003) as target,base.make_listener(19004) as bridge,log.open('wb') as out,xlog.open('wb') as xo:
        errors=[];worker=threading.Thread(target=service,args=(target,errors),daemon=True);worker.start()
        server=subprocess.Popen([base.XRAY,'run','-config',str(cfg)],stdout=xo,stderr=subprocess.STDOUT);qemu=None
        try:
            time.sleep(.3)
            if server.poll() is not None:raise RuntimeError('Xray failed to start')
            qemu=subprocess.Popen([base.QEMU,'-nographic','-machine','esp32s3','-drive',f'file={flash},if=mtd,format=raw','-nic','user,model=open_eth'],stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT)
            with clock.accept()[0] as c:c.sendall(int(time.time()).to_bytes(8,'big')+mode.encode())
            with bridge.accept()[0] as c:
                base.wait_line(log,'relay_test: READY',qemu);downstream(c)
            worker.join(10)
            if errors or worker.is_alive():raise AssertionError(f'target: {errors}')
            base.wait_line(log,'relay_test: DONE',qemu);out.flush();xo.flush()
            line=next(line for line in log.read_text(errors='replace').splitlines() if 'relay_test: DONE' in line)
            m=re.search(r'forwarded=2 heap_before=(\d+) heap_after=(\d+)',line)
            assert m and int(m.group(2))+8192>=int(m.group(1)),line
            assert xlog.read_text(errors='replace').count('accepted tcp:8.8.8.8:80')==2
            print(line);print(f'PASS {mode}: two AP clients, same source port and destination; distinct bidirectional payloads',flush=True)
        except BaseException:
            out.flush();xo.flush();print(log.read_text(errors='replace')[-6000:]);print(xlog.read_text(errors='replace')[-3000:]);raise
        finally:
            for p in (qemu,server):
                if p and p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=5)
                    except subprocess.TimeoutExpired:p.kill();p.wait()


def main():
    with tempfile.TemporaryDirectory(prefix='esp32-multi-client-') as d:
        temp=Path(d)
        for mode in ('T','W'):
            flash=temp/f'{mode}.bin'
            subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB',
                            '0x0',str(base.BUILD/'bootloader/bootloader.bin'),'0x8000',str(base.BUILD/'partition_table/partition-table.bin'),
                            '0x10000',str(base.BUILD/'esp32_transparent_proxy.bin')],check=True)
            run(mode,flash,temp)
if __name__=='__main__':main()

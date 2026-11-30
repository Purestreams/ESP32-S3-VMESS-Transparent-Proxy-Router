#!/usr/bin/env python3
"""Concurrent relays, one rejected excess client, repeated with heap audit."""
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

REQUEST=b'GET /stress HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n'
RESPONSE_BYTES=int(os.environ.get('PROXY_STRESS_RESPONSE_BYTES','1024'))
assert 0 <= RESPONSE_BYTES <= 16384
BODY=bytes(i%251 for i in range(RESPONSE_BYTES))
RESPONSE=f'HTTP/1.1 200 OK\r\nContent-Length: {RESPONSE_BYTES}\r\nConnection: close\r\n\r\n'.encode()+BODY
ROUNDS=int(os.environ.get('PROXY_STRESS_ROUNDS','4'))
CONNECTIONS=int(os.environ.get('PROXY_STRESS_CONNECTIONS','3'))
MODES=os.environ.get('PROXY_STRESS_MODES','TW')
EXPECT_REJECT=os.environ.get('PROXY_STRESS_EXPECT_REJECT','1')=='1'
STOP_ON_FULL=os.environ.get('PROXY_STRESS_STOP_ON_MAPPING_RST')=='1'
RATE=float(os.environ.get('PROXY_STRESS_CONNECTIONS_PER_SECOND','0'))
assert 0<=RATE<=100
class MappingFullRejected(Exception):
    def __init__(self, port, seq, ack, flags, round_no, peers):
        self.port,self.seq,self.ack,self.flags=port,seq,ack,flags
        self.round_no,self.peers=round_no,peers
assert 1 <= ROUNDS <= 10000 and 1 <= CONNECTIONS <= 12 and MODES and set(MODES) <= {'T', 'W'}
base.BUILD=base.ROOT/os.environ.get('PROXY_STRESS_BUILD','build-relay-test')


def packet(port,seq,ack,flags,data=b''):
    tcp=struct.pack('!HHIIBBHHH',port,80,seq,ack,5<<4,flags,32768,0,0)+data
    pseudo=base.SRC+base.DST+struct.pack('!BBH',0,6,len(tcp))
    tcp=tcp[:16]+struct.pack('!H',base.checksum(pseudo+tcp))+tcp[18:]
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(tcp),port,0x4000,64,6,0,base.SRC,base.DST)
    ip=ip[:10]+struct.pack('!H',base.checksum(ip))+ip[12:]
    return ip+tcp


def recv_packet(c):
    n=struct.unpack('!H',base.read_exact(c,2))[0]; p=base.read_exact(c,n)
    ihl=(p[0]&15)*4; assert p[9]==6 and p[12:16]==base.DST and p[16:20]==base.SRC and base.checksum(p[:ihl])==0
    tcp=p[ihl:]; assert base.checksum(base.DST+base.SRC+struct.pack('!BBH',0,6,len(tcp))+tcp)==0
    sp,dp,seq,ack,hlen,flags,window,_,_=struct.unpack('!HHIIBBHHH',tcp[:20]);assert sp==80
    return dp,seq,ack,flags,tcp[(hlen>>4)*4:]


def serve(listener,ready,release,errors,abort_ready,abort_done):
    threads=[]
    def worker(c,index):
        try:
            with c:
                c.settimeout(15); data=b''
                while b'\r\n\r\n' not in data:
                    part=c.recv(4096)
                    if not part: raise EOFError('HTTP request ended early')
                    data+=part
                assert data==REQUEST
                ready[index//CONNECTIONS].release()
                if not release[index//CONNECTIONS].wait(15): raise TimeoutError('test did not release response')
                c.sendall(RESPONSE)
        except BaseException as e: errors.append(e)
    try:
        # Keep the target open after the reset. Xray may defer propagating
        # connection close; the firmware slot must nevertheless be released.
        aborted,_=listener.accept()
        def aborted_worker():
            try:
                with aborted:
                    aborted.settimeout(15); data=b''
                    while b'\r\n\r\n' not in data:
                        part=aborted.recv(4096)
                        if not part: raise EOFError('aborted request incomplete')
                        data+=part
                    assert data==REQUEST
                    abort_ready.set()
                    time.sleep(2)
            except BaseException as e: errors.append(e)
            finally: abort_done.set()
        aborted_thread=threading.Thread(target=aborted_worker,daemon=True);aborted_thread.start()
        for i in range(ROUNDS*CONNECTIONS):
            c,_=listener.accept(); t=threading.Thread(target=worker,args=(c,i),daemon=True);t.start();threads.append(t)
        for t in threads:t.join(timeout=15)
        if any(t.is_alive() for t in threads):raise TimeoutError('HTTP target worker stuck')
    except BaseException as e:errors.append(e)


def stress(c,ready,release,abort_ready,abort_done,on_held=None,on_drained=None):
    c.settimeout(20)
    port=50999; seq=0x30000000
    base.send_frame(c,packet(port,seq,0,2))
    while True:
        dp,rseq,ack,flags,data=recv_packet(c)
        if dp==port:
            assert flags&0x12==0x12 and ack==seq+1
            seq+=1; expected=rseq+1; break
    base.send_frame(c,packet(port,seq,expected,0x10))
    base.send_frame(c,packet(port,seq,expected,0x18,REQUEST));seq+=len(REQUEST)
    if not abort_ready.wait(15):raise TimeoutError('aborted connection did not reach target')
    base.send_frame(c,packet(port,seq,expected,0x14))  # downstream reset
    time.sleep(.5)  # allow the reset to wake and release the firmware slot
    for round_no in range(ROUNDS):
        round_started=time.monotonic()
        peers={}
        for i in range(CONNECTIONS):
            # Reserve distinct ports for all twelve clients plus one excess
            # connection in each round; avoid overlapping the next round.
            # Reuse the port range only after 1000 complete rounds. Pacing
            # must additionally keep reuse beyond the retirement lifetime.
            port=51000+(round_no%1000)*13+i; seq=(0x10000000+round_no*0x10000+i*0x1000)&0xffffffff
            peers[port]={'send':seq+1,'recv':None,'body':bytearray(),'done':False}
            base.send_frame(c,packet(port,seq,0,2))
        while any(p['recv'] is None for p in peers.values()):
            port,seq,ack,flags,data=recv_packet(c)
            if port not in peers:continue
            peer=peers[port]
            if STOP_ON_FULL and flags&4:
                assert flags&0x14==0x14 and seq==0 and ack==peer['send'] and not data,(port,seq,ack,flags)
                raise MappingFullRejected(port,seq,ack,flags,round_no,peers)
            if peer['recv'] is None:
                assert flags&0x12==0x12 and ack==peer['send'] and not data
                peer['recv']=seq+1
                base.send_frame(c,packet(port,peer['send'],peer['recv'],0x10))
                base.send_frame(c,packet(port,peer['send'],peer['recv'],0x18,REQUEST));peer['send']+=len(REQUEST)
                base.send_frame(c,packet(port,peer['send'],peer['recv'],0x11));peer['send']+=1
        for _ in range(CONNECTIONS):
            if not ready[round_no].acquire(timeout=15):raise TimeoutError('target sessions did not arrive')
        if on_held: on_held(c,round_no)
        # While all slots are held open, the excess connection is accepted by
        # lwIP but must not create another VMess session.
        if EXPECT_REJECT:
            extra=51000+(round_no%1000)*13+CONNECTIONS; seq=(0x20000000+round_no*0x10000)&0xffffffff
            base.send_frame(c,packet(extra,seq,0,2)); extra_ack=None; extra_done=False
            extra_deadline=time.monotonic()+20
            while not extra_done:
                if time.monotonic()>extra_deadline: raise TimeoutError(f'round {round_no}: excess connection did not complete')
                port,rseq,ack,flags,data=recv_packet(c)
                if port!=extra:continue
                if extra_ack is None:
                    assert flags&0x12==0x12 and ack==seq+1
                    seq+=1;extra_ack=rseq+1
                    base.send_frame(c,packet(extra,seq,extra_ack,0x10))
                elif flags&4: extra_done=True
                elif flags&1:
                    extra_ack=rseq+1; base.send_frame(c,packet(extra,seq,extra_ack,0x11));seq+=1;extra_done=True
        release[round_no].set()
        while not all(p['done'] for p in peers.values()):
            port,rseq,ack,flags,data=recv_packet(c)
            if port not in peers:continue
            peer=peers[port]
            if flags&4:raise AssertionError(f'reset on active session {port}')
            if data:
                if rseq==peer['recv']:peer['body'].extend(data);peer['recv']+=len(data)
                elif rseq>peer['recv']:raise AssertionError('out-of-order response')
                base.send_frame(c,packet(port,peer['send'],peer['recv'],0x10))
            if flags&1:
                if rseq+len(data)==peer['recv']:peer['recv']+=1
                base.send_frame(c,packet(port,peer['send'],peer['recv'],0x10));peer['done']=True
                assert bytes(peer['body'])==RESPONSE
        if on_drained:on_drained(round_no)
        time.sleep(max(0,CONNECTIONS/RATE-(time.monotonic()-round_started)) if RATE else .2)


def run(mode,flash,config,temp):
    cfg=temp/'stress-xray.json';cfg.write_text(json.dumps(config)); logpath=temp/'stress-qemu.log';xlogpath=temp/'stress-xray.log'
    with base.make_listener(19000) as clock,base.make_listener(19003) as target,base.make_listener(19004) as bridge,logpath.open('wb') as log,xlogpath.open('wb') as xlog:
        ready=[threading.Semaphore(0) for _ in range(ROUNDS)];release=[threading.Event() for _ in range(ROUNDS)];errors=[];abort_ready=threading.Event();abort_done=threading.Event()
        t=threading.Thread(target=serve,args=(target,ready,release,errors,abort_ready,abort_done),daemon=True);t.start()
        xray=subprocess.Popen([base.XRAY,'run','-config',str(cfg)],stdout=xlog,stderr=subprocess.STDOUT);qemu=None
        try:
            time.sleep(.3)
            if xray.poll() is not None:raise RuntimeError(xlogpath.read_text(errors='replace'))
            qemu=subprocess.Popen([base.QEMU,'-nographic','-machine','esp32s3','-drive',f'file={flash},if=mtd,format=raw','-nic','user,model=open_eth'],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
            with clock.accept()[0] as c:c.sendall(int(time.time()).to_bytes(8,'big')+mode.encode())
            with bridge.accept()[0] as c:
                base.wait_line(logpath,'relay_test: READY',qemu);stress(c,ready,release,abort_ready,abort_done)
            t.join(timeout=10);assert not errors and not t.is_alive(),errors
            base.wait_line(logpath,'relay_test: DONE',qemu);log.flush();xlog.flush()
            firmware_log=logpath.read_text(errors='replace')
            states=re.findall(r'proxy_result_after_relay=(\d+)',firmware_log)
            assert states and states[0]=='0',f'downstream abort changed proxy status: {states}'
            line=next(x for x in firmware_log.splitlines() if 'relay_test: DONE' in x)
            assert f'forwarded={ROUNDS*CONNECTIONS+1}' in line,line
            values=dict(x.split('=') for x in line.split() if '=' in x)
            assert int(values['heap_after'])+8192>=int(values['heap_before']),line
            assert xlogpath.read_text(errors='replace').count('accepted tcp:8.8.8.8:80')==ROUNDS*CONNECTIONS+1
            print(line); print(f'PASS {mode}: {ROUNDS} rounds of {CONNECTIONS} concurrent relays; excess rejected, reset released a slot; heap recovered within 8 KiB')
        except BaseException:
            log.flush();xlog.flush();print(logpath.read_text(errors='replace')[-6000:]);print(xlogpath.read_text(errors='replace')[-3000:]);raise
        finally:
            for e in release:e.set()
            for p in (qemu,xray):
                if p and p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=5)
                    except subprocess.TimeoutExpired:p.kill();p.wait()


def main():
    cfg={'log':{'loglevel':'warning'},'policy':{'levels':{'0':{'downlinkOnly':30}}},'inbounds':[
        {'listen':'127.0.0.1','port':19001,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]}},
        {'listen':'127.0.0.1','port':19002,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]},'streamSettings':{'network':'ws','wsSettings':{'path':'/vmess'}}}],
        'outbounds':[{'protocol':'freedom','settings':{'redirect':'127.0.0.1:19003','finalRules':[{'action':'allow'}]}}]}
    with tempfile.TemporaryDirectory(prefix='esp32-stress-') as d:
        temp=Path(d)
        for mode in MODES:
            flash=temp/f'flash-{mode}.bin'
            subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB',
                '0x0',str(base.BUILD/'bootloader/bootloader.bin'),'0x8000',str(base.BUILD/'partition_table/partition-table.bin'),
                '0x10000',str(base.BUILD/'esp32_transparent_proxy.bin')],check=True)
            run(mode,flash,cfg,temp)
if __name__=='__main__':main()

#!/usr/bin/env python3
"""Exercise overlapping upload and download through the transparent relay."""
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

SIZE=int(os.environ.get('PROXY_DUPLEX_BYTES','32768'))
TIMEOUT=float(os.environ.get('PROXY_DUPLEX_TIMEOUT','45'))
DROP_ONCE=os.environ.get('PROXY_DUPLEX_DROP_ONCE')=='1'
SEGMENT=int(os.environ.get('PROXY_DUPLEX_SEGMENT','512'))
WINDOW=int(os.environ.get('PROXY_DUPLEX_WINDOW','2048'))
NODELAY=os.environ.get('PROXY_DUPLEX_NODELAY')=='1'
assert 512 <= SIZE <= 4*1024*1024 and 10 <= TIMEOUT <= 600
assert 128<=SEGMENT<=1400 and SEGMENT<=WINDOW<=8192
assert not DROP_ONCE or (SIZE>SEGMENT and WINDOW>=2*SEGMENT), 'loss test requires at least two in-flight segments'
UPLOAD=bytes((i*7)%251 for i in range(SIZE))
DOWNLOAD=bytes((i*11)%251 for i in range(SIZE))


def target(listener, errors):
    try:
        with listener.accept()[0] as c:
            if NODELAY:c.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
            c.settimeout(20); first=base.read_exact(c,512)
            assert first==UPLOAD[:512]
            done=threading.Event(); write_errors=[]
            def send():
                try:
                    for i in range(0,len(DOWNLOAD),SEGMENT): c.sendall(DOWNLOAD[i:i+SEGMENT])
                except BaseException as e: write_errors.append(e)
                finally: done.set()
            thread=threading.Thread(target=send,daemon=True);thread.start()
            remaining=base.read_exact(c,len(UPLOAD)-512)
            assert remaining==UPLOAD[512:]
            thread.join(20)
            if not done.is_set() or write_errors: raise AssertionError(f'download failed {write_errors}')
    except BaseException as e: errors.append(e)


def downstream(c):
    if NODELAY:c.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
    c.settimeout(20); seq=0x12345678
    base.send_frame(c,base.packet(seq,0,2))
    remote,ack,flags,data=base.receive(c)
    assert flags&0x12==0x12 and ack==seq+1 and not data
    seq+=1; recv=remote+1; acknowledged=seq
    base.send_frame(c,base.packet(seq,recv,0x10))
    sent=0; got=bytearray(); fin=False; sent_fin=False; received_while_uploading=False
    dropped=None; retransmitted=False
    deadline=time.monotonic()+TIMEOUT
    while time.monotonic()<deadline and not fin:
        # Keep in-flight input below the configured synthetic client window.
        while sent<len(UPLOAD) and seq-acknowledged<WINDOW:
            amount=min(SEGMENT,WINDOW-(seq-acknowledged))
            part=UPLOAD[sent:sent+amount]
            packet=base.packet(seq,recv,0x18,part)
            if DROP_ONCE and sent==0:dropped=packet
            else:base.send_frame(c,packet)
            seq+=len(part);sent+=len(part)
        if dropped is not None:
            # Later segments arrived, but the receiver must still acknowledge
            # the missing first byte before the synthetic client retransmits.
            remote,ack,flags,data=base.receive(c)
            assert not data and ack==acknowledged and not (flags&4), (ack,acknowledged,flags)
            time.sleep(.1);base.send_frame(c,dropped);dropped=None;retransmitted=True
        if sent==len(UPLOAD) and not sent_fin:
            base.send_frame(c,base.packet(seq,recv,0x11));seq+=1;sent_fin=True
        try:
            remote,ack,flags,data=base.receive(c)
        except socket.timeout as exc:
            raise TimeoutError(f'duplex stalled: sent={sent}/{len(UPLOAD)} '
                               f'acknowledged={acknowledged} next_seq={seq} '
                               f'received={len(got)}/{len(DOWNLOAD)} '
                               f'sent_fin={sent_fin} received_fin={fin}') from exc
        if flags&4: raise AssertionError('relay reset the full-duplex stream')
        if ack>acknowledged: acknowledged=ack
        if data:
            if remote==recv:
                got.extend(data);recv+=len(data)
                if sent<len(UPLOAD): received_while_uploading=True
            elif remote>recv: raise AssertionError('out-of-order response')
            base.send_frame(c,base.packet(seq,recv,0x10))
        if flags&1:
            if remote+len(data)==recv: recv+=1
            base.send_frame(c,base.packet(seq,recv,0x10));fin=True
    assert fin and sent==len(UPLOAD) and bytes(got)==DOWNLOAD, (fin,sent,len(got))
    assert received_while_uploading, 'target response did not overlap upload'
    assert not DROP_ONCE or retransmitted, 'loss injection was not exercised'


def run(mode,flash,config,temp):
    cfg=temp/'xray.json';cfg.write_text(json.dumps(config));logpath=temp/'qemu.log';xlogpath=temp/'xray.log'
    with base.make_listener(19000) as clock,base.make_listener(19003) as listener,base.make_listener(19004) as bridge,logpath.open('wb') as log,xlogpath.open('wb') as xlog:
        errors=[];worker=threading.Thread(target=target,args=(listener,errors),daemon=True);worker.start()
        xray=subprocess.Popen([base.XRAY,'run','-config',str(cfg)],stdout=xlog,stderr=subprocess.STDOUT);qemu=None
        try:
            time.sleep(.3)
            if xray.poll() is not None: raise RuntimeError(xlogpath.read_text(errors='replace'))
            qemu=subprocess.Popen([base.QEMU,'-nographic','-machine','esp32s3','-drive',f'file={flash},if=mtd,format=raw','-nic','user,model=open_eth'],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
            with clock.accept()[0] as c:c.sendall(int(time.time()).to_bytes(8,'big')+mode.encode())
            with bridge.accept()[0] as c:
                base.wait_line(logpath,'relay_test: READY',qemu);started=time.monotonic();downstream(c);elapsed=time.monotonic()-started
            worker.join(10)
            if errors or worker.is_alive():raise AssertionError(f'target: {errors}')
            base.wait_line(logpath,'relay_test: DONE',qemu);log.flush();xlog.flush()
            assert 'accepted tcp:8.8.8.8:80' in xlogpath.read_text(errors='replace')
            line=next(line for line in logpath.read_text(errors='replace').splitlines() if 'relay_test: DONE' in line)
            m=re.search(r'heap_before=(\d+) heap_after=(\d+)',line)
            assert m and int(m.group(2))+8192>=int(m.group(1)),line
            stack=re.search(r'upload_stack_min=(\d+) upload_read_max=(\d+)',line)
            assert stack and int(stack.group(1))>=1536 and int(stack.group(2))>0,line
            relay=re.search(r'relay_stack_min=(\d+)',line)
            assert relay and int(relay.group(1))>=1536,line
            print(line)
            print(f'PASS {mode}: {SIZE} bytes in each direction in {elapsed:.3f}s, with response received before upload completed; heap recovered within 8 KiB'+('; dropped first upload segment and retransmitted' if DROP_ONCE else ''))
            print(f'PARAMS segment={SEGMENT} window={WINDOW} nodelay={int(NODELAY)}')
        except BaseException:
            log.flush();xlog.flush();print(logpath.read_text(errors='replace')[-6000:]);print(xlogpath.read_text(errors='replace')[-3000:]);print(f'target errors={errors!r} alive={worker.is_alive()}');raise
        finally:
            for p in (qemu,xray):
                if p and p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=5)
                    except subprocess.TimeoutExpired:p.kill();p.wait()


def main():
    config={'log':{'loglevel':'warning'},'policy':{'levels':{'0':{'downlinkOnly':120}}},'inbounds':[
        {'listen':'127.0.0.1','port':19001,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]}},
        {'listen':'127.0.0.1','port':19002,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]},'streamSettings':{'network':'ws','wsSettings':{'path':'/vmess'}}}],
        'outbounds':[{'protocol':'freedom','settings':{'redirect':'127.0.0.1:19003','finalRules':[{'action':'allow'}]}}]}
    with tempfile.TemporaryDirectory(prefix='esp32-duplex-') as d:
        temp=Path(d)
        for mode in os.environ.get('PROXY_TEST_MODES','TW'):
            flash=temp/f'flash-{mode}.bin'
            subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB','0x0',str(base.BUILD/'bootloader/bootloader.bin'),'0x8000',str(base.BUILD/'partition_table/partition-table.bin'),'0x10000',str(base.BUILD/'esp32_transparent_proxy.bin')],check=True)
            run(mode,flash,config,temp)
if __name__=='__main__':main()

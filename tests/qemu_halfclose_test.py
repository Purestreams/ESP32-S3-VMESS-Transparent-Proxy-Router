#!/usr/bin/env python3
"""Target ends response first; downstream continues sending through VMess."""
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
import qemu_transparent_relay_test as base

DELAY=float(os.environ.get('PROXY_TEST_HALFCLOSE_DELAY','2'))
LATE=b'client data after receiving EOF'


def target_server(listener,ready,finished,errors):
    try:
        with listener.accept()[0] as c:
            c.settimeout(DELAY+25)
            c.sendall(b'hello'); c.shutdown(socket.SHUT_WR);ready.set()
            data=b''
            while len(data)<len(LATE):
                chunk=c.recv(1024)
                if not chunk:break
                data+=chunk
            assert data==LATE,(data,LATE)
            finished.set()
    except BaseException as e:errors.append(e);finished.set()


def downstream(c,ready,finished,errors):
    c.settimeout(max(20,DELAY+20));seq=0x44112233
    base.send_frame(c,base.packet(seq,0,2));remote,ack,flags,data=base.receive(c)
    assert flags&0x12==0x12 and ack==seq+1 and not data
    seq+=1;expected=remote+1;base.send_frame(c,base.packet(seq,expected,0x10))
    if not ready.wait(15):raise TimeoutError('target not connected')
    body=bytearray();fin=False;end=time.monotonic()+20
    while time.monotonic()<end and not fin:
        remote,_,flags,data=base.receive(c)
        if flags&4:raise AssertionError('downstream reset before EOF')
        if data:
            if remote==expected:body.extend(data);expected+=len(data)
            elif remote>expected:raise AssertionError('out of order')
            base.send_frame(c,base.packet(seq,expected,0x10))
        if flags&1:
            if remote+len(data)==expected:expected+=1
            base.send_frame(c,base.packet(seq,expected,0x10));fin=True
    assert fin and body==b'hello'
    time.sleep(DELAY)
    base.send_frame(c,base.packet(seq,expected,0x18,LATE));seq+=len(LATE)
    base.send_frame(c,base.packet(seq,expected,0x11));seq+=1
    if not finished.wait(15):raise TimeoutError('late data did not reach target')
    assert not errors,errors


def run(mode,flash,config,temp):
    cfg=temp/'xray.json';cfg.write_text(json.dumps(config));qlog=temp/'qemu.log';xlog=temp/'xray.log'
    with base.make_listener(19000) as clock,base.make_listener(19003) as target,base.make_listener(19004) as bridge,qlog.open('wb') as out,xlog.open('wb') as xo:
        ready=threading.Event();finished=threading.Event();errors=[]
        t=threading.Thread(target=target_server,args=(target,ready,finished,errors),daemon=True);t.start()
        xray=subprocess.Popen([base.XRAY,'run','-config',str(cfg)],stdout=xo,stderr=subprocess.STDOUT);qemu=None
        try:
            time.sleep(.3)
            if xray.poll() is not None:raise RuntimeError(xlog.read_text(errors='replace'))
            qemu=subprocess.Popen([base.QEMU,'-nographic','-machine','esp32s3','-drive',f'file={flash},if=mtd,format=raw','-nic','user,model=open_eth'],stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT)
            with clock.accept()[0] as c:c.sendall(int(time.time()).to_bytes(8,'big')+mode.encode())
            with bridge.accept()[0] as c:
                base.wait_line(qlog,'relay_test: READY',qemu);downstream(c,ready,finished,errors)
            t.join(timeout=5); assert not t.is_alive() and not errors,errors
            base.wait_line(qlog,'relay_test: DONE',qemu);out.flush()
            print(next(x for x in qlog.read_text(errors='replace').splitlines() if 'relay_test: DONE' in x))
            print(f'PASS {mode}: target FIN received; client uploaded after {DELAY}s')
        except BaseException:
            out.flush();xo.flush();print(qlog.read_text(errors='replace')[-6000:]);print(xlog.read_text(errors='replace')[-3000:]);raise
        finally:
            for p in (qemu,xray):
                if p and p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=5)
                    except subprocess.TimeoutExpired:p.kill();p.wait()


def main():
    config={'log':{'loglevel':'warning'},'policy':{'levels':{'0':{'uplinkOnly':120,'downlinkOnly':120}}},'inbounds':[
        {'listen':'127.0.0.1','port':19001,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]}},
        {'listen':'127.0.0.1','port':19002,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]},'streamSettings':{'network':'ws','wsSettings':{'path':'/vmess'}}}],
        'outbounds':[{'protocol':'freedom','settings':{'redirect':'127.0.0.1:19003','finalRules':[{'action':'allow'}]}}]}
    with tempfile.TemporaryDirectory(prefix='esp32-halfclose-') as d:
        temp=Path(d)
        for mode in os.environ.get('PROXY_TEST_MODES','TW'):
            flash=temp/f'flash-{mode}.bin'
            subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB','0x0',str(base.BUILD/'bootloader/bootloader.bin'),'0x8000',str(base.BUILD/'partition_table/partition-table.bin'),'0x10000',str(base.BUILD/'esp32_transparent_proxy.bin')],check=True)
            run(mode,flash,config,temp)
if __name__=='__main__':main()

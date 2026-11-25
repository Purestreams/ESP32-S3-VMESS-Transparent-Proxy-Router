#!/usr/bin/env python3
"""Test TCP DNS retry to AP address through the transparent VMess relay."""
import json
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import time
import qemu_transparent_relay_test as base
import qemu_dns_relay_test as dns

base.DST=socket.inet_aton('192.168.4.1'); base.DST_PORT=53
q=dns.query(0x2468); response=dns.large_answer(q)
base.REQUEST=struct.pack('!H',len(q))+q
base.RESPONSE=struct.pack('!H',len(response))+response

def server(listener,errors):
    try:
        with listener.accept()[0] as c:
            c.settimeout(10); n=struct.unpack('!H',base.read_exact(c,2))[0]
            assert base.read_exact(c,n)==q
            c.sendall(base.RESPONSE)
    except BaseException as e: errors.append(e)

def run(mode,flash,config,temp):
    cfg=temp/'fallback-xray.json';cfg.write_text(json.dumps(config)); logpath=temp/'fallback-qemu.log'; xlogpath=temp/'fallback-xray.log'
    with base.make_listener(19000) as clock,base.make_listener(19003) as target,base.make_listener(19004) as bridge,logpath.open('wb') as log,xlogpath.open('wb') as xlog:
        errors=[]; worker=threading.Thread(target=server,args=(target,errors),daemon=True);worker.start()
        xray=subprocess.Popen([base.XRAY,'run','-config',str(cfg)],stdout=xlog,stderr=subprocess.STDOUT);qemu=None
        try:
            time.sleep(.3)
            if xray.poll() is not None: raise RuntimeError(xlogpath.read_text(errors='replace'))
            qemu=subprocess.Popen([base.QEMU,'-nographic','-machine','esp32s3','-drive',f'file={flash},if=mtd,format=raw','-nic','user,model=open_eth'],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
            with clock.accept()[0] as c:c.sendall(int(time.time()).to_bytes(8,'big')+mode.encode())
            with bridge.accept()[0] as c:
                base.wait_line(logpath,'relay_test: READY',qemu);base.downstream(c)
            worker.join(timeout=5); assert not errors and not worker.is_alive(),errors
            base.wait_line(logpath,'relay_test: DONE',qemu);xlog.flush()
            assert f'accepted tcp:{dns.RESOLVER}:53' in xlogpath.read_text(errors='replace')
            print(f'PASS {mode}: DNS TCP to 192.168.4.1 intercepted, tunnel targeted resolver, full response returned')
        except BaseException:
            log.flush();xlog.flush();print(logpath.read_text(errors='replace')[-6000:]);print(xlogpath.read_text(errors='replace')[-3000:]);raise
        finally:
            for p in (qemu,xray):
                if p and p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=5)
                    except subprocess.TimeoutExpired:p.kill();p.wait()

def main():
    config={'log':{'loglevel':'warning'},'inbounds':[
        {'listen':'127.0.0.1','port':19001,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]}},
        {'listen':'127.0.0.1','port':19002,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]},'streamSettings':{'network':'ws','wsSettings':{'path':'/vmess'}}}],
        'outbounds':[{'protocol':'freedom','settings':{'redirect':'127.0.0.1:19003','finalRules':[{'action':'allow'}]}}]}
    with tempfile.TemporaryDirectory(prefix='esp32-dns-fallback-') as d:
        temp=Path(d)
        for mode in ('T','W'):
            flash=temp/f'flash-{mode}.bin'
            subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB',
                '0x0',str(base.BUILD/'bootloader/bootloader.bin'),'0x8000',str(base.BUILD/'partition_table/partition-table.bin'),
                '0x10000',str(base.BUILD/'esp32_transparent_proxy.bin')],check=True)
            run(mode,flash,config,temp)
if __name__=='__main__':main()

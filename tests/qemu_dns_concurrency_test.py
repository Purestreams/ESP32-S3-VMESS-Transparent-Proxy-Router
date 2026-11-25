#!/usr/bin/env python3
"""A stalled DNS-over-TCP query must not block a second downstream client."""
import json
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import time
import qemu_dns_relay_test as dns
import qemu_transparent_relay_test as base


def run(mode, flash, config, temp):
    cfg=temp/'xray.json'; cfg.write_text(json.dumps(config))
    logpath=temp/'qemu.log'; xlogpath=temp/'xray.log'
    first_received=threading.Event(); release_first=threading.Event(); errors=[]
    with base.make_listener(19000) as clock,base.make_listener(19003) as target,base.make_listener(19004) as bridge,logpath.open('wb') as log,xlogpath.open('wb') as xlog:
        target.settimeout(20)
        def server():
            workers=[]
            def serve(c):
                try:
                    with c:
                        c.settimeout(15)
                        length=struct.unpack('!H',base.read_exact(c,2))[0]
                        query=base.read_exact(c,length)
                        if query[:2]==b'\x10\x01':
                            first_received.set()
                            if not release_first.wait(12): raise TimeoutError('first request not released')
                        elif query[:2]!=b'\x10\x02': raise AssertionError('unexpected query')
                        response=dns.answer(query)
                        c.sendall(struct.pack('!H',len(response))+response)
                except BaseException as e: errors.append(e)
            try:
                for _ in range(2):
                    c,_=target.accept(); worker=threading.Thread(target=serve,args=(c,),daemon=True);worker.start();workers.append(worker)
                for worker in workers: worker.join(15)
                if any(worker.is_alive() for worker in workers): raise TimeoutError('DNS worker still running')
            except BaseException as e: errors.append(e)
        worker=threading.Thread(target=server,daemon=True);worker.start()
        xray=subprocess.Popen([base.XRAY,'run','-config',str(cfg)],stdout=xlog,stderr=subprocess.STDOUT);qemu=None
        try:
            time.sleep(.3)
            if xray.poll() is not None: raise RuntimeError(xlogpath.read_text(errors='replace'))
            qemu=subprocess.Popen([base.QEMU,'-nographic','-machine','esp32s3','-drive',f'file={flash},if=mtd,format=raw','-nic','user,model=open_eth'],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
            with clock.accept()[0] as c: c.sendall(int(time.time()).to_bytes(8,'big')+mode.encode())
            with bridge.accept()[0] as c:
                c.settimeout(8);base.wait_line(logpath,'relay_test: READY',qemu)
                upstream=socket.inet_aton('8.8.8.8');q1=dns.query(0x1001);q2=dns.query(0x1002)
                base.send_frame(c,dns.udp_packet(upstream,52101,q1))
                if not first_received.wait(8): raise TimeoutError('first query did not reach target')
                base.send_frame(c,dns.udp_packet(upstream,52102,q2))
                assert dns.recv_udp(c)==(upstream,52102,dns.answer(q2)), 'second query did not complete independently'
                release_first.set()
                assert dns.recv_udp(c)==(upstream,52101,dns.answer(q1))
            worker.join(15)
            if errors or worker.is_alive(): raise AssertionError(f'DNS target: {errors}')
            base.wait_line(logpath,'relay_test: DONE',qemu);xlog.flush()
            assert xlogpath.read_text(errors='replace').count('accepted tcp:223.5.5.5:53')==2
            print(next(line for line in logpath.read_text(errors='replace').splitlines() if 'relay_test: DONE' in line))
            print(f'PASS {mode}: second DNS query completed while first upstream was stalled')
        except BaseException:
            log.flush();xlog.flush();print(logpath.read_text(errors='replace')[-6000:]);print(xlogpath.read_text(errors='replace')[-3000:]);raise
        finally:
            release_first.set()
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
    with tempfile.TemporaryDirectory(prefix='esp32-dns-concurrent-') as d:
        temp=Path(d)
        for mode in ('T','W'):
            flash=temp/f'flash-{mode}.bin'
            subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB',
                '0x0',str(base.BUILD/'bootloader/bootloader.bin'),'0x8000',str(base.BUILD/'partition_table/partition-table.bin'),
                '0x10000',str(base.BUILD/'esp32_transparent_proxy.bin')],check=True)
            run(mode,flash,config,temp)
if __name__=='__main__':main()

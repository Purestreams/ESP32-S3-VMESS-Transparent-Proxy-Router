#!/usr/bin/env python3
"""Repeated mismatched DNS replies must release workers and recover."""
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import time

import qemu_dns_relay_test as dns
import qemu_transparent_relay_test as base

FAILURES=40


def run(mode,flash,temp):
    config={'log':{'loglevel':'warning'},'inbounds':[
        {'listen':'127.0.0.1','port':19001,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]}},
        {'listen':'127.0.0.1','port':19002,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]},
         'streamSettings':{'network':'ws','wsSettings':{'path':'/vmess'}}}],
        'outbounds':[{'protocol':'freedom','settings':{'redirect':'127.0.0.1:19003','finalRules':[{'action':'allow'}]}}]}
    cfg=temp/'xray.json';cfg.write_text(json.dumps(config));logpath=temp/'qemu.log';serverlog=temp/'xray.log'
    with base.make_listener(19000) as clock,base.make_listener(19003) as target,base.make_listener(19004) as bridge,logpath.open('wb') as log,serverlog.open('wb') as xlog:
        seen=threading.Semaphore(0);errors=[]
        def serve():
            try:
                for i in range(FAILURES+1):
                    with target.accept()[0] as c:
                        c.settimeout(15)
                        length=struct.unpack('!H',base.read_exact(c,2))[0]
                        q=base.read_exact(c,length)
                        assert q==dns.query(0x4000+i)
                        response=dns.answer(q)
                        if i<FAILURES:response=bytes([response[0]^1])+response[1:]
                        c.sendall(struct.pack('!H',len(response))+response)
                        seen.release()
            except BaseException as exc:errors.append(exc);seen.release()
        worker=threading.Thread(target=serve,daemon=True);worker.start()
        server=subprocess.Popen([base.XRAY,'run','-config',str(cfg)],stdout=xlog,stderr=subprocess.STDOUT);qemu=None
        try:
            time.sleep(.3)
            if server.poll() is not None:raise RuntimeError(serverlog.read_text(errors='replace'))
            qemu=subprocess.Popen([base.QEMU,'-nographic','-machine','esp32s3','-drive',f'file={flash},if=mtd,format=raw',
                                   '-nic','user,model=open_eth'],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
            with clock.accept()[0] as c:c.sendall(int(time.time()).to_bytes(8,'big')+mode.encode())
            with bridge.accept()[0] as c:
                c.settimeout(20);base.wait_line(logpath,'relay_test: READY',qemu)
                address=socket.inet_aton('8.8.8.8')
                for i in range(FAILURES+1):
                    q=dns.query(0x4000+i);base.send_frame(c,dns.udp_packet(address,52000+i,q))
                    if not seen.acquire(timeout=15):raise TimeoutError(f'query {i} not received')
                    if errors:raise AssertionError(errors)
                    if i<FAILURES:time.sleep(.1)
                source,port,response=dns.recv_udp(c)
                assert (source,port,response)==(address,52000+FAILURES,dns.answer(dns.query(0x4000+FAILURES)))
                c.settimeout(1)
                try:dns.recv_udp(c);raise AssertionError('mismatched DNS response leaked')
                except socket.timeout:pass
            worker.join(timeout=5)
            assert not worker.is_alive() and not errors,errors
            base.wait_line(logpath,'relay_test: DONE',qemu);log.flush();xlog.flush()
            firmware_log=logpath.read_text(errors='replace')
            if os.environ.get('PROXY_TEST_REQUIRE_REF')=='1':
                assert 'external reference RX pbufs enabled' in firmware_log
            line=next(x for x in firmware_log.splitlines() if 'relay_test: DONE' in x)
            values=dict(x.split('=') for x in line.split() if '=' in x)
            assert int(values['heap_after'])+8192>=int(values['heap_before']),line
            assert serverlog.read_text(errors='replace').count(f'accepted tcp:{dns.RESOLVER}:53')==FAILURES+1
            print(line)
            print(f'PASS {mode}: {FAILURES} mismatched DNS replies dropped, next query succeeded; heap recovered within 8 KiB')
        except BaseException:
            log.flush();xlog.flush();print(logpath.read_text(errors='replace')[-6000:]);print(serverlog.read_text(errors='replace')[-3000:]);raise
        finally:
            for p in (qemu,server):
                if p and p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=5)
                    except subprocess.TimeoutExpired:p.kill();p.wait()


def main():
    with tempfile.TemporaryDirectory(prefix='esp32-dns-failure-soak-') as directory:
        temp=Path(directory)
        for mode in ('T','W'):
            flash=temp/f'flash-{mode}.bin'
            subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB',
                '0x0',str(base.BUILD/'bootloader/bootloader.bin'),'0x8000',str(base.BUILD/'partition_table/partition-table.bin'),
                '0x10000',str(base.BUILD/'esp32_transparent_proxy.bin')],check=True)
            run(mode,flash,temp)


if __name__=='__main__':main()

#!/usr/bin/env python3
"""Fill DNS workers and queue, then verify bounded drops and recovery."""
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


def run(mode,flash,config,temp):
    cfg=temp/'xray.json';cfg.write_text(json.dumps(config))
    logpath=temp/'qemu.log';xlogpath=temp/'xray.log'
    with base.make_listener(19000) as clock,base.make_listener(19003) as target,base.make_listener(19004) as bridge,logpath.open('wb') as log,xlogpath.open('wb') as xlog:
        first=threading.Semaphore(0);release=threading.Event();errors=[];seen=[];guard=threading.Lock()
        def serve(c):
            try:
                with c:
                    c.settimeout(20);length=struct.unpack('!H',base.read_exact(c,2))[0]
                    q=base.read_exact(c,length);ident=int.from_bytes(q[:2],'big')
                    with guard:seen.append(ident)
                    if ident in (0x2000,0x2001):
                        first.release()
                        if not release.wait(15):raise TimeoutError('held DNS requests not released')
                    response=dns.answer(q);c.sendall(struct.pack('!H',len(response))+response)
            except BaseException as e:errors.append(e)
        def server():
            workers=[]
            try:
                for _ in range(11):
                    c,_=target.accept();t=threading.Thread(target=serve,args=(c,),daemon=True);t.start();workers.append(t)
                for t in workers:t.join(20)
                if any(t.is_alive() for t in workers):raise TimeoutError('DNS workers stuck')
            except BaseException as e:errors.append(e)
        worker=threading.Thread(target=server,daemon=True);worker.start()
        xray=subprocess.Popen([base.XRAY,'run','-config',str(cfg)],stdout=xlog,stderr=subprocess.STDOUT);qemu=None
        try:
            time.sleep(.3)
            if xray.poll() is not None:raise RuntimeError(xlogpath.read_text(errors='replace'))
            qemu=subprocess.Popen([base.QEMU,'-nographic','-machine','esp32s3','-drive',f'file={flash},if=mtd,format=raw','-nic','user,model=open_eth'],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
            with clock.accept()[0] as c:c.sendall(int(time.time()).to_bytes(8,'big')+mode.encode())
            with bridge.accept()[0] as c:
                c.settimeout(20);base.wait_line(logpath,'relay_test: READY',qemu)
                address=socket.inet_aton('8.8.8.8')
                for i in range(2):base.send_frame(c,dns.udp_packet(address,52000+i,dns.query(0x2000+i)))
                for _ in range(2):
                    if not first.acquire(timeout=10):raise TimeoutError('both DNS workers did not start')
                for i in range(2,14):base.send_frame(c,dns.udp_packet(address,52000+i,dns.query(0x2000+i)))
                # The bridge queues packets asynchronously. A TTL-expired
                # marker is handled by lwIP after the earlier queue attempts;
                # its ICMP reply proves they were processed before release.
                base.send_frame(c,dns.udp_packet(address,52200,dns.query(0x4000),ttl=1))
                n=struct.unpack('!H',base.read_exact(c,2))[0];marker=base.read_exact(c,n)
                ihl=(marker[0]&15)*4
                assert marker[9]==1 and marker[12:16]==socket.inet_aton('192.168.4.1') and marker[16:20]==base.SRC
                assert marker[ihl:ihl+2]==b'\x0b\x00' and base.checksum(marker[:ihl])==0 and base.checksum(marker[ihl:])==0
                release.set()
                expected={52000+i:dns.answer(dns.query(0x2000+i)) for i in range(10)}
                while expected:
                    source,port,response=dns.recv_udp(c)
                    assert source==address and port in expected and response==expected.pop(port)
                q=dns.query(0x3000);base.send_frame(c,dns.udp_packet(address,52100,q))
                assert dns.recv_udp(c)==(address,52100,dns.answer(q))
                c.settimeout(1)
                try:dns.recv_udp(c);raise AssertionError('queue overflow query unexpectedly returned')
                except socket.timeout:pass
            worker.join(20)
            if errors or worker.is_alive():raise AssertionError(f'DNS target: {errors}')
            assert set(seen)=={0x2000+i for i in range(10)}|{0x3000},seen
            base.wait_line(logpath,'relay_test: DONE',qemu);log.flush();xlog.flush()
            line=next(x for x in logpath.read_text(errors='replace').splitlines() if 'relay_test: DONE' in x)
            values=dict(x.split('=') for x in line.split() if '=' in x)
            assert int(values['heap_after'])+8192>=int(values['heap_before']),line
            assert xlogpath.read_text(errors='replace').count('accepted tcp:223.5.5.5:53')==11
            print(line);print(f'PASS {mode}: 2 held DNS workers, 8 queued, 4 dropped, subsequent DNS succeeded; heap recovered within 8 KiB')
        except BaseException:
            log.flush();xlog.flush();print(logpath.read_text(errors='replace')[-6000:]);print(xlogpath.read_text(errors='replace')[-3000:]);raise
        finally:
            release.set()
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
    with tempfile.TemporaryDirectory(prefix='esp32-dns-queue-') as d:
        temp=Path(d)
        for mode in ('T','W'):
            flash=temp/f'flash-{mode}.bin'
            subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB',
                '0x0',str(base.BUILD/'bootloader/bootloader.bin'),'0x8000',str(base.BUILD/'partition_table/partition-table.bin'),
                '0x10000',str(base.BUILD/'esp32_transparent_proxy.bin')],check=True)
            run(mode,flash,config,temp)


if __name__=='__main__':main()

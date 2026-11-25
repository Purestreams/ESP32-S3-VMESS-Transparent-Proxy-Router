#!/usr/bin/env python3
"""Transparent HTTP and DNS through an unmodified sing-box VMess server."""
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
import qemu_dns_relay_test as dns

SING_BOX=os.environ.get('SING_BOX','sing-box')


def run(mode,flash,temp):
    inbound={'type':'vmess','listen':'127.0.0.1','listen_port':19002 if mode=='W' else 19001,
             'users':[{'name':'test','uuid':base.UUID,'alterId':0}]}
    if mode=='W':inbound['transport']={'type':'ws','path':'/vmess'}
    config={'log':{'level':'info'},'inbounds':[inbound],
            'outbounds':[{'type':'direct','tag':'direct'},{'type':'block','tag':'block'}],
            'route':{'rules':[{'ip_cidr':['8.8.8.8/32'],'port':[80],'action':'route','outbound':'direct',
                               'override_address':'127.0.0.1','override_port':19003},
                              {'ip_cidr':['223.5.5.5/32'],'port':[53],'action':'route','outbound':'direct',
                               'override_address':'127.0.0.1','override_port':19005}], 'final':'block'}}
    cfg=temp/'sing.json';cfg.write_text(json.dumps(config));subprocess.run([SING_BOX,'check','-c',str(cfg)],check=True)
    log=temp/'firmware.log';server_log=temp/'server.log'
    with base.make_listener(19000) as clock,base.make_listener(19003) as http,base.make_listener(19004) as bridge,base.make_listener(19005) as dns_target,log.open('wb') as out,server_log.open('wb') as server_out:
        errors=[]
        def dns_service():
            try:
                with dns_target.accept()[0] as c:
                    c.settimeout(15);length=struct.unpack('!H',base.read_exact(c,2))[0]
                    q=base.read_exact(c,length);assert q==dns.query(0x1234)
                    response=dns.answer(q);c.sendall(struct.pack('!H',len(response))+response)
            except BaseException as e:errors.append(e)
        workers=[threading.Thread(target=base.http_service,args=(http,errors),daemon=True),threading.Thread(target=dns_service,daemon=True)]
        for worker in workers:worker.start()
        server=subprocess.Popen([SING_BOX,'run','-c',str(cfg)],stdout=server_out,stderr=subprocess.STDOUT);qemu=None
        try:
            time.sleep(.3)
            if server.poll() is not None:raise RuntimeError('sing-box exited')
            qemu=subprocess.Popen([base.QEMU,'-nographic','-machine','esp32s3','-drive',f'file={flash},if=mtd,format=raw','-nic','user,model=open_eth'],stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT)
            with clock.accept()[0] as c:c.sendall(int(time.time()).to_bytes(8,'big')+mode.encode())
            with bridge.accept()[0] as c:
                c.settimeout(20);base.wait_line(log,'relay_test: READY',qemu)
                server_addr=socket.inet_aton('8.8.8.8');q=dns.query(0x1234)
                base.send_frame(c,dns.udp_packet(server_addr,52001,q))
                assert dns.recv_udp(c)==(server_addr,52001,dns.answer(q))
                base.downstream(c,induce_loss=mode=='T')
            for worker in workers:worker.join(10)
            if errors or any(w.is_alive() for w in workers):raise AssertionError(f'targets failed: {errors}')
            base.wait_line(log,'relay_test: DONE',qemu);out.flush();server_out.flush()
            text=server_log.read_text(errors='replace')
            assert '223.5.5.5:53' in text and '8.8.8.8:80' in text,text[-3000:]
            line=next(line for line in log.read_text(errors='replace').splitlines() if 'relay_test: DONE' in line)
            match=re.search(r'forwarded=1 heap_before=(\d+) heap_after=(\d+)',line)
            assert match and int(match.group(2))+8192>=int(match.group(1)),line
            print(line)
            print(f'PASS {mode}: unmodified sing-box; DNS-over-TCP and 5000-byte HTTP request/4096-byte response',flush=True)
        except BaseException:
            out.flush();server_out.flush();print(log.read_text(errors='replace')[-6000:]);print(server_log.read_text(errors='replace')[-3000:]);raise
        finally:
            for p in (qemu,server):
                if p and p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=5)
                    except subprocess.TimeoutExpired:p.kill();p.wait()


def main():
    with tempfile.TemporaryDirectory(prefix='esp32-singbox-proxy-') as d:
        temp=Path(d)
        for mode in ('T','W'):
            flash=temp/f'{mode}.bin'
            subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB',
                            '0x0',str(base.BUILD/'bootloader/bootloader.bin'),'0x8000',str(base.BUILD/'partition_table/partition-table.bin'),
                            '0x10000',str(base.BUILD/'esp32_transparent_proxy.bin')],check=True)
            run(mode,flash,temp)
if __name__=='__main__':main()

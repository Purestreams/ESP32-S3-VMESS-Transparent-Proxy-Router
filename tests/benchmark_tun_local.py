#!/usr/bin/env python3
"""Measure Linux TCP -> TUN bridge -> local QEMU lwIP TCP, without relay."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

import benchmark_tun as tunbench
import qemu_transparent_relay_test as base

ROOT=Path(__file__).resolve().parents[1]
BLOCK=bytes(i%251 for i in range(4096))


def run(trial,size,tun,output,capture=False):
    payload=(BLOCK*((size+len(BLOCK)-1)//len(BLOCK)))[:size]
    with tempfile.TemporaryDirectory(prefix='esp32-local-tun-') as directory:
        flash=Path(directory)/'flash.bin';logpath=output/f'local-{trial}.log'
        subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB',
            '0x0',str(base.BUILD/'bootloader/bootloader.bin'),'0x8000',str(base.BUILD/'partition_table/partition-table.bin'),
            '0x10000',str(base.BUILD/'esp32_transparent_proxy.bin')],check=True,stdout=subprocess.DEVNULL)
        with base.make_listener(19000) as clock,base.make_listener(19004) as bridge,logpath.open('wb') as log:
            errors=[];stop=threading.Event();counts={'to_guest':0,'from_guest':0};pump=None
            command=[base.QEMU,'-nographic','-machine','esp32s3','-drive',f'file={flash},if=mtd,format=raw',
                '-nic','user,id=bench0,model=open_eth']
            if capture:command+=['-object',f'filter-dump,id=benchtrace,netdev=bench0,file={output / f"local-{trial}.pcap"}']
            qemu=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
            try:
                with clock.accept()[0] as c:c.sendall(int(time.time()).to_bytes(8,'big')+b'T')
                with bridge.accept()[0] as c:
                    base.wait_line(logpath,'relay_test: READY',qemu);base.wait_line(logpath,'network_benchmark: READY',qemu)
                    pump=threading.Thread(target=tunbench.bridge_pump,args=(tun,c,stop,errors,counts),daemon=True);pump.start()
                    with socket.create_connection(('192.168.4.1',19010),timeout=30) as client:
                        client.settimeout(tunbench.IO_TIMEOUT);client.sendall(struct.pack('!cI',b'B',size));started=time.monotonic();send_errors=[]
                        def send():
                            try:client.sendall(payload);client.shutdown(socket.SHUT_WR)
                            except BaseException as exc:send_errors.append(exc)
                        sender=threading.Thread(target=send,daemon=True);sender.start()
                        response=tunbench.read_exact(client,size);sender.join(120)
                        if sender.is_alive() or send_errors:raise AssertionError(f'sender: {send_errors}')
                        if response!=payload:raise AssertionError('download mismatch')
                        if client.recv(1)!=b'':raise AssertionError('unexpected trailing response')
                        elapsed=time.monotonic()-started
                    if errors:raise AssertionError(f'TUN bridge: {errors}')
                    stop.set();pump.join(3)
                base.wait_line(logpath,'relay_test: DONE',qemu);log.flush()
                text=logpath.read_text(errors='replace')
                if f'network_benchmark: DUPLEX PASS bytes={size}' not in text or 'duplex transfer failed' in text:
                    raise AssertionError('local target did not verify the complete upload')
                line=next(x for x in text.splitlines() if 'relay_test: DONE' in x)
                metrics=dict(x.split('=') for x in line.split() if '=' in x)
                if int(metrics['forwarded'])!=0:raise AssertionError('local service was redirected')
                if int(metrics['heap_after'])+8192<int(metrics['heap_before']):raise AssertionError(line)
                return {'trial':trial,'bytes_each_direction':size,'seconds':round(elapsed,6),
                        'aggregate_mbps':round(2*size*8/elapsed/1e6,4),'heap_before':int(metrics['heap_before']),
                        'heap_after':int(metrics['heap_after']),'heap_min':int(metrics['heap_min']),
                        'tun_packets':counts,'log':logpath.name}
            finally:
                stop.set()
                if pump:pump.join(3)
                if qemu.poll() is None:
                    qemu.terminate()
                    try:qemu.wait(timeout=5)
                    except subprocess.TimeoutExpired:qemu.kill();qemu.wait()


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--bytes',type=int,default=262144);parser.add_argument('--repeats',type=int,default=3)
    parser.add_argument('--output',type=Path,required=True);parser.add_argument('--capture',action='store_true');parser.add_argument('--inside-netns',action='store_true');args=parser.parse_args()
    if not 1024<=args.bytes<=4*1024*1024 or not 1<=args.repeats<=20:parser.error('invalid bytes or repeats')
    if not args.inside_netns:
        cmd=['unshare','--user','--map-root-user','--net',sys.executable,str(Path(__file__).resolve()),
            '--bytes',str(args.bytes),'--repeats',str(args.repeats),'--output',str(args.output.resolve()),'--inside-netns']
        if args.capture:cmd.append('--capture')
        raise SystemExit(subprocess.run(cmd,cwd=ROOT,env=os.environ.copy()).returncode)
    args.output.mkdir(parents=True,exist_ok=True);subprocess.run(['ip','link','set','lo','up'],check=True)
    tun=os.open('/dev/net/tun',os.O_RDWR)
    name=fcntl.ioctl(tun,tunbench.TUNSETIFF,struct.pack('16sH',b'proxytun%d',tunbench.IFF_TUN|tunbench.IFF_NO_PI))[:16].split(b'\0',1)[0].decode()
    subprocess.run(['ip','addr','add','192.168.4.2/24','dev',name],check=True)
    subprocess.run(['ip','link','set','dev',name,'mtu','1500','up'],check=True)
    report={'scope':'Linux TCP -> TUN -> synthetic QEMU AP interface -> local QEMU lwIP TCP; no redirect or VMess',
            'bytes_each_direction':args.bytes,'repeats':args.repeats,'cases':[],
            'firmware_sha256':hashlib.sha256((base.BUILD/'esp32_transparent_proxy.bin').read_bytes()).hexdigest()}
    try:
        for trial in range(1,args.repeats+1):
            row=run(trial,args.bytes,tun,args.output,args.capture);report['cases'].append(row)
            (args.output/'local.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(row),flush=True)
    finally:os.close(tun)


if __name__=='__main__':main()

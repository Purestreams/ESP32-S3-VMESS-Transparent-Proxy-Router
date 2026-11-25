#!/usr/bin/env python3
"""Host loopback and QEMU raw TCP baselines; not a Wi-Fi benchmark."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import time

import qemu_transparent_relay_test as base

ROOT=Path(__file__).resolve().parents[1]
BUILD=ROOT/os.environ.get('PROXY_BENCHMARK_BUILD','build-network-benchmark')
PATTERN=bytes(i%251 for i in range(4096))


def read_exact(c,n):
    data=bytearray()
    while len(data)<n:
        part=c.recv(n-len(data))
        if not part:raise EOFError('benchmark stream closed early')
        data.extend(part)
    return bytes(data)


def host_target(listener,count,errors):
    try:
        for _ in range(count):
            with listener.accept()[0] as c:
                c.settimeout(30);mode,size=struct.unpack('!cI',read_exact(c,5))
                for offset in range(0,size,len(PATTERN)):
                    block=PATTERN[:min(len(PATTERN),size-offset)]
                    if mode==b'U':assert read_exact(c,len(block))==block
                    else:assert mode==b'D';c.sendall(block)
                if mode==b'U':c.sendall(b'OK')
    except BaseException as exc:errors.append(exc)


def transfer(port,mode,size):
    with socket.create_connection(('127.0.0.1',port),timeout=30) as c:
        c.settimeout(30);c.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
        started=time.monotonic();c.sendall(struct.pack('!cI',mode.encode(),size))
        for offset in range(0,size,len(PATTERN)):
            block=PATTERN[:min(len(PATTERN),size-offset)]
            if mode=='U':c.sendall(block)
            else:assert read_exact(c,len(block))==block
        if mode=='U':assert read_exact(c,2)==b'OK'
        elapsed=time.monotonic()-started
    return {'direction':'host-to-target' if mode=='U' else 'target-to-host',
            'bytes':size,'seconds':round(elapsed,6),'mbps':round(size*8/elapsed/1e6,4)}


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--bytes',type=int,default=1048576);parser.add_argument('--repeats',type=int,default=3)
    parser.add_argument('--capture',action='store_true',help='Capture the emulated Ethernet packets in the output directory')
    parser.add_argument('--output',type=Path,required=True);args=parser.parse_args()
    if not 1<=args.bytes<=16*1024*1024 or not 1<=args.repeats<=20:parser.error('invalid bytes or repeats')
    args.output.mkdir(parents=True,exist_ok=True)
    results={'scope':'host loopback and QEMU OpenCores raw TCP; not Wi-Fi, NAT or VMess',
             'bytes':args.bytes,'repeats':args.repeats,'cases':[]}
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);listener.bind(('127.0.0.1',0));listener.listen(4);listener.settimeout(30)
        port=listener.getsockname()[1];errors=[]
        thread=threading.Thread(target=host_target,args=(listener,2*args.repeats,errors),daemon=True);thread.start()
        for mode in ('U','D'):
            for i in range(args.repeats):
                row=dict(case='host-loopback',trial=i+1,**transfer(port,mode,args.bytes));results['cases'].append(row);print(json.dumps(row),flush=True)
        thread.join(10)
        if errors or thread.is_alive():raise RuntimeError(f'host target failed: {errors}')
    with tempfile.TemporaryDirectory(prefix='esp32-raw-bench-') as td:
        temp=Path(td);flash=temp/'flash.bin';logpath=args.output/'qemu-serial.log'
        subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB',
            '0x0',str(BUILD/'bootloader/bootloader.bin'),'0x8000',str(BUILD/'partition_table/partition-table.bin'),
            '0x10000',str(BUILD/'esp32_transparent_proxy.bin')],check=True)
        results['firmware_sha256']=hashlib.sha256((BUILD/'esp32_transparent_proxy.bin').read_bytes()).hexdigest()
        with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
        with logpath.open('wb') as log:
            command=[base.QEMU,'-nographic','-machine','esp32s3','-drive',f'file={flash},if=mtd,format=raw',
                '-nic',f'user,id=bench0,model=open_eth,hostfwd=tcp:127.0.0.1:{port}-:{19010}']
            if args.capture:command+=['-object',f'filter-dump,id=benchtrace,netdev=bench0,file={args.output / "qemu-net.pcap"}']
            proc=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
            try:
                base.wait_line(logpath,'network_benchmark: READY',proc,timeout=60)
                for mode in ('U','D'):
                    for i in range(args.repeats):
                        row=dict(case='qemu-raw-tcp',trial=i+1,**transfer(port,mode,args.bytes));results['cases'].append(row);print(json.dumps(row),flush=True)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:proc.kill();proc.wait()
    (args.output/'network.json').write_text(json.dumps(results,indent=2)+'\n')


if __name__=='__main__':main()

#!/usr/bin/env python3
"""Full-duplex relay benchmark using a real Linux TCP stack over a TUN bridge.

Runs in a disposable user/network namespace. It uses the QEMU test-only IP
bridge, not physical Wi-Fi. Payloads are verified in both directions.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

import qemu_transparent_relay_test as base

ROOT=Path(__file__).resolve().parents[1]
TUNSETIFF=0x400454ca
IFF_TUN=0x0001
IFF_NO_PI=0x1000
IO_TIMEOUT=float(os.environ.get('PROXY_BENCH_IO_TIMEOUT','120'))
if not 10<=IO_TIMEOUT<=600:raise ValueError('invalid PROXY_BENCH_IO_TIMEOUT')


def read_exact(c,n):
    buf=bytearray()
    while len(buf)<n:
        part=c.recv(min(65536,n-len(buf)))
        if not part:raise EOFError(f'stream closed after {len(buf)}/{n} bytes')
        buf.extend(part)
    return bytes(buf)


def target(listener,upload,download,errors,done):
    try:
        with listener.accept()[0] as c:
            c.settimeout(120);head=read_exact(c,512)
            if head!=upload[:512]:raise AssertionError('upload prefix mismatch')
            send_errors=[]
            def send():
                try:c.sendall(download)
                except BaseException as exc:send_errors.append(exc)
            sender=threading.Thread(target=send,daemon=True);sender.start()
            if read_exact(c,len(upload)-512)!=upload[512:]:raise AssertionError('upload mismatch')
            sender.join(120)
            if sender.is_alive() or send_errors:raise AssertionError(f'download sender: {send_errors}')
    except BaseException as exc:errors.append(exc)
    finally:done.set()


def bridge_pump(tun,conn,stop,errors,counters):
    buf=bytearray()
    try:
        while not stop.is_set():
            readable,_,_=select.select([tun,conn],[],[],.2)
            if tun in readable:
                packet=os.read(tun,1600)
                if packet and packet[0]>>4==4:
                    conn.sendall(struct.pack('!H',len(packet))+packet);counters['to_guest']+=1
            if conn in readable:
                part=conn.recv(65536)
                if not part:break
                buf.extend(part)
                while len(buf)>=2:
                    n=struct.unpack('!H',buf[:2])[0]
                    if not 20<=n<=1600:raise ValueError(f'invalid bridge length {n}')
                    if len(buf)<n+2:break
                    packet=bytes(buf[2:n+2]);del buf[:n+2]
                    if os.write(tun,packet)!=len(packet):raise OSError('short TUN write')
                    counters['from_guest']+=1
    except BaseException as exc:
        if not stop.is_set():errors.append(exc)


def run(mode,trial,size,tun,output,raw=False,require_profile=False,capture=False,host_nodelay=False):
    upload=bytes((i*7)%251 for i in range(size));download=bytes((i*11)%251 for i in range(size))
    config={'log':{'loglevel':'warning'},'policy':{'levels':{'0':{'downlinkOnly':120}}},'inbounds':[
        {'listen':'127.0.0.1','port':19001,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]}},
        {'listen':'127.0.0.1','port':19002,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]},
         'streamSettings':{'network':'ws','wsSettings':{'path':'/vmess'}}}],
        'outbounds':[{'protocol':'freedom','settings':{'redirect':'127.0.0.1:19003','finalRules':[{'action':'allow'}]}}]}
    with tempfile.TemporaryDirectory(prefix='esp32-tun-bench-') as directory:
        temp=Path(directory);cfg=temp/'xray.json';cfg.write_text(json.dumps(config));flash=temp/'flash.bin'
        logfile=output/f'tun-{mode}-{trial}.log';xlogfile=output/f'tun-{mode}-{trial}-xray.log'
        subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB',
            '0x0',str(base.BUILD/'bootloader/bootloader.bin'),'0x8000',str(base.BUILD/'partition_table/partition-table.bin'),
            '0x10000',str(base.BUILD/'esp32_transparent_proxy.bin')],check=True,stdout=subprocess.DEVNULL)
        with base.make_listener(19000) as clock,base.make_listener(19003) as listener,base.make_listener(19004) as bridge,logfile.open('wb') as log,xlogfile.open('wb') as xlog:
            errors=[];done=threading.Event();target_thread=threading.Thread(target=target,args=(listener,upload,download,errors,done),daemon=True);target_thread.start()
            server=None if raw else subprocess.Popen([base.XRAY,'run','-config',str(cfg)],stdout=xlog,stderr=subprocess.STDOUT);qemu=None
            stop=threading.Event();counters={'to_guest':0,'from_guest':0};pump=None
            try:
                time.sleep(.3)
                if server and server.poll() is not None:raise RuntimeError('Xray failed to start')
                command=[base.QEMU,'-nographic','-machine','esp32s3','-drive',f'file={flash},if=mtd,format=raw',
                    '-nic','user,id=bench0,model=open_eth']
                if capture:command+=['-object',f'filter-dump,id=benchtrace,netdev=bench0,file={output / f"tun-{mode}-{trial}.pcap"}']
                qemu=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
                with clock.accept()[0] as c:c.sendall(int(time.time()).to_bytes(8,'big')+mode.encode())
                with bridge.accept()[0] as c:
                    if host_nodelay:c.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
                    base.wait_line(logfile,'relay_test: READY',qemu)
                    pump=threading.Thread(target=bridge_pump,args=(tun,c,stop,errors,counters),daemon=True);pump.start()
                    with socket.create_connection(('8.8.8.8',80),timeout=30) as client:
                        client.settimeout(IO_TIMEOUT);started=time.monotonic();send_errors=[]
                        def send():
                            try:client.sendall(upload);client.shutdown(socket.SHUT_WR)
                            except BaseException as exc:send_errors.append(exc)
                        sender=threading.Thread(target=send,daemon=True);sender.start()
                        response=read_exact(client,len(download));sender.join(120)
                        if sender.is_alive() or send_errors:raise AssertionError(f'client sender: {send_errors}')
                        if response!=download:raise AssertionError('download mismatch')
                        if client.recv(1)!=b'':raise AssertionError('unexpected trailing response')
                        elapsed=time.monotonic()-started
                    if not done.wait(10) or errors:raise AssertionError(f'target/bridge: {errors}')
                    stop.set();pump.join(3)
                base.wait_line(logfile,'relay_test: DONE',qemu);log.flush();xlog.flush()
                text=logfile.read_text(errors='replace');line=next(x for x in text.splitlines() if 'relay_test: DONE' in x)
                metrics=dict(x.split('=') for x in line.split() if '=' in x)
                bridge_lines=[x for x in text.splitlines() if 'bridge_stats:' in x]
                if len(bridge_lines)!=1:raise AssertionError('missing bridge drop counters')
                bridge_stats={k:int(v) for k,v in (token.split('=',1) for token in bridge_lines[0].split() if '=' in token)}
                if int(metrics['heap_after'])+8192<int(metrics['heap_before']):raise AssertionError(line)
                if not raw and 'accepted tcp:8.8.8.8:80' not in xlogfile.read_text(errors='replace'):raise AssertionError('target not logged')
                profiles=[x for x in text.splitlines() if 'relay_profile:' in x]
                if len(profiles)>1 or (require_profile and len(profiles)!=1):raise AssertionError(f'expected one relay profile, got {profiles}')
                profile={k:int(v) for k,v in (token.split('=',1) for token in profiles[0].split() if '=' in token)} if profiles else None
                if profile and (profile['upload_bytes']!=size or profile['download_bytes']!=size):raise AssertionError(profile)
                return {'mode':mode,'trial':trial,'bytes_each_direction':size,'seconds':round(elapsed,6),
                        'aggregate_mbps':round(2*size*8/elapsed/1e6,4),'heap_before':int(metrics['heap_before']),
                        'heap_after':int(metrics['heap_after']),'heap_min':int(metrics['heap_min']),
                        'relay_profile':profile,'bridge_stats':bridge_stats,'tun_packets':counters,'host_bridge_nodelay':host_nodelay,'log':logfile.name,'xray_log':xlogfile.name}
            except BaseException:
                print(f'FAILED mode={mode} trial={trial} tun_packets={counters} errors={errors!r}',flush=True);raise
            finally:
                stop.set()
                if pump:pump.join(3)
                for p in (qemu,server):
                    if p and p.poll() is None:
                        p.terminate()
                        try:p.wait(timeout=5)
                        except subprocess.TimeoutExpired:p.kill();p.wait()


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--bytes',type=int,default=262144);parser.add_argument('--repeats',type=int,default=3)
    parser.add_argument('--output',type=Path,required=True);parser.add_argument('--raw',action='store_true');parser.add_argument('--require-profile',action='store_true');parser.add_argument('--capture',action='store_true');parser.add_argument('--host-bridge-nodelay',action='store_true');parser.add_argument('--inside-netns',action='store_true');args=parser.parse_args()
    if not 1024<=args.bytes<=4*1024*1024 or not 1<=args.repeats<=20:parser.error('invalid bytes or repeats')
    if not args.inside_netns:
        cmd=['unshare','--user','--map-root-user','--net',sys.executable,str(Path(__file__).resolve()),
             '--bytes',str(args.bytes),'--repeats',str(args.repeats),'--output',str(args.output.resolve()),'--inside-netns']
        if args.raw:cmd.append('--raw')
        if args.require_profile:cmd.append('--require-profile')
        if args.capture:cmd.append('--capture')
        if args.host_bridge_nodelay:cmd.append('--host-bridge-nodelay')
        raise SystemExit(subprocess.run(cmd,cwd=ROOT,env=os.environ.copy()).returncode)
    args.output.mkdir(parents=True,exist_ok=True)
    subprocess.run(['ip','link','set','lo','up'],check=True)
    tun=os.open('/dev/net/tun',os.O_RDWR)
    name=fcntl.ioctl(tun,TUNSETIFF,struct.pack('16sH',b'proxytun%d',IFF_TUN|IFF_NO_PI))[:16].split(b'\0',1)[0].decode()
    subprocess.run(['ip','addr','add','192.168.4.2/24','dev',name],check=True)
    subprocess.run(['ip','link','set','dev',name,'mtu','1500','up'],check=True)
    subprocess.run(['ip','route','add','8.8.8.8/32','dev',name],check=True)
    report={'scope':('Linux TCP -> TUN -> QEMU redirect -> test-only raw TCP -> local target; no real Wi-Fi' if args.raw else
                     'Linux TCP -> TUN -> QEMU redirect -> firmware VMess -> local Xray; no real Wi-Fi'),
            'bytes_each_direction':args.bytes,'repeats':args.repeats,'cases':[],
            'firmware_sha256':hashlib.sha256((base.BUILD/'esp32_transparent_proxy.bin').read_bytes()).hexdigest()}
    try:
        for mode in (('R',) if args.raw else ('T','W')):
            for trial in range(1,args.repeats+1):
                row=run(mode,trial,args.bytes,tun,args.output,args.raw,args.require_profile,args.capture,args.host_bridge_nodelay);report['cases'].append(row)
                (args.output/'tun.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(row),flush=True)
    finally:os.close(tun)


if __name__=='__main__':main()

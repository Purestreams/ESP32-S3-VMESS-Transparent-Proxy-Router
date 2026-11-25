#!/usr/bin/env python3
"""QEMU direct VMess full-duplex baseline without the synthetic AP bridge."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import threading
import time

import benchmark_tun
import qemu_transparent_relay_test as base

ROOT=Path(__file__).resolve().parents[1]
BUILD=ROOT/os.environ.get('PROXY_DIRECT_BENCH_BUILD','build-direct-vmess-benchmark')


def run(mode,trial,size,output):
    upload=bytes((i*7)%251 for i in range(size));download=bytes((i*11)%251 for i in range(size))
    config={'log':{'loglevel':'warning'},'policy':{'levels':{'0':{'downlinkOnly':120}}},'inbounds':[
        {'listen':'127.0.0.1','port':19001,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]}},
        {'listen':'127.0.0.1','port':19002,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]},
         'streamSettings':{'network':'ws','wsSettings':{'path':'/vmess'}}}],
        'outbounds':[{'protocol':'freedom','settings':{'redirect':'127.0.0.1:19003','finalRules':[{'action':'allow'}]}}]}
    with tempfile.TemporaryDirectory(prefix='esp32-direct-vmess-') as directory:
        temp=Path(directory);cfg=temp/'xray.json';cfg.write_text(json.dumps(config));flash=temp/'flash.bin'
        logfile=output/f'direct-{mode}-{trial}.log';xlogfile=output/f'direct-{mode}-{trial}-xray.log'
        subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB',
            '0x0',str(BUILD/'bootloader/bootloader.bin'),'0x8000',str(BUILD/'partition_table/partition-table.bin'),
            '0x10000',str(BUILD/'esp32_transparent_proxy.bin')],check=True,stdout=subprocess.DEVNULL)
        with base.make_listener(19000) as clock,base.make_listener(19003) as listener,base.make_listener(19004) as control,logfile.open('wb') as log,xlogfile.open('wb') as xlog:
            errors=[];done=threading.Event();worker=threading.Thread(target=benchmark_tun.target,args=(listener,upload,download,errors,done),daemon=True);worker.start()
            server=subprocess.Popen([base.XRAY,'run','-config',str(cfg)],stdout=xlog,stderr=subprocess.STDOUT);qemu=None
            try:
                time.sleep(.3)
                if server.poll() is not None:raise RuntimeError('Xray failed to start')
                qemu=subprocess.Popen([base.QEMU,'-nographic','-machine','esp32s3','-drive',f'file={flash},if=mtd,format=raw',
                    '-nic','user,model=open_eth'],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
                with clock.accept()[0] as c:c.sendall(int(time.time()).to_bytes(8,'big')+mode.encode()+size.to_bytes(4,'big'))
                with control.accept()[0] as c:
                    c.settimeout(120);started=time.monotonic();c.sendall(b'G')
                    if benchmark_tun.read_exact(c,1)!=b'D':raise AssertionError('invalid completion marker')
                    elapsed=time.monotonic()-started
                if not done.wait(10) or errors:raise AssertionError(f'target: {errors}')
                base.wait_line(logfile,'vmess_benchmark: CLEAN',qemu);log.flush();xlog.flush()
                text=logfile.read_text(errors='replace');line=next(x for x in text.splitlines() if 'vmess_benchmark: PASS' in x)
                values={k:int(v) for k,v in re.findall(r'(bytes|elapsed_us|write_us|read_us|heap_before|heap_after|heap_min)=(\d+)',line)}
                clean=next(x for x in text.splitlines() if 'vmess_benchmark: CLEAN' in x)
                values.update({k:int(v) for k,v in re.findall(r'(heap_before_open|heap_after_close)=(\d+)',clean)})
                if values['heap_after_close']+8192<values['heap_before_open']:raise AssertionError(clean)
                if values.get('bytes')!=size:raise AssertionError(line)
                if 'accepted tcp:8.8.8.8:80' not in xlogfile.read_text(errors='replace'):raise AssertionError('target not logged')
                return {'mode':mode,'trial':trial,'bytes_each_direction':size,'seconds':round(elapsed,6),
                        'aggregate_mbps':round(2*size*8/elapsed/1e6,4),'device_metrics':values,
                        'log':logfile.name,'xray_log':xlogfile.name}
            finally:
                for p in (qemu,server):
                    if p and p.poll() is None:
                        p.terminate()
                        try:p.wait(timeout=5)
                        except subprocess.TimeoutExpired:p.kill();p.wait()


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--bytes',type=int,default=262144);parser.add_argument('--repeats',type=int,default=3)
    parser.add_argument('--output',type=Path,required=True);args=parser.parse_args()
    if not 1024<=args.bytes<=4*1024*1024 or not 1<=args.repeats<=20:parser.error('invalid bytes or repeats')
    args.output.mkdir(parents=True,exist_ok=True)
    report={'scope':'QEMU direct VMess client -> OpenCores Ethernet -> local Xray; no TUN, redirect or physical Wi-Fi',
            'bytes_each_direction':args.bytes,'repeats':args.repeats,'cases':[],
            'firmware_sha256':hashlib.sha256((BUILD/'esp32_transparent_proxy.bin').read_bytes()).hexdigest()}
    for mode in ('T','W'):
        for trial in range(1,args.repeats+1):
            row=run(mode,trial,args.bytes,args.output);report['cases'].append(row)
            (args.output/'direct.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(row),flush=True)


if __name__=='__main__':main()

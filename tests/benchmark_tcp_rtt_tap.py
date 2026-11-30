#!/usr/bin/env python3
"""QEMU ESP-lwIP raw TCP across an isolated TAP with controlled packet delay.

Run under `unshare -Urn`; qdisc delays host->device only, not via a TCP proxy.
No Wi-Fi, transparent redirect, VMess, or real hardware is involved.
"""
import argparse,json,os,re,signal,socket,struct,subprocess,tempfile,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
QEMU=os.environ.get('QEMU_ESP32','qemu-system-xtensa');TC=os.environ.get('TC','tc')
SIZE=65536;BLOCK=bytes(i%251 for i in range(4096))

def exact(c,n):
    b=bytearray()
    while len(b)<n:
        p=c.recv(n-len(b))
        if not p:raise EOFError('unexpected stream end')
        b.extend(p)
    return bytes(b)

def transfer(ip,mode):
    c=socket.create_connection((ip,19010),timeout=30);c.settimeout(90)
    try:
        t=time.monotonic();c.sendall(struct.pack('!cI',mode.encode(),SIZE))
        for offset in range(0,SIZE,len(BLOCK)):
            part=BLOCK[:min(len(BLOCK),SIZE-offset)]
            if mode=='U':c.sendall(part)
            elif exact(c,len(part))!=part:raise AssertionError('download data mismatch')
        if mode=='U' and exact(c,2)!=b'OK':raise AssertionError('upload acknowledgement missing')
        elapsed=time.monotonic()-t
        info=c.getsockopt(socket.IPPROTO_TCP,socket.TCP_INFO,104)
        rtt=struct.unpack_from('=I',info,68)[0]/1000
        retrans=struct.unpack_from('=I',info,100)[0]
        return {'direction':'host_to_esp' if mode=='U' else 'esp_to_host','bytes':SIZE,'seconds':round(elapsed,4),'mbps':round(SIZE*8/elapsed/1e6,4),'host_tcp_rtt_ms':rtt,'host_tcp_retransmits':retrans}
    finally:c.close()

def netem_drops():
    rows=json.loads(subprocess.check_output([TC,'-s','-j','qdisc','show','dev','tap0'],text=True))
    return next((int(r.get('drops',0)) for r in rows if r.get('kind')=='netem'),0)

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--delays',default='10,50,100,200')
    parser.add_argument('--profiles',default='2mss,4mss,16k')
    parser.add_argument('--loss-percent',type=float,default=0)
    parser.add_argument('--seed',type=int,default=42)
    args=parser.parse_args()
    delays=[int(x) for x in args.delays.split(',')];profiles=args.profiles.split(',')
    if not delays or any(x<0 or x>1000 for x in delays) or not set(profiles)<={'2mss','4mss','16k'} or not 0<=args.loss_percent<=10:parser.error('invalid experiment parameters')
    args.output.mkdir(parents=True,exist_ok=True)
    subprocess.run(['ip','link','set','lo','up'],check=True)
    subprocess.run(['ip','tuntap','add','dev','tap0','mode','tap'],check=True)
    subprocess.run(['ip','addr','add','10.0.2.1/24','dev','tap0'],check=True)
    subprocess.run(['ip','link','set','tap0','up'],check=True)
    report={'scope':'isolated network namespace; QEMU OpenETH raw TCP via TAP; host-to-ESP packet delay/loss only; no VMess, AP, Wi-Fi or physical hardware','payload_bytes':SIZE,'repeats':1,'loss_percent_one_way':args.loss_percent,'netem_seed':args.seed if args.loss_percent else None,'cases':[]}
    with tempfile.TemporaryDirectory(prefix='tcp-rtt-') as d:
        p=Path(d);dnslog=(args.output/'dnsmasq.log').open('wb')
        dns=subprocess.Popen(['dnsmasq','--no-daemon','--user=root','--group=root','--port=0','--bind-interfaces','--interface=tap0','--dhcp-range=10.0.2.100,10.0.2.120,255.255.255.0,1h',f'--dhcp-leasefile={p}/leases',f'--pid-file={p}/dns.pid'],stdout=dnslog,stderr=subprocess.STDOUT)
        try:
            for name,build in [('2mss','build-raw-rtt-2mss'),('4mss','build-raw-rtt-4mss'),('16k','build-raw-rtt-16k')]:
                if name not in profiles:continue
                subprocess.run([TC,'qdisc','del','dev','tap0','root'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                path=ROOT/build;flash=p/(name+'.bin')
                subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB','0x0',str(path/'bootloader/bootloader.bin'),'0x8000',str(path/'partition_table/partition-table.bin'),'0x10000',str(path/'esp32_transparent_proxy.bin')],check=True,stdout=subprocess.DEVNULL)
                serial=(args.output/(name+'-serial.log')).open('wb')
                qemu=subprocess.Popen([QEMU,'-nographic','-machine','esp32s3','-drive',f'file={flash},if=mtd,format=raw','-nic','tap,ifname=tap0,script=no,downscript=no,model=open_eth'],stdin=subprocess.DEVNULL,stdout=serial,stderr=subprocess.STDOUT)
                try:
                    deadline=time.monotonic()+60;ip=None
                    while time.monotonic()<deadline:
                        serial.flush();log=(args.output/(name+'-serial.log')).read_text(errors='replace')
                        match=re.search(r'eth ip: (10\.0\.2\.\d+)',log)
                        if match and 'network_benchmark: READY' in log:ip=match.group(1);break
                        if qemu.poll() is not None:raise RuntimeError('QEMU exited during startup')
                        time.sleep(.1)
                    if not ip:raise TimeoutError('firmware did not become ready')
                    for delay in delays:
                        netem=[TC,'qdisc','replace','dev','tap0','root','netem','delay',f'{delay}ms']
                        if args.loss_percent:netem+=['loss',f'{args.loss_percent}%','seed',str(args.seed)]
                        subprocess.run(netem,check=True)
                        for mode in ('U','D'):
                            before_drops=netem_drops()
                            try:
                                row={'profile':name,'netem_one_way_ms':delay,'result':'PASS',**transfer(ip,mode),'observed_qdisc_drops':netem_drops()-before_drops}
                            except Exception as exc:
                                row={'profile':name,'netem_one_way_ms':delay,'result':'FAIL','direction':'host_to_esp' if mode=='U' else 'esp_to_host','error':str(exc),'observed_qdisc_drops':netem_drops()-before_drops}
                                report['cases'].append(row);print(json.dumps(row),flush=True)
                                (args.output/'results.json').write_text(json.dumps(report,indent=2)+'\n');raise
                            report['cases'].append(row);print(json.dumps(row),flush=True)
                            (args.output/'results.json').write_text(json.dumps(report,indent=2)+'\n')
                finally:
                    qemu.terminate()
                    try:qemu.wait(5)
                    except subprocess.TimeoutExpired:qemu.kill();qemu.wait()
                    serial.close()
                    serial_path=args.output/(name+'-serial.log')
                    serial_text=serial_path.read_text(errors='replace')
                    serial_path.write_text(re.sub(r'web_admin_initial=[^\r\n]*','web_admin_initial=[redacted]',serial_text))
        finally:
            dns.terminate()
            try:dns.wait(5)
            except subprocess.TimeoutExpired:dns.kill();dns.wait()
            dnslog.close()
if __name__=='__main__':main()

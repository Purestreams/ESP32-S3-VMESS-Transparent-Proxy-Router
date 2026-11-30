#!/usr/bin/env python3
"""AP UDP DNS -> direct mode -> simulated STA -> local UDP DNS fixture."""
import json, socket, subprocess, tempfile, threading, time
from pathlib import Path
import espemu_wifi_test as wifi
import qemu_dns_relay_test as dns
import qemu_transparent_relay_test as base

def main():
    assert '#define CONFIG_PROXY_TEST_DIRECT_DNS_PORT 19153' in (wifi.BUILD/'config/sdkconfig.h').read_text()
    assert '#define CONFIG_PROXY_DNS_RESOLVER "10.0.2.1"' in (wifi.BUILD/'config/sdkconfig.h').read_text()
    with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix='esp32-direct-dns-') as d:
        flash=Path(d)/'flash.bin';logpath=Path(d)/'serial.log'
        subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB',
            '0x0',str(wifi.BUILD/'bootloader/bootloader.bin'),'0x8000',str(wifi.BUILD/'partition_table/partition-table.bin'),
            '0x10000',str(wifi.BUILD/'esp32_transparent_proxy.bin')],check=True,stdout=subprocess.DEVNULL)
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as server,socket.socket() as bridge,logpath.open('wb') as log:
            server.bind(('127.0.0.1',19153));server.settimeout(25)
            bridge.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);bridge.bind(('127.0.0.1',19004));bridge.listen();bridge.settimeout(30)
            received=[]
            def serve():
                q,peer=server.recvfrom(2048);received.append(q);server.sendto(dns.answer(q),peer)
            thread=threading.Thread(target=serve,daemon=True);thread.start()
            proc=subprocess.Popen([wifi.EMU,'--chip','esp32s3','--firmware',str(flash),'--net',
                f'user,net=10.0.2.0/24,hostfwd=tcp:127.0.0.1:{port}-:80','--wifi-ssid','myssid',
                '--wifi-password','mypassword','--wifi-fw-ap-password','','--save-state'],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
            try:
                wifi.wait_for(port,proc,'/api/config',lambda _:True)
                assert b'Saved' in wifi.request(port,'/api/config',dict(wifi.CONFIG,address='',port=0,uuid=''))
                wifi.wait_for(port,proc,'/api/status',lambda s:s.get('sta_connected') and s.get('napt_enabled'),timeout=90)
                wifi.request(port,'/api/test/button?pressed=1',{});time.sleep(.18);wifi.request(port,'/api/test/button?pressed=0',{})
                status=wifi.wait_for(port,proc,'/api/status',lambda s:s.get('mode')=='direct')
                assert status['proxy']=='direct'
                assert b'Bridge starting' in wifi.request(port,'/api/test/bridge-start',{})
                dns.SRC=socket.inet_aton('192.168.4.3')
                with bridge.accept()[0] as c:
                    c.settimeout(15);c.sendall(bytes(8))
                    target=socket.inet_aton('192.168.4.1');q=dns.query(0x1234)
                    base.send_frame(c,dns.udp_packet(target,52001,q))
                    source,source_port,response=dns.recv_udp(c)
                    assert source==target and source_port==52001 and response==dns.answer(q)
                thread.join(5);assert received==[q]
                print(json.dumps({'result':'PASS','path':'AP UDP DNS → direct STA UDP → local DNS fixture',
                    'proxy_node':'not configured','mode':status['mode'],'scope':'esp-emu injected AP packets; no physical RF'}))
            except BaseException:
                log.flush();print(logpath.read_text(errors='replace')[-10000:]);raise
            finally:
                proc.terminate()
                try:proc.wait(timeout=5)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
if __name__=='__main__':main()

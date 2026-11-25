#!/usr/bin/env python3
"""Real emulator AP station -> production firmware -> VMess -> public DNS.

The emulator's TCP hostfwd terminates at its simulated Wi-Fi station and opens
TCP to the firmware AP address. No firmware packet-injection hooks are used.
Requires public SNTP and TCP access to the configured DNS resolver.
"""
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import time
import espemu_wifi_test as wifi
import qemu_dns_relay_test as dns
import qemu_public_network_test as public
import qemu_transparent_relay_test as base

ROOT=Path(__file__).resolve().parents[1]
BUILD=ROOT/os.environ.get('WIFI_TEST_BUILD','build')
HTTP_PAYLOAD=os.environ.get('AP_CLIENT_TEST_HTTP')=='1'


def free_port():
    with socket.socket() as sock:sock.bind(('127.0.0.1',0));return sock.getsockname()[1]


def run(mode,temp):
    header=(BUILD/'config/sdkconfig.h').read_text()
    if os.environ.get('AP_DNS_DIAGNOSTIC')!='1':assert '#define CONFIG_PROXY_WIFI_INJECT_SELFTEST 1' not in header
    assert '#define CONFIG_PROXY_TEST_LOCAL_SNTP 1' not in header
    assert f'#define CONFIG_PROXY_DNS_RESOLVER "{dns.RESOLVER}"' in header
    web_port=free_port();dns_port=free_port()
    config={'log':{'loglevel':'warning'},'policy':{'levels':{'0':{'downlinkOnly':120}}},'inbounds':[
        {'listen':'127.0.0.1','port':19001,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]}},
        {'listen':'127.0.0.1','port':19002,'protocol':'vmess','settings':{'clients':[{'id':base.UUID,'alterId':0}]},'streamSettings':{'network':'ws','wsSettings':{'path':'/vmess'}}}],
        'outbounds':[{'protocol':'freedom','settings':{'finalRules':[{'action':'allow'}]}}]}
    if HTTP_PAYLOAD:config['outbounds'][0]['settings']['redirect']='127.0.0.1:19003'
    cfg=temp/'xray.json';cfg.write_text(json.dumps(config));flash=temp/f'{mode}.bin';logpath=temp/'firmware.log';xlogpath=temp/'xray.log'
    subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB','0x0',str(BUILD/'bootloader/bootloader.bin'),'0x8000',str(BUILD/'partition_table/partition-table.bin'),'0x10000',str(BUILD/'esp32_transparent_proxy.bin')],check=True)
    with logpath.open('wb') as log,xlogpath.open('wb') as xlog:
        target=base.make_listener(19003) if HTTP_PAYLOAD else None
        errors=[];target_thread=None
        if target:
            target_thread=threading.Thread(target=base.http_service,args=(target,errors),daemon=True);target_thread.start()
        xray=subprocess.Popen([base.XRAY,'run','-config',str(cfg)],stdout=xlog,stderr=subprocess.STDOUT);proc=None
        try:
            time.sleep(.3)
            if xray.poll() is not None:raise RuntimeError(xlogpath.read_text(errors='replace'))
            hostfwd_destination=':53'
            net=f'user,net=10.0.2.0/24,hostfwd=tcp:127.0.0.1:{web_port}-:80,hostfwd=tcp:127.0.0.1:{dns_port}-{hostfwd_destination}'
            proc=subprocess.Popen([wifi.EMU,'--chip','esp32s3','--firmware',str(flash),'--net',net,'--wifi-ssid','myssid','--wifi-password','mypassword','--wifi-fw-ap-password','configure-me','--save-state'],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
            wifi.wait_for(web_port,proc,'/api/config',lambda _:True)
            settings=dict(wifi.CONFIG,address='10.0.2.1',port=19002 if mode=='W' else 19001,transport='ws' if mode=='W' else 'tcp',path='/vmess',host='example.test')
            assert b'Saved' in wifi.request(web_port,'/api/config',settings)
            status=wifi.wait_for(web_port,proc,'/api/status',lambda s:s.get('sta_connected') and s.get('napt_enabled') and s.get('time_synced'),timeout=int(os.environ.get('AP_CLIENT_STARTUP_TIMEOUT','120')))
            assert abs(status['unix_time']-int(time.time()))<120
            baseline=status['free_heap']
            deadline=time.monotonic()+30
            while time.monotonic()<deadline:
                log.flush();before=logpath.read_text(errors='replace')
                if before.count('DHCP server assigned IP to a client, IP is: 192.168.4.2')>=2:break
                if proc.poll() is not None:raise RuntimeError('emulator exited during AP reassociation')
                time.sleep(.2)
            else:raise TimeoutError('AP station did not regain DHCP lease after restart')
            with socket.create_connection(('127.0.0.1',dns_port),timeout=20) as client:
                client.settimeout(8 if os.environ.get('AP_DNS_DIAGNOSTIC')=='1' else 30)
                if HTTP_PAYLOAD:
                    client.sendall(base.REQUEST)
                    response=base.read_exact(client,len(base.RESPONSE))
                    assert response==base.RESPONSE
                else:
                    client.sendall(struct.pack('!H',len(public.QUERY))+public.QUERY)
                    n=struct.unpack('!H',base.read_exact(client,2))[0];response=base.read_exact(client,n)
            address=None if HTTP_PAYLOAD else public.address_from_response(response)
            if target_thread:
                target_thread.join(10)
                if target_thread.is_alive() or errors:raise AssertionError(f'HTTP fixture: {errors}')
            status=wifi.wait_for(web_port,proc,'/api/status',lambda s:s.get('proxy')=='connected' and s.get('forwarded_connections',0)>=1,timeout=15)
            status=wifi.wait_for(web_port,proc,'/api/status',lambda s:s.get('active_connections')==0,timeout=30)
            if status['free_heap']+16384<baseline:raise AssertionError(f'heap did not recover: before={baseline} after={status["free_heap"]}')
            xlog.flush();log.flush();lines=xlogpath.read_text(errors='replace')
            assert f'accepted tcp:{dns.RESOLVER}:53' in lines
            print(json.dumps({'result':'PASS','mode':mode,'ap_client':'192.168.4.2','sta_ip':status['sta_ip'],'resolver':dns.RESOLVER,'resolved_ipv4':address,'request_bytes':len(base.REQUEST) if HTTP_PAYLOAD else len(public.QUERY),'response_bytes':len(response),'target':'host HTTP fixture via DNS TCP tunnel' if HTTP_PAYLOAD else 'public DNS','heap_before':baseline,'heap_after':status['free_heap'],'time_source':'configured public SNTP servers','scope':('diagnostic Wi-Fi build' if os.environ.get('AP_DNS_DIAGNOSTIC')=='1' else 'production firmware')+('; emulator AP client, TCP/53 redirected by Xray to host HTTP fixture; no physical RF' if HTTP_PAYLOAD else '; emulator Wi-Fi AP client through TCP hostfwd; TCP DNS only; no physical RF')}),flush=True)
        except BaseException:
            log.flush();xlog.flush();print(logpath.read_text(errors='replace')[-8000:]);print(xlogpath.read_text(errors='replace')[-3000:]);raise
        finally:
            if target:target.close()
            for p in (proc,xray):
                if p and p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=5)
                    except subprocess.TimeoutExpired:p.kill();p.wait()


def main():
    with tempfile.TemporaryDirectory(prefix='esp32-real-ap-dns-') as d:
        for mode in os.environ.get('PROXY_TEST_MODES','TW'):
            if mode not in 'TW':raise ValueError('modes must be T or W')
            run(mode,Path(d))

if __name__=='__main__':main()

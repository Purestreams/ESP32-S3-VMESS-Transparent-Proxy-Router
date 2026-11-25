#!/usr/bin/env python3
"""Check client EOF propagation through sing-box, Xray, or V2Ray VMess servers."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time
import qemu_transparent_relay_test as base
from qemu_vmess_halfclose_mock_test import target_server
import singbox_eof_diagnostic

SING_BOX=os.environ.get('SING_BOX','sing-box')
SERVER=os.environ.get('PROXY_EOF_SERVER','sing-box')
DIAGNOSTIC=os.environ.get('PROXY_TEST_SINGBOX_TRAILER')=='1'
assert SERVER in ('sing-box','xray','v2ray')


def run(mode,flash,temp):
    assert not DIAGNOSTIC or (SERVER=='sing-box' and mode=='W')
    cfg=temp/'sing-box.json';log=temp/'firmware.log';server_log=temp/'server.log'
    inbound={'type':'vmess','listen':'127.0.0.1','listen_port':19006 if DIAGNOSTIC else 19002 if mode=='W' else 19001,
             'users':[{'name':'test','uuid':base.UUID,'alterId':0}]}
    if mode=='W': inbound['transport']={'type':'ws','path':'/vmess'}
    config={'log':{'level':'info'},'inbounds':[inbound],
            'outbounds':[{'type':'direct','tag':'direct'},{'type':'block','tag':'block'}],
            'route':{'rules':[{'ip_cidr':['8.8.8.8/32'],'port':[80],'action':'route',
                               'outbound':'direct','override_address':'127.0.0.1','override_port':19003}],
                     'final':'block'}}
    if SERVER in ('xray','v2ray'):
        xin={'listen':'127.0.0.1','port':19002 if mode=='W' else 19001,'protocol':'vmess',
             'settings':{'clients':[{'id':base.UUID,'alterId':0}]}}
        if mode=='W':xin['streamSettings']={'network':'ws','wsSettings':{'path':'/vmess'}}
        config={'log':{'loglevel':'info'},'policy':{'levels':{'0':{'uplinkOnly':30,'downlinkOnly':30}}},
                'inbounds':[xin],'outbounds':[{'protocol':'freedom','settings':{'redirect':'127.0.0.1:19003','finalRules':[{'action':'allow'}]}}]}
        if SERVER=='v2ray' and os.environ.get('PROXY_TEST_SERVER_STATS')=='1':
            config['stats']={}
            config['policy']['system']={'statsOutboundUplink':True,'statsOutboundDownlink':True}
            config['outbounds'][0]['tag']='direct'
    cfg.write_text(json.dumps(config))
    if SERVER=='sing-box':subprocess.run([SING_BOX,'check','-c',str(cfg)],check=True)
    with base.make_listener(19000) as clock,base.make_listener(19003) as target,base.make_listener(19004) as bridge,log.open('wb') as out,server_log.open('wb') as server_out:
        errors=[];eof=threading.Event()
        shim=None;shim_thread=None;inserted=threading.Event()
        if DIAGNOSTIC:
            shim=base.make_listener(19002)
            shim_thread=threading.Thread(target=singbox_eof_diagnostic.run,args=(shim,inserted,errors),daemon=True);shim_thread.start()
        t=threading.Thread(target=target_server,args=(target,errors,eof),daemon=True);t.start()
        cmd=[SING_BOX,'run','-c',str(cfg)] if SERVER=='sing-box' else [os.environ.get('V2RAY','v2ray') if SERVER=='v2ray' else base.XRAY,'run','-config',str(cfg)]
        server=subprocess.Popen(cmd,stdout=server_out,stderr=subprocess.STDOUT);qemu=None
        try:
            time.sleep(.3)
            if server.poll() is not None:raise RuntimeError(f'{SERVER} failed to start')
            qemu=subprocess.Popen([base.QEMU,'-nographic','-machine','esp32s3','-drive',f'file={flash},if=mtd,format=raw','-nic','user,model=open_eth'],stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT)
            with clock.accept()[0] as c:c.sendall(int(time.time()).to_bytes(8,'big')+mode.encode())
            with bridge.accept()[0] as c:
                base.wait_line(log,'relay_test: READY',qemu);base.downstream(c,induce_loss=mode=='T')
            t.join(timeout=5)
            assert not t.is_alive() and eof.is_set() and not errors,errors
            if DIAGNOSTIC:assert inserted.is_set(),'diagnostic trailer was not inserted'
            base.wait_line(log,'relay_test: DONE',qemu)
            print(f'PASS {mode}: {SERVER} VMess propagated client EOF; target returned intact response'+(' (test-only nonstandard trailer)' if DIAGNOSTIC else ''))
        except BaseException:
            out.flush();server_out.flush();print(log.read_text(errors='replace')[-6000:]);print(server_log.read_text(errors='replace')[-4000:]);raise
        finally:
            for p in (qemu,server):
                if p and p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=5)
                    except subprocess.TimeoutExpired:p.kill();p.wait()
            if shim:shim.close()


def main():
    with tempfile.TemporaryDirectory(prefix='esp32-server-halfclose-') as d:
        temp=Path(d)
        for mode in os.environ.get('PROXY_TEST_MODES','T'):
            flash=temp/f'flash-{mode}.bin'
            subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB','0x0',str(base.BUILD/'bootloader/bootloader.bin'),'0x8000',str(base.BUILD/'partition_table/partition-table.bin'),'0x10000',str(base.BUILD/'esp32_transparent_proxy.bin')],check=True)
            run(mode,flash,temp)
if __name__=='__main__':main()

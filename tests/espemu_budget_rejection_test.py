#!/usr/bin/env python3
"""A forced memory-budget rejection must not open an upstream connection."""
import json, os, select, socket, subprocess, tempfile, time
from pathlib import Path
import espemu_wifi_test as wifi
import qemu_transparent_relay_test as base
import qemu_relay_concurrency_test as tcp
BUILD=base.ROOT/os.environ.get('WIFI_TEST_BUILD','build-shared-budget-reject')
base.SRC=socket.inet_aton('192.168.4.3')

def main():
    cfg=(BUILD/'config/sdkconfig.h').read_text()
    assert '#define CONFIG_PROXY_SHARED_BUDGET_ADMISSION_TEST 1' in cfg
    assert '#define CONFIG_PROXY_SHARED_BUDGET_RESERVE 262144' in cfg
    with tempfile.TemporaryDirectory(prefix='budget-reject-') as d:
        p=Path(d);flash=p/'flash.bin';log=p/'fw.log'
        subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB','0x0',str(BUILD/'bootloader/bootloader.bin'),'0x8000',str(BUILD/'partition_table/partition-table.bin'),'0x10000',str(BUILD/'esp32_transparent_proxy.bin')],check=True,stdout=subprocess.DEVNULL)
        with socket.socket() as s:s.bind(('127.0.0.1',0));web=s.getsockname()[1]
        with base.make_listener(19001) as upstream,base.make_listener(19004) as bridge,log.open('wb') as out:
            proc=subprocess.Popen([wifi.EMU,'--chip','esp32s3','--firmware',str(flash),'--net',f'user,net=10.0.2.0/24,hostfwd=tcp:127.0.0.1:{web}-:80','--wifi-ssid','myssid','--wifi-password','mypassword','--wifi-fw-ap-password','','--save-state'],stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT)
            try:
                wifi.wait_for(web,proc,'/api/config',lambda x:True)
                assert b'Saved' in wifi.request(web,'/api/config',dict(wifi.CONFIG,port=19001,transport='tcp'))
                before=wifi.wait_for(web,proc,'/api/status',lambda x:x.get('sta_connected') and x.get('napt_enabled'),timeout=90)
                assert b'Bridge starting' in wifi.request(web,'/api/test/bridge-start',{})
                with bridge.accept()[0] as c:
                    c.settimeout(20);c.sendall(int(time.time()).to_bytes(8,'big'))
                    port=52000;seq=0x41230000;base.send_frame(c,tcp.packet(port,seq,0,2));state=0
                    for _ in range(30):
                        dp,rseq,ack,flags,data=tcp.recv_packet(c)
                        if dp!=port:continue
                        if not state:
                            assert flags&0x12==0x12 and ack==seq+1
                            seq+=1;state=1;base.send_frame(c,tcp.packet(port,seq,rseq+1,0x10))
                        elif flags&5:break
                    else:raise AssertionError('rejected socket was not closed')
                    if os.environ.get('BUDGET_EXPECT_RST')=='1':
                        assert flags&4, f'expected RST on rejected connection, got flags={flags:#x}'
                    assert not select.select([upstream],[],[],2)[0], 'unexpected upstream connection'
                status=wifi.wait_for(web,proc,'/api/status',lambda s:s.get('memory_rejections',0)>before.get('memory_rejections',0) and s.get('active_connections')==0 and s.get('shared_claimed_mappings')==0,timeout=20)
                print(json.dumps({'result':'PASS','memory_rejections_delta':status['memory_rejections']-before['memory_rejections'],'termination':'RST' if flags&4 else 'FIN','upstream_opened':False,'claimed_mappings':status['shared_claimed_mappings'],'scope':'forced rejection in simulated Wi-Fi; no physical RF'}))
            except BaseException:
                out.flush();print(log.read_text(errors='replace')[-8000:]);raise
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:proc.kill();proc.wait()
if __name__=='__main__':main()

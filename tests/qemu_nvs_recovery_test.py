#!/usr/bin/env python3
"""Recover from incompatible NVS records through the real HTTP API."""
import json
import ctypes
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import qemu_config_test as base


def run(case, record, directory):
    with socket.socket() as s:
        s.bind(('127.0.0.1',0)); port=s.getsockname()[1]
    csv=directory/f'{case}.csv'; nvs=directory/f'{case}.bin'
    flash=directory/f'{case}-flash.bin'; log=directory/f'{case}.log'
    csv.write_text('key,type,encoding,value\nproxy,namespace,,\n'+record+'\n')
    generator=Path(os.environ['IDF_PATH'])/'components/nvs_flash/nvs_partition_generator/nvs_partition_gen.py'
    subprocess.run(['python',str(generator),'generate',str(csv),str(nvs),'0x6000'],check=True)
    subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB',
                    '0x0',str(base.BUILD/'bootloader/bootloader.bin'),
                    '0x8000',str(base.BUILD/'partition_table/partition-table.bin'),
                    '0x9000',str(nvs),'0x10000',str(base.BUILD/'esp32_transparent_proxy.bin')],check=True)
    with log.open('wb') as out:
        proc=subprocess.Popen([base.QEMU,'-nographic','-machine','esp32s3','-drive',
            f'file={flash},if=mtd,format=raw','-nic',f'user,model=open_eth,hostfwd=tcp:127.0.0.1:{port}-:80'],
            stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT)
        try:
            initial=base.wait_config(port,proc,lambda c:True,timeout=20)
            assert initial['ap_ssid'].startswith('ESP32-Proxy-') and len(initial['ap_ssid'])==20 and initial['ap_password_set'] is False
            assert initial['sta_ssid']=='' and initial['sta_password_set'] is False
            assert initial['path']==('/recovery-test' if case=='invalid-wifi-fields' else '/')
            updated=dict(initial,ap_ssid='recovered-ap',ap_password='password1')
            assert b'Saved' in base.request(port,'/api/config',updated)
            assert base.wait_config(port,proc,lambda c:c.get('ap_ssid')=='recovered-ap')==base.auth.redacted(updated)
            print(json.dumps({'result':'PASS','case':case,'verified':'default config, save, reboot, NVS persistence',
                              'scope':'QEMU Ethernet and NVS; no Wi-Fi'}),flush=True)
        except BaseException:
            out.flush();print(log.read_text(errors='replace')[-5000:]);raise
        finally:
            proc.terminate()
            try:proc.wait(timeout=5)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()


def main():
    with tempfile.TemporaryDirectory(prefix='esp32-nvs-recovery-') as d:
        directory=Path(d)
        class Config(ctypes.LittleEndianStructure):
            _fields_=[('sta_ssid',ctypes.c_char*33),('sta_password',ctypes.c_char*65),
                      ('ap_ssid',ctypes.c_char*33),('ap_password',ctypes.c_char*65),
                      ('address',ctypes.c_char*256),('uuid',ctypes.c_char*37),
                      ('transport',ctypes.c_char*4),('path',ctypes.c_char*256),
                      ('host',ctypes.c_char*256),('port',ctypes.c_uint16)]
        invalid=Config();invalid.sta_ssid=b'bad-sta';invalid.sta_password=b'short'
        invalid.ap_ssid=b'bad-ap';invalid.ap_password=b'short';invalid.transport=b'tcp';invalid.path=b'/recovery-test'
        raw=directory/'invalid-config.bin';raw.write_bytes(bytes(invalid))
        for case,record in [('invalid-wifi-fields',f'config,file,binary,{raw}'),
                            ('wrong-type','config,data,u8,42'),
                            ('short-blob','config,data,hex2bin,01020304'),
                            ('oversize-blob','config,data,hex2bin,'+'ab'*1200)]:
            run(case,record,directory)

if __name__=='__main__':main()

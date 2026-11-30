#!/usr/bin/env python3
"""Boot the simulation-timewait-test image and wait for the loopback TWTEST verdict.

The firmware leaves a netconn on a TIME_WAIT PCB without reading EOF, forces
lwIP to reclaim it (PCB-cap kill, then 2*MSL expiry) and checks the netconn
no longer references the freed PCB. Emulator only; not a hardware result.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
BUILD=Path(os.environ.get('TWTEST_BUILD',ROOT/'build-profiles/simulation-timewait-test'))
EMU=os.environ.get('ESP_EMU','esp-emu')
OUT=os.environ.get('TWTEST_OUTPUT')
TIMEOUT=float(os.environ.get('TWTEST_TIMEOUT','300'))


def main():
    with tempfile.TemporaryDirectory(prefix='esp-twtest-') as d:
        temp=Path(d);flash=temp/'flash.bin';logpath=temp/'firmware.log'
        subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB','0x0',str(BUILD/'bootloader/bootloader.bin'),'0x8000',str(BUILD/'partition_table/partition-table.bin'),'0x10000',str(BUILD/'esp32_transparent_proxy.bin')],check=True,stdout=subprocess.DEVNULL)
        verdict='TIMEOUT'
        with logpath.open('wb') as log:
            proc=subprocess.Popen([EMU,'--chip','esp32s3','--firmware',str(flash),'--net','user,net=10.0.2.0/24','--wifi-fw-ap-password',''],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
            try:
                deadline=time.monotonic()+TIMEOUT
                while time.monotonic()<deadline:
                    log.flush();text=logpath.read_text(errors='replace')
                    if 'TWTEST PASS' in text:verdict='PASS';break
                    if 'TWTEST FAIL' in text:verdict='FAIL';break
                    if 'assert failed' in text or 'Guru Meditation' in text:verdict='CRASH';break
                    if proc.poll() is not None:verdict='EXIT';break
                    time.sleep(.5)
            finally:
                proc.terminate()
                try:proc.wait(timeout=5)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
        text=logpath.read_text(errors='replace')
        if OUT:
            Path(OUT).mkdir(parents=True,exist_ok=True);shutil.copy(logpath,Path(OUT)/'firmware.log')
            shutil.copy(BUILD/'esp32_transparent_proxy.elf',Path(OUT)/'firmware.elf')
        lines=[l for l in text.splitlines() if 'twtest' in l or 'assert failed' in l or 'Guru' in l]
        print('\n'.join(lines))
        print(json.dumps({'result':verdict,'build':str(BUILD),'scope':'emulator loopback; not a hardware result'}))
        if verdict!='PASS':raise SystemExit(1)

if __name__=='__main__':main()

#!/usr/bin/env python3
"""Inject packets through the real lwIP IPv4 input and TCP stack in QEMU."""
import os
import re
from pathlib import Path
import subprocess
import tempfile
import time
ROOT=Path(__file__).resolve().parents[1]
BUILD=ROOT/'build-redirect-test'
QEMU=os.environ.get('QEMU_ESP32','qemu-system-xtensa')
with tempfile.TemporaryDirectory(prefix='esp32-redirect-') as td:
    flash=Path(td)/'flash.bin'; logpath=Path(td)/'qemu.log'
    subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size','4MB',
                    '0x0',str(BUILD/'bootloader/bootloader.bin'),'0x8000',str(BUILD/'partition_table/partition-table.bin'),
                    '0x10000',str(BUILD/'esp32_transparent_proxy.bin')],check=True)
    with logpath.open('wb') as log:
        proc=subprocess.Popen([QEMU,'-nographic','-machine','esp32s3','-drive',f'file={flash},if=mtd,format=raw',
                               '-nic','user,model=open_eth'],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
        try:
            deadline=time.monotonic()+40
            while time.monotonic()<deadline:
                log.flush(); text=logpath.read_text(errors='replace')
                if 'redirect_test: FAIL' in text: raise AssertionError(text[-6000:])
                if 'redirect_test: PASS' in text:
                    print(next(line for line in text.splitlines() if 'redirect_test: source guard:' in line))
                    line=next(line for line in text.splitlines() if 'redirect_test: PASS' in line)
                    stack=re.search(r'lwip_stack_min=(\d+)',line)
                    assert stack and int(stack.group(1))>=768,line
                    print(line); break
                if proc.poll() is not None: raise RuntimeError(f'QEMU exited {proc.returncode}\n{text[-6000:]}')
                time.sleep(.2)
            else: raise TimeoutError(logpath.read_text(errors='replace')[-6000:])
        finally:
            if proc.poll() is None:
                proc.terminate()
                try: proc.wait(timeout=5)
                except subprocess.TimeoutExpired: proc.kill(); proc.wait()

#!/usr/bin/env python3
"""Run the isolated shared raw-relay self-test on esp-emu's lwIP sockets."""
import os
from pathlib import Path
import subprocess
import tempfile
import time

root=Path(__file__).resolve().parents[1]
build=root/os.environ.get('MUX_TEST_BUILD','build-n16r8-mux-core-test')
emu=os.environ.get('ESP_EMU','esp-emu')
flash_size=os.environ.get('MUX_TEST_FLASH_SIZE','16MB')
psram=os.environ.get('MUX_TEST_PSRAM','8M')
with tempfile.TemporaryDirectory(prefix='esp32-mux-core-') as directory:
    flash=Path(directory)/'flash.bin';logpath=Path(directory)/'serial.log'
    subprocess.run(['esptool.py','--chip','esp32s3','merge_bin','-o',str(flash),'--fill-flash-size',flash_size,
        '0x0',str(build/'bootloader/bootloader.bin'),'0x8000',str(build/'partition_table/partition-table.bin'),
        '0x10000',str(build/'esp32_transparent_proxy.bin')],check=True,stdout=subprocess.DEVNULL)
    with logpath.open('wb') as log:
        cmd=[emu,'--chip','esp32s3','--firmware',str(flash),'--net','user,net=10.0.2.0/24',
             '--wifi-fw-ap-password','']
        if psram: cmd+=['--psram-size',psram]
        proc=subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
        try:
            deadline=time.monotonic()+75
            while time.monotonic()<deadline:
                log.flush();data=logpath.read_text(errors='replace')
                if 'mux_core_test: PASS:' in data and 'mux_core_test: internal initial=' in data and 'mux_frame_test: PASS:' in data and 'frame_pool_test: PASS:' in data:
                    print(next(line for line in data.splitlines() if 'frame_pool_test: PASS:' in line))
                    print(next(line for line in data.splitlines() if 'mux_frame_test: PASS:' in line))
                    print(next(line for line in data.splitlines() if 'mux_core_test: PASS:' in line))
                    metrics=next(line for line in data.splitlines() if 'mux_core_test: internal initial=' in line)
                    assert ('pool=PSRAM' if psram else 'pool=internal') in metrics,metrics
                    print(metrics);break
                if 'mux_core_test: FAIL' in data:raise AssertionError('firmware shared-relay selftest failed')
                if proc.poll() is not None:raise RuntimeError(f'emulator exited {proc.returncode}')
                time.sleep(.2)
            else:raise TimeoutError('no firmware test result')
        except BaseException:
            log.flush();print(logpath.read_text(errors='replace')[-8000:]);raise
        finally:
            proc.terminate()
            try:proc.wait(timeout=5)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()

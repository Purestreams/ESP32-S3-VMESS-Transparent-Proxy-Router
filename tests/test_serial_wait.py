#!/usr/bin/env python3
"""The QEMU harness must not parse a partially written serial line."""
from pathlib import Path
import tempfile
import threading
import time
import qemu_transparent_relay_test as base


class Running:
    def poll(self):return None


with tempfile.TemporaryDirectory(prefix='serial-wait-') as d:
    path=Path(d)/'serial.log';path.write_text('relay_test: DONE heap_before=100 heap_after=')
    done=threading.Event();errors=[]
    def wait():
        try:base.wait_line(path,'relay_test: DONE',Running(),timeout=3)
        except BaseException as exc:errors.append(exc)
        finally:done.set()
    worker=threading.Thread(target=wait);worker.start()
    if done.wait(.3):raise AssertionError('partial serial line was accepted')
    with path.open('a') as f:f.write('99 heap_min=50\n')
    if not done.wait(2):raise AssertionError('complete serial line was not accepted')
    worker.join()
    if errors:raise errors[0]
print('PASS: serial wait requires the complete newline-terminated metrics line')

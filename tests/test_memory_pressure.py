#!/usr/bin/env python3
import ctypes, os, subprocess, tempfile
from pathlib import Path
root=Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as d:
    so=Path(d)/'pressure.so'
    subprocess.run([os.environ.get('CC','cc'),'-std=c11','-Wall','-Wextra','-Werror','-fPIC','-shared',str(root/'main/experimental/memory_pressure.c'),'-o',str(so)],check=True)
    fn=ctypes.CDLL(str(so)).memory_pressure_step
    fn.argtypes=[ctypes.c_int,ctypes.c_size_t,ctypes.c_size_t];fn.restype=ctypes.c_int
    big=1<<30
    assert [fn(0,n,big) for n in (70000,60000,45000,25000,15000)]==[0,1,2,3,4]
    assert fn(2,52000,big)==2 and fn(2,58000,big)==1
    assert fn(4,20000,big)==4 and fn(4,25000,big)==3
    assert fn(0,100000,3000)==4 and fn(0,100000,6000)==3
    assert fn(3,100000,6000)==3
    print('PASS: pressure boundaries, immediate escalation, hysteresis and largest-block constraints')

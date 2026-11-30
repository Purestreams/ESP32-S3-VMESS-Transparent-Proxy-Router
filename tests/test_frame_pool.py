#!/usr/bin/env python3
"""Host tests for shared authenticated-frame pool ownership and FIFO."""
import ctypes, os, subprocess, tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory(prefix='frame-pool-') as d:
    lib=Path(d)/'pool.so'
    subprocess.run([os.environ.get('CC','cc'),'-std=c11','-O2','-Wall','-Wextra','-Werror','-fPIC','-shared',str(ROOT/'main/experimental/frame_pool.c'),'-o',str(lib)],check=True)
    m=ctypes.CDLL(str(lib));ptr=ctypes.c_void_p;sz=ctypes.c_size_t
    m.frame_pool_create.argtypes=[sz]*5;m.frame_pool_create.restype=ptr
    m.frame_pool_create_elastic.argtypes=[sz]*7;m.frame_pool_create_elastic.restype=ptr
    m.frame_pool_trim.argtypes=[ptr];m.frame_pool_trim.restype=sz
    m.frame_pool_request.argtypes=[ptr,sz,ctypes.c_int,sz,ctypes.POINTER(ptr),ctypes.POINTER(sz)];m.frame_pool_request.restype=ctypes.c_int
    m.frame_pool_release.argtypes=[ptr,sz,ctypes.c_int,ptr];m.frame_pool_release.restype=ctypes.c_int
    m.frame_pool_cancel.argtypes=[ptr,sz,ctypes.c_int];m.frame_pool_cancel.restype=ctypes.c_int
    m.frame_pool_owner_blocks_waiters.argtypes=[ptr,sz,ctypes.c_int];m.frame_pool_owner_blocks_waiters.restype=ctypes.c_int
    for f in ('frame_pool_in_use','frame_pool_waiting','frame_pool_capacity_bytes'):
        getattr(m,f).argtypes=[ptr];getattr(m,f).restype=sz
    m.frame_pool_destroy.argtypes=[ptr]
    p=m.frame_pool_create(12,2,1,1,1);assert p
    def request(owner,n,control=0):
        out=ptr();cap=sz();r=m.frame_pool_request(p,owner,control,n,ctypes.byref(out),ctypes.byref(cap));return r,out.value,cap.value
    try:
        assert m.frame_pool_capacity_bytes(p)==2*512+2048+16402+512
        _,a,ac=request(0,100);_,b,bc=request(1,512);assert ac==bc==512 and a!=b
        assert request(2,500)[0]==0 and request(3,10)[0]==0
        assert m.frame_pool_waiting(p)==2 and m.frame_pool_in_use(p)==2
        assert m.frame_pool_owner_blocks_waiters(p,0,0)==1
        assert request(0,700)[0]==-1  # owner cannot reserve a second data class
        assert m.frame_pool_release(p,1,0,a)==-1 # cannot release another owner's buffer
        ctypes.memset(a,0x5a,ac)
        assert m.frame_pool_release(p,0,0,a)==0
        assert request(3,10)[0]==0  # later requester cannot jump FIFO
        r,c,cc=request(2,500);assert r==1 and c==a and cc==512
        assert ctypes.string_at(c,cc)==bytes(cc) # prior owner's data is erased
        r,control,cc=request(4,300,1);assert r==1 and cc==512
        assert m.frame_pool_release(p,4,1,control)==0 # reserved despite full data class
        r,big,cap=request(5,16402);assert r==1 and cap==16402
        assert m.frame_pool_owner_blocks_waiters(p,5,0)==0 # only small waiters
        assert request(6,16403)[0]==-1
        assert request(7,16402)[0]==0
        assert m.frame_pool_owner_blocks_waiters(p,5,0)==1
        assert m.frame_pool_cancel(p,7,0)==0
        assert m.frame_pool_release(p,5,0,big)==0
        assert m.frame_pool_release(p,2,0,c)==0
        r,last,_=request(3,10);assert r==1 and last==c
        assert m.frame_pool_cancel(p,3,0)==0 # cancel already assigned request
        assert m.frame_pool_release(p,1,0,b)==0
        assert m.frame_pool_waiting(p)==0 and m.frame_pool_in_use(p)==0
        print('PASS: FIFO, per-owner quota, exact size classes, 16 KiB+tag, reserved control, cancellation and zeroization')
    finally:m.frame_pool_destroy(p)
    # Budget allows resident small/control plus either one large or one medium.
    p=m.frame_pool_create_elastic(4,1,1,1,1,1024+16402,0);assert p
    try:
        assert m.frame_pool_capacity_bytes(p)==1024
        r,medium,cap=request(0,1000);assert r==1 and cap==2048
        assert m.frame_pool_capacity_bytes(p)==3072
        assert request(1,16402)[0]==0 # held medium uses budget
        assert m.frame_pool_release(p,0,0,medium)==0
        r,large,cap=request(1,16402);assert r==1 and cap==16402
        assert m.frame_pool_capacity_bytes(p)==1024+16402 # idle medium was trimmed
        assert request(2,1000)[0]==0
        assert m.frame_pool_release(p,1,0,large)==0
        r,medium,cap=request(2,1000);assert r==1 and cap==2048
        assert m.frame_pool_release(p,2,0,medium)==0
        assert m.frame_pool_trim(p)==2048 and m.frame_pool_capacity_bytes(p)==1024
        assert m.frame_pool_in_use(p)==m.frame_pool_waiting(p)==0
        print('PASS: elastic allocation, hard budget, cached-block trimming and recovery')
    finally:m.frame_pool_destroy(p)

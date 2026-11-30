#!/usr/bin/env python3
"""Summarize the raw-IPv4 injection bridge capture; not a Wi-Fi RF capture."""
import collections,json,struct,sys
from pathlib import Path
p=Path(sys.argv[1]).read_bytes()
if len(p)<24 or struct.unpack_from('<I',p)[0]!=0xa1b2c3d4:raise ValueError('not little-endian pcap')
pos=24;counts=collections.Counter();zero=set();updated=set();segments=set();last_window={}
while pos+16<=len(p):
    sec,usec,n,wire=struct.unpack_from('<IIII',p,pos);pos+=16
    if pos+n>len(p):break
    data=p[pos:pos+n];pos+=n
    if len(data)<40 or data[0]>>4!=4 or data[9]!=6:continue
    ihl=(data[0]&15)*4;tcp=data[ihl:]
    if len(tcp)<20:continue
    sp,dp,seq,ack,off,flags,window,_,_=struct.unpack('!HHIIBBHHH',tcp[:20]);payload=tcp[(off>>4)*4:]
    counts['tcp_packets']+=1
    if flags&0x10:counts['acks']+=1
    if sp>=52000 and dp==80:
        if window==0:zero.add(sp);counts['zero_window_packets']+=1
        elif last_window.get(sp)==0:updated.add(sp);counts['window_updates_after_zero']+=1
        last_window[sp]=window
    if sp==80 and dp>=52000 and payload:
        if dp in updated:counts['data_packets_after_reopen']+=1
        key=(dp,seq,len(payload))
        if key in segments:counts['repeated_data_segments']+=1
        segments.add(key)
        if len(payload)==1 and dp in zero:counts['one_byte_segments_after_zero']+=1
counts['zero_window_flows']=len(zero);counts['reopened_flows']=len(updated)
print(json.dumps(dict(counts),sort_keys=True))

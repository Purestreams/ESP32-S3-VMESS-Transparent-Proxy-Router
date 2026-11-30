#!/usr/bin/env python3
"""Summarize captured churn snapshots without treating incomplete runs as pass."""
import argparse
import json
from pathlib import Path

parser=argparse.ArgumentParser()
parser.add_argument('log',type=Path)
args=parser.parse_args()
snapshots=[];timing=None;passed=None
for line in args.log.read_text(errors='replace').splitlines():
    if line.startswith('memory_snapshot='):
        snapshots.append(json.loads(line.split('=',1)[1]))
    elif line.startswith('cycle_timing='):
        timing=json.loads(line.split('=',1)[1])
    elif line.startswith('{'):
        try:result=json.loads(line)
        except json.JSONDecodeError:continue
        if result.get('result')=='PASS':passed=result
warm=next((row for row in snapshots if row.get('label')=='warm_baseline'),None)
drained=[row for row in snapshots if row.get('label','').startswith('drained_')]
keys=('internal_heap_free','internal_heap_minimum','internal_heap_largest','internal_dma_free','pcb_active','pcb_time_wait','shared_claimed_mappings','shared_retired_mappings','shared_pool_allocated','allocation_failed_attempts')
summary={'test_completed':bool(passed and timing),'snapshot_count':len(snapshots),
         'completed_after_warmup':int(drained[-1]['label'].split('_')[1]) if drained else 0,
         'cycle_timing':timing,'warm':{k:warm['status'].get(k) for k in keys} if warm else None,
         'last':{k:drained[-1]['status'].get(k) for k in keys} if drained else None}
print(json.dumps(summary,indent=2))

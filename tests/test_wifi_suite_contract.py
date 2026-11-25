#!/usr/bin/env python3
"""Prevent the Wi-Fi runner from reporting partial mode coverage as success."""
import json
import run_wifi_suite as suite

def parse(items):return suite.passing_samples('\n'.join(json.dumps(x) for x in items))

t={'result':'PASS','mode':'T'};w={'result':'PASS','mode':'W'}
assert suite.sample_error('ordinary',parse([t,w]),2) is None
assert suite.sample_error('ordinary',parse([t,t]),2)
assert suite.sample_error('ordinary',parse([t]),2)
assert suite.sample_error('wifi-duplex-loss',parse([t,w]),2)
assert suite.sample_error('wifi-duplex-loss',parse([dict(t,dropped_first_segment=True),dict(w,dropped_first_segment=True)]),2) is None
assert suite.sample_error('wifi-client-halfclose',parse([t,w]),2)
assert suite.sample_error('wifi-v2ray-client-halfclose',parse([dict(t,target_waited_for_eof=True),dict(w,target_waited_for_eof=True)]),2) is None
assert suite.sample_error('wifi-provisioning',parse([{'result':'PASS'}]),1) is None
print('PASS: Wi-Fi suite checks both modes and scenario-specific evidence')

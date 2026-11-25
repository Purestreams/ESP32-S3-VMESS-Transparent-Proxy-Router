#!/usr/bin/env python3
"""Regression checks for the QEMU suite's test selection and PASS contract."""
import run_qemu_suite as suite

env=suite.clean_test_environment({
    'PROXY_TEST_MODES':'', 'PROXY_STRESS_ROUNDS':'0', 'PROXY_DUPLEX_BYTES':'0',
    'PROXY_EOF_SERVER':'v2ray', 'PROXY_SUITE_REF':'1', 'V2RAY':'/bin/v2ray',
})
assert env=={'PROXY_SUITE_REF':'1', 'V2RAY':'/bin/v2ray'},env
name='qemu_transparent_relay_test'
assert suite.missing_modes(name,'')==['T','W']
assert suite.missing_modes(name,'PASS T: example\n')==['W']
assert suite.missing_modes(name,'PASS T: example\nPASS W: example\n')==[]
assert suite.missing_modes('qemu_public_network',
    '{"result":"PASS","mode":"T"}\n{"result":"PASS","mode":"W"}\n')==[]
assert suite.missing_modes('qemu_public_network',
    '{"result":"PASS","mode":"T"}\n{"result":"FAIL","mode":"W"}\n')==['W']
print('PASS: suite isolates per-test overrides and requires both transport results')

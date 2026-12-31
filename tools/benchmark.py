"""Measure the shipped desktop ABI. No third-party modules or external requests."""
import argparse
import ctypes as c
import hashlib
import json
import math
import platform
import statistics
import sys
import time
from collections import Counter
from pathlib import Path


def rss():
    if sys.platform == 'win32':
        class Counters(c.Structure):
            _fields_ = [('cb', c.c_uint32), ('faults', c.c_uint32),
                        ('peak', c.c_size_t), ('working', c.c_size_t),
                        ('rest', c.c_size_t * 6)]
        counters = Counters()
        if not c.windll.psapi.GetProcessMemoryInfo(c.c_void_p(-1), c.byref(counters), c.sizeof(counters)):
            raise c.WinError()
        return counters.working, counters.peak
    fields = {k: int(v.split()[0]) * 1024 for k, v in
              (line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines())
              if k in ('VmRSS', 'VmHWM')}
    return fields['VmRSS'], fields['VmHWM']


def run(path, count):
    pin = hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest()
    config = json.dumps({'expectedBinaryHash': pin}).encode()
    initial, _ = rss()
    start = time.perf_counter_ns()
    core = c.CDLL(str(path.resolve()))
    core.rasp_init.argtypes = [c.c_char_p]
    core.rasp_init.restype = c.c_int32
    core.rasp_scan.argtypes = []
    core.rasp_scan.restype = c.c_void_p
    core.rasp_string_free.argtypes = [c.c_void_p]
    core.rasp_string_free.restype = None
    if core.rasp_init(config):
        raise RuntimeError('native initialization failed')
    init = (time.perf_counter_ns() - start) / 1e6

    def scan():
        pointer = core.rasp_scan()
        if not pointer:
            raise RuntimeError('native scan failed')
        try:
            report = json.loads(c.string_at(pointer))
            return {event['reason'] for event in report['events']}
        finally:
            core.rasp_string_free(pointer)

    begin = time.perf_counter_ns()
    reasons = Counter(scan())
    first = (time.perf_counter_ns() - begin) / 1e6
    warm, _ = rss()
    timings = []
    cpu = time.process_time_ns()
    for _ in range(count):
        begin = time.perf_counter_ns()
        reasons.update(scan())
        timings.append((time.perf_counter_ns() - begin) / 1e6)
    cpu_ms = (time.process_time_ns() - cpu) / count / 1e6
    end, peak = rss()
    if reasons['binary_hash_mismatch'] or reasons['binary_unreadable']:
        raise RuntimeError('matching executable pin was rejected')
    if core.rasp_init(b'{"expectedBinaryHash":"' + b'0' * 64 + b'"}') or 'binary_hash_mismatch' not in scan():
        raise RuntimeError('negative control failed')
    return dict(os=platform.platform(), arch=platform.machine(), library_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                load_init_ms=round(init, 3), first_scan_ms=round(first, 3), warm_scans=count,
                median_ms=round(statistics.median(timings), 3), p95_ms=round(sorted(timings)[math.ceil(.95 * count)-1], 3),
                cpu_ms_per_scan=round(cpu_ms, 3), rss_before=initial, rss_after_first=warm,
                rss_after_loop=end, process_peak_rss=peak, reasons=dict(reasons), negative_control=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('library', type=Path)
    parser.add_argument('--count', type=int, default=30)
    args = parser.parse_args()
    if not 1 <= args.count <= 1000:
        parser.error('count must be in 1..1000')
    print(json.dumps(run(args.library, args.count), sort_keys=True))

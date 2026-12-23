#!/usr/bin/env python3
"""slow.py <pid> <factor>: all processes below <pid> run for 1/<factor> of the time, in turns of 4 ms. For browsers: their own slowing down
leaves workers alone. Ends with <pid>, or when it is told to, and lets everything run again."""
import os, signal, sys, time

top, factor = int(sys.argv[1]), float(sys.argv[2])
run = 0.004
signal.signal(signal.SIGTERM, lambda *_: sys.exit())

def below(pid):
    children = {}
    for p in filter(str.isdigit, os.listdir('/proc')):
        try:
            with open(f'/proc/{p}/stat') as f: children.setdefault(int(f.read().rsplit(')', 1)[1].split()[1]), []).append(int(p))
        except OSError: pass
    out, todo = [], [pid]
    while todo:
        for c in children.get(todo.pop(), []): out.append(c); todo.append(c)
    return [p for p in out if p != os.getpid()]

def tell(pids, what):
    for p in pids:
        try: os.kill(p, what)
        except ProcessLookupError: pass

pids = []
try:
    while os.path.exists(f'/proc/{top}'):
        pids = below(top)
        for _ in range(40):
            tell(pids, signal.SIGSTOP); time.sleep(run * (factor - 1))
            tell(pids, signal.SIGCONT); time.sleep(run)
finally: tell(pids, signal.SIGCONT)

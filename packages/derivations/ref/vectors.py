#!/usr/bin/env python3
"""Writes the test vectors of standing tasks, from docs/PRIVATE_COMPUTE_PHASE2-4.md §4 alone: nothing here is taken from the Rust or the TypeScript.

python3 packages/derivations/ref/vectors.py           compares them with the files that are there
python3 packages/derivations/ref/vectors.py --write   writes them anew, after a change of a format
"""
import hashlib, hmac, json, pathlib, sys

src = pathlib.Path(__file__).resolve().parent.parent / 'src' / 'standing'
sha = lambda *parts: hashlib.sha256(b''.join(parts)).digest()
tagged = lambda tag, *parts: sha(tag.encode(), b'\0', *parts)
be = lambda n: n.to_bytes(8, 'big')
# Of what is in here, sorted keys and no spaces are canonical JSON: there is no text in which JavaScript orders or escapes otherwise
canonical = lambda value: json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()
ref = lambda digit: 'cas:sha256-' + digit * 64

def hkdf(key, info):
    """HKDF-SHA256 with an empty salt, 32 bytes."""
    return hmac.new(hmac.new(bytes(32), key, 'sha256').digest(), info + b'\x01', 'sha256').digest()

# ---- Times and leaves, which Rust has too. Counted step by step, and not by the formulas that both have

def due(first, every, until, n):
    if every == 0: return None
    at = first
    for _ in range(n):
        at += every
        if at > until: return None
    return at if at <= until else None
def changed(most, per, until, began, times):
    made, last = [], began
    for at in times:
        if per and last < at <= until and sum(x // per == at // per for x in made) < most: made.append(at); last = at
    return made
def turn(at, grace, seats, now):
    if not seats or not grace or now < at: return None
    seat = 0
    while seat + 1 < seats and now >= at + (seat + 1) * grace: seat += 1
    return seat
def leaf_text(salt, task, n, fresh, result, units, output, act):
    return b'chronolog-task-leaf/v1\0' + salt + task + be(n) + fresh + result + be(units) + output + act

lines = ['# Made by ref/vectors.py, and read by slots.test.ts and by rust/private/standing/tests/vectors.rs. `-` is none.']
said = lambda value: '-' if value is None else str(value)
lines.append('# due first every until n')
T, HOUR, MIN = 1_767_225_600_000, 3_600_000, 60_000
for case in [(T, HOUR, T + 10 * HOUR, n) for n in (0, 1, 9, 10, 11)] + [(T, HOUR, T + 10 * HOUR - 1, 10), (T, MIN, T, 0), (T, MIN, T, 1), (T, MIN, T - 1, 0), (0, 0, 5, 0), (0, MIN, 0, 0),
             (2**53 - 1, MIN, 2**53 - 1, 0), (2**53 - 1, MIN, 2**53 - 1, 1)]:
    lines.append(f"due {' '.join(map(str, case))} = {said(due(*case))}")
# A number whose product is beyond any register
lines.append(f'due 0 {2**53 - 1} {2**53 - 1} {2**53 - 1} = -')
lines.append('# changed atMost per until began times = the times that make a slot')
for most, per, until, began, times in [
    (2, 1000, 10_000, 500, [500, 501, 600, 700, 1000, 1001, 1999, 2000]),  # the third of a period makes none
    (1, 1000, 2500, 0, [1, 999, 1000, 2400, 2500, 3000]),
    (3, 1000, 10_000, 0, [5, 5, 4, 6, 3, 7]),                               # none that isn't later
    (0, 1000, 10_000, 0, [1, 2]), (1, 0, 10_000, 0, [1, 2]),
    (1, HOUR, T + HOUR, T - 1, [T, T + 1, T + HOUR, T + HOUR + 1]),
]:
    lines.append(f"changed {most} {per} {until} {began} {','.join(map(str, times))} = {','.join(map(str, changed(most, per, until, began, times))) or '-'}")
lines.append('# turn due grace seats now')
for now in (T - 1, T, T + 599_999, T + 600_000, T + 1_199_999, T + 1_200_000, T + 10 * HOUR):
    lines += [f'turn {T} 600000 {seats} {now} = {said(turn(T, 600_000, seats, now))}' for seats in (1, 2, 4)]
lines += [f'turn {T} 600000 0 {T} = -', f'turn {T} 0 2 {T} = -']
lines.append('# may_act due late now acted')
for now in (T - 1, T, T + 4999, T + 5000, T + 9999):
    lines += [f"may_act {T} 5000 {now} {acted} = {'true' if acted == 'false' and T <= now < T + 5000 else 'false'}" for acted in ('false', 'true')]
lines.append(f'may_act {T} 0 {T} false = false')
lines.append('# leaf salt task n fresh result units output act = its text, and the leaf')
parts = [bytes([d] * 32) for d in range(1, 7)]
for n, units, act in [(0, 0, bytes(32)), (7, 5_000_000, parts[5]), (0x0102030405060, 0xfffefdfcfbfaf9f8, bytes(range(32)))]:
    values = (parts[0], parts[1], n, parts[2], parts[3], units, parts[4], act)
    text = leaf_text(*values)
    lines.append('leaf ' + ' '.join(str(v) if isinstance(v, int) else v.hex() for v in values) + f' = {text.hex()} {sha(text).hex()}')

# ---- Forms, ids and keys

LOG, EXEC, FIRST, SECOND = 'a1' * 32, '11' * 32, '22' * 32, '33' * 32
every = {
    'format': 'chronolog-task/v1', 'work': ref('5'), 'base': '66' * 32, 'sealed': True, 'maxFuel': 5_000_000,
    'runs': {'mode': 'trusted', 'executor': EXEC, 'standby': [FIRST, SECOND]},
    'when': {'every': HOUR, 'first': T},
    'reads': [{'log': LOG, 'domain': '/prices', 'path': ['topic', 'prices', 'größe', 7]}],
    'fetch': ['quotes'], 'carry': True, 'untilMs': T + 30 * 24 * HOUR, 'graceMs': 600_000, 'act': {'most': 1024, 'waitMs': 0, 'lateMs': HOUR},
}
on_change = {
    **every, 'sealed': False, 'runs': {'mode': 'trusted', 'executor': EXEC, 'standby': []},
    'when': {'row': {'log': LOG, 'domain': '/', 'path': ['topic', 'orders', [5, 'open'], [4, 'gold']]}, 'atMost': 10, 'per': HOUR},
    'reads': [], 'fetch': [], 'carry': False, 'act': None,
}
without = lambda value, *names: {k: v for k, v in value.items() if k not in names}
ids = lambda task: {'id': tagged('chronolog-task/v1', canonical(without(task, 'format'))).hex(), 'draftId': tagged('chronolog-task-draft/v1', canonical(without(task, 'format', 'work'))).hex()}
KEY = bytes(range(32))
slot = {
    'n': 7, 'due': T + 7 * HOUR, 'rows': [{'root': '77' * 32, 'path': every['reads'][0]['path'], 'value': ref('8')}, {'root': '77' * 32, 'path': ['topic', 'none'], 'value': None}],
    'receipts': [ref('9')], 'carry': ref('a'),
}
bare = {'n': 0, 'due': T, 'rows': [], 'receipts': [], 'carry': None}
def fresh(s):
    bare_hash = lambda r: None if r is None else r.removeprefix('cas:sha256-')
    return tagged('chronolog-task-fresh/v1', canonical({'rows': [[r['root'], r['path'], bare_hash(r['value'])] for r in s['rows']], 'receipts': s['receipts'], 'carry': bare_hash(s['carry'])})).hex()
record = {'format': 'chronolog-run-record/v1', 'fn': ref('6'), 'inputs': {'argv': ['watch'], 'maxFuel': 5_000_000}, 'context': None, 'answers': []}
what = {'pay': {'to': 'b2' * 32, 'amount': '50'}}
task_id = ids(every)['id']
forms = {
    'about': 'docs/PRIVATE_COMPUTE_PHASE2-4.md §4, made by ref/vectors.py. Keys follow from `key`.',
    'tasks': [{'task': task, **ids(task)} for task in (every, on_change)],
    'key': KEY.hex(), 'workKey': hkdf(KEY, b'chronolog-task-work/v1').hex(),
    'slotKeys': [{'n': n, 'key': hkdf(KEY, b'chronolog-task-slot/v1' + be(n)).hex()} for n in (0, 1, 2**53 - 1)],
    'slots': [{'slot': s, 'fresh': fresh(s)} for s in (slot, bare)],
    'record': record, 'slotRecord': {**record, 'inputs': {**record['inputs'], 'slot': slot}},
    'act': {'task': task_id, 'n': 7, 'what': what, 'hash': tagged('chronolog-task-act/v1', canonical({'task': task_id, 'n': 7, 'what': what})).hex()},
}

files = {'standing.vectors.txt': '\n'.join(lines) + '\n', 'forms.vectors.json': json.dumps(forms, indent=2, ensure_ascii=False) + '\n'}
for name, text in files.items():
    if sys.argv[1:] == ['--write']: (src / name).write_text(text, encoding='utf-8')
    elif (src / name).read_text(encoding='utf-8') != text: sys.exit(f'{name} is not what this makes')

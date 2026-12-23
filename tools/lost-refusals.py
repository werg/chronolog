#!/usr/bin/env python3
"""The refusals that a merge lost: checks its parents make and it doesn't.

    python3 -I tools/lost-refusals.py [merge] [folder...]     a merge, HEAD if none is named
    python3 -I tools/lost-refusals.py --open [folder...]      one that is not committed yet: the working tree against HEAD and MERGE_HEAD

Run it at the top of any repository, on every merge. `folder`: where its code lies, `*` for any one name ('packages/*/src' rust);
without one it is Chronolog's. Exit 1 if there are any.

A refusal is a line of code that throws, rejects, or returns false or null, or the condition in front of it. It is lost if a parent
has it, the merge doesn't, and no parent took it away: it is new on that side, or it stood in the common ancestor and still
stands in every parent. Lines are compared without white space, over all files, so moved code counts as there. A line somebody
reworded shows up too: look whether its check is still made. Tests, fixtures and generated files are left out."""
import os, re, subprocess, sys

def git(*a):
    r = subprocess.run(['git', *a], capture_output=True, text=True, errors='replace')
    if r.returncode: sys.exit(f'git {" ".join(a)}: {r.stderr.strip()}')
    return r.stdout

CHRONOLOG = ['packages/*/src', 'rust', 'proofs', 'protocols', 'guests']
KIND = re.compile(r'\.([cm]?[jt]sx?|rs|lean|py|sql|sol)$')
SKIP = re.compile(r'\.test\.|fixture|\.generated\.|/tests?/')
REFUSES = re.compile(r"\breject(ed)?\(|refuse\w*\(|\bthrow\b|\breturn (false|null)\b|return Err\(|\bbail!|\bensure!|_INVALID|_UNAUTHORIZED|_REQUIRED")
norm = lambda t: re.sub(r'\s+', '', t)

def files(ref):
    names = git('ls-files') if ref is None else git('ls-tree', '-r', '--name-only', ref)
    return [f for f in names.split('\n') if IN.match(f) and KIND.search(f) and not SKIP.search(f)]

def contents(ref):
    fs = files(ref)
    if ref is None: return {f: open(f, errors='replace').read() for f in fs}
    out = subprocess.run(['git', 'cat-file', '--batch'], input='\n'.join(f'{ref}:{f}' for f in fs).encode(), capture_output=True).stdout
    got, at = {}, 0
    for f in fs:
        end = out.index(b'\n', at); size = int(out[at:end].split()[-1])
        got[f] = out[end + 1:end + 1 + size].decode(errors='replace'); at = end + 1 + size + 1
    return got

def refusals(tree):
    out = {}
    for f, text in tree.items():
        lines = text.split('\n')
        for i, line in enumerate(lines):
            t = line.strip()
            if t.startswith(('*', '//', '/*')) or not REFUSES.search(t): continue
            for one in ([t] if len(norm(t)) > 24 else [lines[i - 1].strip() + ' ' + t if i else t]):
                out.setdefault(norm(one), (f, i + 1, one))
    return out

args = sys.argv[1:]
is_open = args[:1] == ['--open']
named = is_open or (args and not os.path.exists(args[0]) and '*' not in args[0])
folders = args[1:] if named else args
IN = re.compile('^(' + '|'.join(re.escape(f.rstrip('/')).replace(r'\*', '[^/]+') for f in folders or CHRONOLOG) + ')/')
if is_open: merge, parents = None, ['HEAD', *open(git('rev-parse', '--git-path', 'MERGE_HEAD').strip()).read().split()]
else:
    merge = args[0] if named else 'HEAD'; parents = git('rev-list', '--parents', '-n1', merge).split()[1:]
if len(parents) < 2: sys.exit(f'{merge} is no merge')
now = norm('\n'.join(contents(merge).values()))
base = norm('\n'.join(contents(git('merge-base', *parents).split()[0]).values()))
trees = [contents(p) for p in parents]
whole = [norm('\n'.join(t.values())) for t in trees]
lost = {}
for n, tree in enumerate(trees):
    for key, where in refusals(tree).items():
        if key in now or (key in base and not all(key in w for w in whole)): continue
        lost.setdefault(key, (*where, []))[3].append(parents[n][:9])
for f, line, text, of in sorted(lost.values(), key=lambda v: v[:2]): print(f'{f}:{line} [{", ".join(of)}]\n    {text[:260]}')
print(f'{len(lost)} refusal(s) of the parents are not in {merge or "the working tree"}')
sys.exit(1 if lost else 0)

#!/usr/bin/env python3
"""proofs/system/fixtures/script-lines.json: what this Linux makes of the first lines of scripts.

script-lines.py <program that prints its arguments in hex, a line each> <out>
"""
import errno, json, os, subprocess, sys, tempfile

show, out = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
B = b'#!'
files = [
    B + b'i\n', B + b'i', B + b' \t i\n', B + b'i a\n', B + b'i a', B + b'i  a b\t c \t \n', B + b'i\ta\n', B + b'i a\r\n', B + b'i\r\n', B + b'i -x -y z\nmore\n', B + b'i a\n\n#!other\n',
    B, B + b'\n', B + b' \t \n', B + b' ', b'', b'#', b' #!i\n', b'#\n!i\n', b'i\n', b'echo\n',
    B + b'i\0 a\n', B + b'i a\0b\n', B + b'i \0\n', B + b'\0i\n', B + b'i a \0 b\n', B + b' \0\n',
    # The buffer ends after 256 bytes, of which the last one is no part of the text
    *(B + b'i ' + b'a' * n + end for n in (250, 251, 252, 253, 300) for end in (b'\n', b'')),
    *(B + b'n' * n + end for n in (251, 252, 253, 254, 255, 300) for end in (b'\n', b'', b' a\n')),
    *(B + b' ' * n + b'i a\n' for n in (249, 250, 251, 252, 253, 254)),
    *(B + b'i' + b' ' * n + end for n in (252, 253, 300) for end in (b'\n', b'a\n')),
    B + b'i ' + 'ä'.encode() * 100 + b'\n',
]
lines = []
with tempfile.TemporaryDirectory() as folder:
    os.chdir(folder)
    for name in [b'i', b'i\r', *(b'n' * n for n in range(240, 256))]:
        os.symlink(os.fsencode(show), name)
    for file in files:
        with open('script', 'wb') as f:
            f.write(file)
        os.chmod('script', 0o755)
        line = {'file': file.hex()}
        try:
            said = subprocess.run(['./script', 'end'], executable=b'./script', capture_output=True, check=True).stdout.splitlines()
            args = [bytes.fromhex(arg.decode()) for arg in said]
            assert args[-2:] == [b'./script', b'end'] and len(args) in (3, 4), args
            line['interpreter'] = args[0].decode()
            if len(args) == 4:
                line['argument'] = args[1].decode()
        except OSError as error:
            # An interpreter without a name is the directory
            assert error.errno in (errno.ENOEXEC, errno.EACCES), (file, error)
            if error.errno == errno.EACCES:
                line['interpreter'] = ''
        lines.append(line)
with open(out, 'w') as f:
    f.write('[\n' + ',\n'.join(' ' + json.dumps(line) for line in lines) + '\n]\n')

"""Static BRC-100 cross-check. No compiler, chain, wallet or generated output."""
import hashlib
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def require(condition, label):
    if not condition:
        raise ValueError(label)


def check():
    standards = json.loads((ROOT / 'planning/brc-coverage.json').read_text(encoding='utf8'))['standards']
    pin = next(entry for entry in standards if entry['number'] == 100)
    raw = (ROOT / pin['path']).read_bytes()
    require(hashlib.sha256(raw).hexdigest() == pin['sha256'], 'BRC-100 pin mismatch')
    spec = raw.decode('utf8')
    bend = (ROOT / 'pkgs/wallet/interface100.bend').read_text(encoding='utf8')
    review = (HERE / '0100.md').read_text(encoding='utf8')
    codes = re.findall(r'^\| (\d+)\s+\| `(\w+)`\s+\|', spec, re.M)
    require([int(n) for n, _ in codes] == list(range(1, 29)), 'Unexpected call code domain')
    names = [name for _, name in codes]
    require(len(set(names)) == len(names), 'Repeated method name')
    require(re.findall(r'^  (\w+): \($', spec.replace('\r\n', '\n'), re.M) == names,
            'Type declarations differ from ABI call codes')
    require(re.findall(r'^#### (\d+)\. `(\w+)`', spec, re.M) == codes,
            'ABI sections differ from call codes')
    require(re.findall(r'^\| (\d+) \| \[(\w+)\]\(', review, re.M) == codes,
            'Review missing a method, out of order or duplicated')
    variants = [name[0].upper() + name[1:] for name in names]

    def body(symbol):
        return bend.split('def ' + symbol + '(', 1)[1].split('\n\n', 1)[0]

    actual = re.findall(r'case Methods\.(\w+)\{\}:\s+(\d+)', body('call_code'))
    require(actual == list(zip(variants, [n for n, _ in codes])), 'Bend call-code mismatch')
    require(re.findall(r'case Req(\w+)\{', body('validate_request')) == variants,
            'Request validation cases differ from pin')
    require(re.findall(r'case Resp(\w+)\{', body('validate_response')) == variants + ['Error', 'Unsupported'],
            'Response validation cases differ from pin')
    active = re.findall(r'case Req(\w+)\{', body('execute_engine_with_host.authorized'))
    expected = [variants[n - 1] for n in (1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12, 13, 14, 15, 16)]
    require(sorted(active) == sorted(expected) and 'RespUnsupported{' in body('dispatch_host_reply'),
            'Implementation changed, reassess method verdicts')
    # A line number within bounds can still point to an unrelated method.
    spec_lines, bend_lines = spec.splitlines(), bend.splitlines()
    rows = re.findall(r'^\| \d+ \| \[\w+\].*$', review, re.M)
    for (code, name), variant, row in zip(codes, variants, rows, strict=True):
        anchors = [int(num) - 1 for num in re.findall(r'#L(\d+)\)', row)]
        require(len(anchors) == 5 and min(anchors) >= 0, f'{name} missing links')
        abi, decl, req, res, run = anchors
        require(spec_lines[abi].startswith(f'#### {code}. `{name}`') and
                spec_lines[decl].strip() == f'{name}: (', f'{name} stale spec links')
        require('case Req' + variant + '{' in bend_lines[req] and
                'case Resp' + variant + '{' in bend_lines[res], f'{name} stale validation links')
        if variant in active and int(code) not in (9, 10):
            function = re.sub(r'(?<!^)(?=[A-Z])', '_', name).lower()
            require(bend_lines[run].startswith('def exec_' + function + '(') and
                    '[Partial ·' in row, f'{name} stale execution link or verdict')
        else:
            require(('RespUnsupported{' in bend_lines[run] or 'dispatch_host_reply' in bend_lines[run]) and '[Host gap ·' in row,
                    f'{name} stale host boundary')
    print('PASS pinned BRC-100 table, declarations, ABI sections, Bend codes, validation cases and dispatcher inventory')


if __name__ == '__main__':
    check()

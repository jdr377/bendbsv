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
    require('execute_engine_with_host.admit(reserved_coin_request(req), ctx, host, req)' in
            body('execute_engine_with_host.authorized'), 'Reassess reserved protocol admission')
    dispatcher = body('execute_engine_with_host.admit')
    active = re.findall(r'case Req(\w+)\{', dispatcher)
    expected = variants[:16]
    require(sorted(active) == sorted(expected), 'Explicit dispatch changed, reassess method verdicts')
    require(re.search(r'case _:\s+dispatch_host_reply\(req, reply, st\)', dispatcher) and
            'RespUnsupported{' in body('dispatch_host_reply'),
            'Default host fallback changed, reassess method verdicts')
    require(re.search(r'case ReqRelinquishOutput\{args\}:\s+exec_relinquish_output\(args, st\)', dispatcher),
            'Relinquishment must route to the typed state transition')
    require(re.search(r'case ReqRevealCounterpartyKeyLinkage\{_\}:\s+engine_err\(st, "ERR_NOT_PERMITTED"', dispatcher),
            'Counterparty linkage refusal changed')
    require(re.search(r'case ReqRevealSpecificKeyLinkage\{args\}:\s+exec_reveal_specific_key_linkage_with_host\(args, reply, st\)', dispatcher) and
            'exec_reveal_specific_key_linkage.name(' in body('exec_reveal_specific_key_linkage_with_host') and
            'exec_reveal_specific_key_linkage.check(' in body('exec_reveal_specific_key_linkage.name') and
            'ERR_NOT_PERMITTED' in body('exec_reveal_specific_key_linkage.check') and
            'dispatch_host_reply(req, reply, st)' in body('exec_reveal_specific_key_linkage.check'),
            'Specific linkage must both forbid the payment namespace and route eligible requests to the host')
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
        if int(code) == 9:
            require(bend_lines[run].strip() == 'case ReqRevealCounterpartyKeyLinkage{_}:' and
                    '[Restricted ·' in row, f'{name} stale denial link or verdict')
        elif int(code) == 10:
            require(bend_lines[run].startswith('def exec_reveal_specific_key_linkage_with_host(') and
                    '[Host gap ·' in row, f'{name} stale guarded host boundary')
        elif variant in active:
            function = re.sub(r'(?<!^)(?=[A-Z])', '_', name).lower()
            require(bend_lines[run].startswith('def exec_' + function + '(') and
                    '[Partial ·' in row, f'{name} stale execution link or verdict')
        else:
            require(bend_lines[run].startswith('def dispatch_host_reply(') and '[Host gap ·' in row,
                    f'{name} stale host boundary')
    print('PASS pinned BRC-100 table, declarations, ABI sections, Bend codes, validation cases and dispatcher inventory')


if __name__ == '__main__':
    check()

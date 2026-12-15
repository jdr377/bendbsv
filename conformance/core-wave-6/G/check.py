"""Track-G (bsv-av1e.35) focused runner.

  python -B conformance/core-wave-6/G/check.py
      Compile interface100.bend + receive_discovery.bend to ESM via
      scripts/conformance.py --prepare-artifact (bounded WSL harness,
      defaults only) and run driver.mjs over the frozen lanes:
      G01/G02/G03 (iface), G03-rcv/G04 (rcv). Also runs the
      altered-expectation self-test (a mutated expectation must FAIL).

  python -B conformance/core-wave-6/G/check.py --consumer <artifacts-dir> [node]
      Additionally run the G06 receive-to-spend trace through the built
      C and JS consumer artifacts (adapters/consumer/build.py output):
      identical observable outputs required from both consumers.

Exit 0 iff every lane passes. Pins: BRC-29/100/155 hashes are read from
planning/brc-coverage.json and reported; ReferenceRepos is not present
in this worktree (read-only verification against the main checkout was
done at authoring time and is recorded in README.md).
"""
import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DRIVER = HERE / 'driver.mjs'

IFACE_LANES = ['G01.jsonl', 'G02.jsonl', 'G03.jsonl']
RCV_LANES = ['G03-rcv.jsonl', 'G04.jsonl']
EXPECTED_COUNTS = {'G01.jsonl': 17, 'G02.jsonl': 11, 'G03.jsonl': 9,
                   'G03-rcv.jsonl': 10, 'G04.jsonl': 32}


def load_gen():
    spec = importlib.util.spec_from_file_location('ggen', HERE / 'generate_fixtures.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def prepare(entry):
    cp = subprocess.run([sys.executable, '-B', 'scripts/conformance.py',
                         '--prepare-artifact', entry],
                        cwd=ROOT, capture_output=True, text=True,
                        encoding='utf-8', errors='replace')
    if cp.returncode != 0:
        raise RuntimeError(f'prepare-artifact {entry} failed:\n{cp.stdout}\n{cp.stderr}')
    plan = None
    text = cp.stdout + cp.stderr
    try:
        plan = json.loads(text)
    except ValueError:
        start = text.rfind('{')
        while start >= 0 and plan is None:
            try:
                plan = json.loads(text[start:])
            except ValueError:
                start = text.rfind('{', 0, start)
    if not plan or not plan.get('artifact'):
        raise RuntimeError(f'prepare-artifact {entry} returned no artifact')
    path = Path(plan['artifact'])
    if not path.is_absolute():
        path = (ROOT / path).resolve()
    return path, plan.get('source_sha256')


def run_driver(artifact, fixtures, node):
    cp = subprocess.run([node, str(DRIVER), str(artifact), str(fixtures)],
                        cwd=ROOT, capture_output=True, text=True,
                        encoding='utf-8', errors='replace')
    return cp.returncode, cp.stdout + cp.stderr


def structural():
    errs = []
    cov = json.loads((ROOT / 'planning/brc-coverage.json').read_text(encoding='utf-8'))
    pins = {s['number']: s for s in cov['standards']}
    for n in (29, 100, 155):
        if n not in pins or len(pins[n].get('sha256', '')) != 64:
            errs.append(f'pin missing for BRC-{n}')
    seen = set()
    for name, want in EXPECTED_COUNTS.items():
        path = HERE / name
        if not path.exists():
            errs.append(f'{name}: missing')
            continue
        rows = [json.loads(l) for l in path.read_text(encoding='utf-8').splitlines() if l.strip()]
        if len(rows) != want:
            errs.append(f'{name}: {len(rows)} rows != {want}')
        for r in rows:
            if r['id'] in seen:
                errs.append(f"{name}: duplicate id {r['id']}")
            seen.add(r['id'])
            if not r.get('source'):
                errs.append(f"{name}: {r['id']} lacks source")
    return errs


def self_test(iface_artifact, rcv_artifact, node, tmp):
    """Altered-expectation control: mutate one expected value in each
    lane; the driver must FAIL that row (proves the harness reads the
    frozen expectation rather than echoing the implementation)."""
    ok = True
    for artifact, lane in ((iface_artifact, 'G01.jsonl'), (rcv_artifact, 'G03-rcv.jsonl')):
        rows = [json.loads(l) for l in (HERE / lane).read_text(encoding='utf-8').splitlines() if l.strip()]
        rows[0] = json.loads(json.dumps(rows[0]))
        rows[0]['expected']['value'] = 'ALTERED-EXPECTATION-CONTROL'
        mut = Path(tmp) / f'mut-{lane}'
        mut.write_text(''.join(json.dumps(r, ensure_ascii=True) + '\n' for r in rows), encoding='utf-8')
        code, out = run_driver(artifact, mut, node)
        needle = f"FAIL {rows[0]['id']} "
        if needle not in out or 'RESULT ok' in out:
            print(f'SELF-TEST FAIL: mutated lane {lane} was not rejected')
            ok = False
        else:
            print(f'SELF-TEST PASS: mutated expectation in {lane} rejected')
    return ok


def parse_kv(stdout):
    out = {}
    for line in stdout.strip().splitlines():
        if '=' in line:
            k, v = line.split('=', 1)
            out[k.strip()] = v.strip()
    return out


def run_c_consumer(art_dir):
    gen = load_gen()
    vecs = gen.build_consumer_vectors()
    c_dir = art_dir / 'c'
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        lines = ['#ifndef W6G_VECTORS_H', '#define W6G_VECTORS_H', '#include <stdint.h>']
        for name, hx in vecs.items():
            if name in ('prefix', 'suffix0', 'suffix1'):
                continue
            raw = bytes.fromhex(hx)
            body = ', '.join(f'0x{b:02x}' for b in raw)
            lines.append(f'static const uint8_t {name}[{len(raw)}] = {{{body}}};')
        lines.append('#endif')
        (tmp_path / 'vectors.h').write_text('\n'.join(lines) + '\n', encoding='utf-8')
        c_bin = tmp_path / 'consumer_c'
        subprocess.run(
            ['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2',
             f'-I{c_dir / "include"}', f'-I{tmp_path}',
             str(HERE / 'consumer.c'), str(c_dir / 'lib' / 'libbendbsv.a'),
             '-pthread', '-o', str(c_bin)],
            check=True)
        c_res = subprocess.run(
            [str(c_bin), str(c_dir / 'libexec' / 'bendbsv-worker'),
             str(c_dir / 'libexec' / 'bendbsv-wallet-worker')],
            capture_output=True, text=True)
    if c_res.returncode != 0:
        print('C consumer failed:', c_res.stderr, c_res.stdout, file=sys.stderr)
        return None
    return parse_kv(c_res.stdout)


def run_js_consumer(js_dir, node_bin):
    gen = load_gen()
    vecs = gen.build_consumer_vectors()
    script = str(HERE / 'consumer.mjs')
    esm = str(js_dir)
    if node_bin.endswith('.exe'):
        script = subprocess.check_output(['wslpath', '-w', script], text=True).strip()
        esm = subprocess.check_output(['wslpath', '-w', esm], text=True).strip()
    js_res = subprocess.run(
        [node_bin, script, esm],
        input=json.dumps(vecs), capture_output=True, text=True)
    if js_res.returncode != 0:
        print('JS consumer failed:', js_res.stderr, js_res.stdout, file=sys.stderr)
        return None
    return parse_kv(js_res.stdout)


def print_kv(out):
    for k, v in out.items():
        print(f'{k}: {v}')


def consumer_lane(art_dir, node_bin):
    c_out = run_c_consumer(art_dir)
    if c_out is None:
        return False
    js_out = run_js_consumer(art_dir / 'js' / 'esm', node_bin)
    if js_out is None:
        return False
    if c_out != js_out:
        print('MISMATCH between C and JS outputs!', file=sys.stderr)
        print('C :', c_out, file=sys.stderr)
        print('JS:', js_out, file=sys.stderr)
        return False
    for k, v in c_out.items():
        print(f'  {k}: {v}')
    print(f'OK: {len(c_out)} G06 receive-to-spend checks match across C and JS.')
    return True


def main():
    args = sys.argv[1:]
    consumer_dir = None
    consumer_c = consumer_js = None
    node_bin = shutil.which('node') or 'node'
    i = 0
    while i < len(args):
        if args[i] == '--consumer' and i + 1 < len(args):
            consumer_dir = Path(args[i + 1]).resolve()
            i += 2
        elif args[i] == '--consumer-c' and i + 1 < len(args):
            consumer_c = Path(args[i + 1]).resolve()
            i += 2
        elif args[i] == '--consumer-js' and i + 1 < len(args):
            consumer_js = Path(args[i + 1]).resolve()
            i += 2
        elif not args[i].startswith('--'):
            node_bin = args[i]
            i += 1
        else:
            i += 1

    # Single-consumer modes (used when cc/ELF workers and node live in
    # different environments, e.g. WSL + Windows node.exe): print only
    # the observable kv lines for cross-environment comparison.
    if consumer_c is not None:
        out = run_c_consumer(consumer_c)
        if out is None:
            return 1
        print_kv(out)
        return 0
    if consumer_js is not None:
        out = run_js_consumer(consumer_js, node_bin)
        if out is None:
            return 1
        print_kv(out)
        return 0

    errs = structural()
    for e in errs:
        print(f'STRUCTURAL FAIL: {e}')
    if errs:
        return 2

    (ROOT / '.scratch').mkdir(exist_ok=True)  # conformance.py ESM cache dir
    iface_artifact, iface_sha = prepare('pkgs/wallet/interface100.bend')
    rcv_artifact, rcv_sha = prepare('pkgs/protocols/receive_discovery.bend')
    print(f'artifacts: interface100 sha256={iface_sha} receive_discovery sha256={rcv_sha}')

    ok = True
    with tempfile.TemporaryDirectory() as tmp:
        ok = self_test(iface_artifact, rcv_artifact, node_bin, tmp) and ok

    for lane in IFACE_LANES:
        code, out = run_driver(iface_artifact, HERE / lane, node_bin)
        print(out.rstrip())
        ok = ok and code == 0
    for lane in RCV_LANES:
        code, out = run_driver(rcv_artifact, HERE / lane, node_bin)
        print(out.rstrip())
        ok = ok and code == 0

    if consumer_dir is not None:
        ok = consumer_lane(consumer_dir, node_bin) and ok

    print('RESULT ok' if ok else 'RESULT fail')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())

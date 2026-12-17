"""Exercise the old FileCasStore's version-check/write gap on disposable data.
Run from the repository root under agent_job.sh and run_bounded.py.
Exit 1 means a lost update, 0 means one success and one explicit conflict.
Instrumentation errors are inconclusive, never a pass.
"""
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from check_wallet_snapshot import copy_package, git

# Pause *after* both contenders pass the original version check. Only the
# scheduling is changed. The actual read, comparison, write and rename run.
PROBE = """
import { FileCasStore } from './src/adapters/store_file_cas.mjs';
import { writeFileSync, existsSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
const store = new FileCasStore('./synthetic.json');
const name = process.argv[2];
if (name) {
  const before = store.load();
  if (before.version !== 0) throw Error('unexpected initial version');
  const write = store._atomicWrite.bind(store);
  store._atomicWrite = record => {
    writeFileSync(name + '.ready', '1');
    const limit = Date.now() + 5000;
    const wait = new Int32Array(new SharedArrayBuffer(4));
    while (!existsSync('A.ready') || !existsSync('B.ready')) {
      if (Date.now() >= limit) throw Error('barrier timeout: inconclusive');
      Atomics.wait(wait, 0, 0, 5);
    }
    write(record);
  };
  try {
    const version = store.commitCas(0, before.stateBytes, [], {writer:name});
    console.log(name, 'committed', version);
  } catch (err) {
    if (err.code !== 'CAS_CONFLICT') throw err;
    process.exitCode = 3;
  }
} else {
  const statuses = await Promise.all(['A','B'].map(async writer => {
    const child = spawn(process.execPath, ['probe.mjs', writer], {stdio:'inherit'});
    return (await once(child, 'exit'))[0];
  }));
  const after = store.load();
  console.log('child exits', statuses, 'durable version', after.version, 'writer', after.metadata?.writer);
  if (after.version !== 1 || !['A','B'].includes(after.metadata?.writer)) process.exit(2);
  if (statuses.every(code => code === 0)) {
    console.log('FAIL same-version double success, one update lost');
    process.exit(1);
  }
  if (!statuses.includes(0) || !statuses.includes(3)) process.exit(2);
  console.log('PASS one committed, one rejected');
}
"""


def main(build, manifest):
    wallet = ROOT.parent / "bendbsv-wallet"
    rev = git(wallet, "rev-parse", "HEAD")
    print("Wallet", rev, "standalone store, synthetic metadata only", flush=True)
    with tempfile.TemporaryDirectory(prefix="cas-check-") as temp:
        dest = Path(temp)
        archive = dest / "src.tar"
        subprocess.run(["git", "archive", "-o", str(archive), rev, "src", "package.json"],
                       cwd=wallet, check=True)
        with tarfile.open(archive) as tf:
            tf.extractall(dest, filter="data")
        copy_package(build, json.loads(manifest.read_text().splitlines()[-1]),
                     dest / "node_modules/@bendbsv/core")
        (dest / "probe.mjs").write_text(PROBE)
        proc = subprocess.run(["node", "probe.mjs"], cwd=dest, text=True, stdout=subprocess.PIPE)
        print(proc.stdout, end="")
        if proc.returncode == 1 and "FAIL same-version double success" in proc.stdout:
            return 1
        if proc.returncode == 0 and "PASS one committed, one rejected" in proc.stdout:
            return 0
        return 2


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]), Path(sys.argv[2])))

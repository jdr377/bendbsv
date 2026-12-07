import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const [artifactPath, batchPath] = process.argv.slice(2);
if (!artifactPath || !batchPath) {
  throw new Error("usage: esm_line_driver.mjs <artifact> <batch>");
}

const { default: runner } = await import(pathToFileURL(artifactPath).href);
const lines = readFileSync(batchPath, "utf8").replace(/\r?\n$/, "").split(/\r?\n/);
let failed = false;
for (const line of lines) {
  const verdict = runner.run_line(line);
  if (verdict?.$ !== "Tuple" || typeof verdict.fst !== "string" || typeof verdict.snd !== "boolean") {
    throw new Error("Bend run_line returned an invalid verdict");
  }
  console.log(verdict.fst);
  failed ||= !verdict.snd;
}
console.log(failed ? "RESULT fail" : "RESULT ok");
process.exitCode = failed ? 1 : 0;

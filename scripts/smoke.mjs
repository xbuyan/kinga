// Smoke test for the browser build: loads web/kinga.wasm in Node and
// checks the global "kinga" object. Usage: node scripts/smoke.mjs [dir]
// where dir holds kinga.wasm and wasm_exec.js (default: web/).
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const dir = process.argv[2]
  ? path.resolve(process.argv[2])
  : fileURLToPath(new URL("../web/", import.meta.url));
await import(pathToFileURL(path.join(dir, "wasm_exec.js")).href);
const go = new globalThis.Go();
const wasm = await WebAssembly.instantiate(
  fs.readFileSync(path.join(dir, "kinga.wasm")), go.importObject);
go.run(wasm.instance); // never resolves: Go main blocks in select{}
for (let i = 0; i < 100 && !globalThis.kinga; i++) {
  await new Promise((r) => setTimeout(r, 50));
}
if (!globalThis.kinga) {
  console.error("FAIL: the kinga object never appeared");
  process.exit(1);
}
const k = globalThis.kinga;

let total = 0;
let failed = 0;
function check(name, ok, detail = "") {
  total++;
  if (!ok) failed++;
  console.log((ok ? "ok   " : "FAIL ") + name + (ok ? "" : "  " + detail));
}

const phrase = "abandon ".repeat(11) + "about";
const w = k.splitWallet(phrase);
check("wallet split gives 3 shares", !w.error && w.shares.length === 3, w.error);
check("wallet setID is 16 lowercase hex",
  typeof w.setID === "string" && /^[0-9a-f]{16}$/.test(w.setID), String(w.setID));
check("wallet setID is stable for the same phrase", k.splitWallet(phrase).setID === w.setID);
const r1 = k.recoverWallet(w.shares[0] + "\n", "  " + w.shares[2] + "\r\n");
check("wallet round trip with pasted whitespace", r1.value === phrase && !r1.error, r1.error);
const same = k.recoverWallet(w.shares[0], w.shares[0]);
check("same share twice is rejected", !!same.error && !same.value, JSON.stringify(same));

const p = k.splitPassphrase("correct horse battery");
check("passphrase split gives 3 shares", !p.error && p.shares.length === 3, p.error);
check("passphrase setID is 16 lowercase hex",
  typeof p.setID === "string" && /^[0-9a-f]{16}$/.test(p.setID), String(p.setID));
const r2 = k.recoverPassphrase(p.shares[1], p.shares[2]);
check("passphrase round trip", r2.value === "correct horse battery" && !r2.error, r2.error);

const wk = k.recoverPassphrase(w.shares[0], w.shares[1]);
check("wallet shares rejected as passphrase", wk.error.startsWith("Share 1:"), wk.error);
check("missing argument returns an error", k.recoverWallet().error.startsWith("Share 1:"));
check("bad phrase is rejected", !!k.splitWallet("abandon").error);
check("empty log is reported", k.verifyLog("  \n").error.startsWith("No records"));
check("garbage log fails verification",
  k.verifyLog("not json").error.startsWith("Log verification failed"));

console.log(`${total - failed}/${total} passed`);
process.exit(failed === 0 ? 0 : 1);

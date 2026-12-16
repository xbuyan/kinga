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
check("missing argument returns an error", k.recoverWallet().error.startsWith("Paste the shares"));
check("bad phrase is rejected", !!k.splitWallet("abandon").error);
check("empty log is reported", k.verifyLog("  \n").error.startsWith("No records"));
check("garbage log fails verification",
  k.verifyLog("not json").error.startsWith("Log verification failed"));

// k-of-n: the set itself says how many shares it needs.
const kn = k.splitWallet(phrase, 3, 5);
check("3-of-5 split gives 5 v2 shares with captions and a summary",
  !kn.error && kn.shares.length === 5 && kn.labels.length === 5 && kn.summary.length >= 3 &&
  kn.shares.every((x) => x.startsWith("kinga2-")), JSON.stringify(kn.error));
const pick3 = [kn.shares[4], kn.shares[0], kn.shares[2]];
const kr = k.recoverWallet(pick3.join("\n"));
check("3-of-5 recovers from three pasted lines", kr.value === phrase && !kr.error, kr.error);
const ka = k.recoverWallet(...pick3);
check("3-of-5 recovers from three arguments", ka.value === phrase && !ka.error, ka.error);
const few = k.recoverWallet(kn.shares[0] + "\n" + kn.shares[1]);
check("two shares of a 3-of-5 set name the shape", few.error.includes("3-of-5") && !few.value, few.error);
check("invalid shape is rejected", k.splitWallet(phrase, 1, 3).error.includes("not valid"));
const pk = k.splitPassphrase("correct horse battery", 3, 5);
const pr = k.recoverPassphrase([pk.shares[1], pk.shares[3], pk.shares[4]].join("\n"));
check("3-of-5 passphrase round trip", pr.value === "correct horse battery" && !pr.error, pr.error);

console.log(`${total - failed}/${total} passed`);
process.exit(failed === 0 ? 0 : 1);

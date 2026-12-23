import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { stripXmlComments } from "./validate-workflows.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const config = fs.readFileSync(path.join(root, "web/wrangler.toml"), "utf8");
const commandLine = config.match(/^command = (".*")$/m);
assert.ok(commandLine, "Wrangler must define a custom build command");
// The quoted TOML basic string used here contains only JSON-compatible escapes.
const buildCommand = JSON.parse(commandLine[1]);

function runBuild({ prebuilt, entrypoint }) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vpngate-worker-build-test-"));
  try {
    const bin = path.join(dir, "bin");
    const home = path.join(dir, "home");
    fs.mkdirSync(bin);
    fs.mkdirSync(path.join(home, ".cargo"), { recursive: true });
    fs.writeFileSync(path.join(home, ".cargo/env"), "");
    for (const name of ["rustc", "rustup", "cargo", "worker-build"]) {
      fs.writeFileSync(path.join(bin, name), `#!/bin/sh\necho ${name} >> "$BUILD_LOG"\n`, { mode: 0o755 });
    }
    if (entrypoint !== undefined) {
      fs.mkdirSync(path.join(dir, "build"));
      fs.writeFileSync(path.join(dir, "build/index.js"), entrypoint);
    }
    const log = path.join(dir, "commands.log");
    const env = { ...process.env, HOME: home, PATH: `${bin}:${process.env.PATH}`, BUILD_LOG: log };
    if (prebuilt) env.VPNGATE_USE_PREBUILT_WORKER = "1";
    else delete env.VPNGATE_USE_PREBUILT_WORKER;
    const result = spawnSync("bash", ["-c", buildCommand], { cwd: dir, env, encoding: "utf8" });
    return { ...result, commands: fs.existsSync(log) ? fs.readFileSync(log, "utf8") : "" };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("WiX comments are removed without regex re-sanitization", () => {
  assert.equal(
    stripXmlComments("<Package><!-- <CustomAction/> --><Feature/></Package>"),
    "<Package><Feature/></Package>",
  );
  assert.equal(stripXmlComments("<Package><!-- invalid -- comment --></Package>"), null);
  assert.equal(stripXmlComments("<Package><!-- unterminated</Package>"), null);
});

test("deployment uses a prebuilt Worker without invoking the toolchain", () => {
  const result = runBuild({ prebuilt: true, entrypoint: "export default {};\n" });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.commands, "");
});

test("deployment fails closed when its build is missing or empty", () => {
  for (const entrypoint of [undefined, ""]) {
    const result = runBuild({ prebuilt: true, entrypoint });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /Validated Worker build is missing/);
    assert.equal(result.commands, "");
  }
});

test("local Wrangler builds still invoke worker-build", () => {
  const result = runBuild({ prebuilt: false });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.commands, /rustup\n/);
  assert.match(result.commands, /cargo\n/);
  assert.match(result.commands, /worker-build\n/);
});

test("CI transfers the validated Worker output to the gated deploy job", () => {
  const workflow = fs.readFileSync(path.join(root, ".github/workflows/validate.yml"), "utf8");
  const validation = workflow.split("  validate-web:")[1]?.split("  deploy-web:")[0];
  const deployment = workflow.split("  deploy-web:")[1];
  assert.ok(validation && deployment);
  assert.match(validation, /worker-build --release[\s\S]*name: validated-web-worker[\s\S]*path: web\/build\//);
  assert.match(deployment, /needs: \[validate, validate-web\]/);
  assert.match(deployment, /name: validated-web-worker[\s\S]*path: web\/build\/[\s\S]*VPNGATE_USE_PREBUILT_WORKER: '1'/);
});

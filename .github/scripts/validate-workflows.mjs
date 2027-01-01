#!/usr/bin/env node
// Zero-dependency static validator for GitHub Actions workflows, Cargo bin defaults,
// version metadata, WiX policy, and Cloudflare Worker config.

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const WORKFLOWS_DIR = path.join(ROOT, ".github", "workflows");

const ALLOWED_TOP_LEVEL_KEYS = new Set([
  "name",
  "run-name",
  "on",
  "permissions",
  "env",
  "defaults",
  "concurrency",
  "jobs",
]);

const GITHUB_RUNNER_ENV = new Set([
  "APPIMAGE_EXTRACT_AND_RUN",
  "CF_ACCOUNT_ID",
  "CF_API_TOKEN",
  "DISPLAY",
  "GH_TOKEN",
  "GITHUB_ENV",
  "GITHUB_OUTPUT",
  "GITHUB_PATH",
  "GITHUB_REF",
  "GITHUB_REF_NAME",
  "GITHUB_REF_TYPE",
  "GITHUB_REPOSITORY",
  "GITHUB_SHA",
  "GITHUB_STEP_SUMMARY",
  "GITHUB_WORKSPACE",
  "HOME",
  "PATH",
  "PWD",
  "RUNNER_TEMP",
  "TMPDIR",
  "USERPROFILE",
  "WAYLAND_DISPLAY",
  "XDG_DATA_HOME",
]);

const SHELL_BUILTINS = new Set([
  "IFS",
  "LANG",
  "LC_ALL",
  "LINENO",
  "OLDPWD",
  "OPTARG",
  "OPTIND",
  "PIPESTATUS",
  "RANDOM",
  "REPLY",
  "SECONDS",
  "SHELL",
  "UID",
]);

function fail(message) {
  console.error(`[error] ${message}`);
  process.exit(1);
}

function listFilesRecursive(dir) {
  if (!fs.existsSync(dir)) return [];
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...listFilesRecursive(full));
    } else if (entry.isFile()) {
      results.push(full);
    }
  }
  return results;
}

function parseTomlSections(text) {
  const sections = [];
  let current = { name: "", isArray: false, values: {} };
  sections.push(current);
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const arrMatch = line.match(/^\[\[([^\]]+)\]\]$/);
    if (arrMatch) {
      current = { name: arrMatch[1].trim(), isArray: true, values: {} };
      sections.push(current);
      continue;
    }
    const secMatch = line.match(/^\[([^\]]+)\]$/);
    if (secMatch) {
      current = { name: secMatch[1].trim(), isArray: false, values: {} };
      sections.push(current);
      continue;
    }
    const kvMatch = line.match(/^([A-Za-z0-9_.-]+)\s*=\s*(.+)$/);
    if (kvMatch) {
      const key = kvMatch[1];
      let val = kvMatch[2].trim();
      if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
        val = val.slice(1, -1);
      } else if (val === "true") {
        val = true;
      } else if (val === "false") {
        val = false;
      }
      current.values[key] = val;
    }
  }
  return sections;
}

function getTomlTable(sections, tableName) {
  return sections.find((s) => !s.isArray && s.name === tableName)?.values ?? {};
}

function stripNonExpandedBash(script) {
  const out = [];
  let heredocEnd = null;
  for (const line of script.split(/\r?\n/)) {
    if (heredocEnd !== null) {
      if (line.trim() === heredocEnd) heredocEnd = null;
      continue;
    }
    const docMatch = line.match(/<<-?\s*'([A-Za-z_][A-Za-z0-9_]*)'/);
    if (docMatch) {
      heredocEnd = docMatch[1];
      out.push(line.slice(0, docMatch.index));
      continue;
    }
    if (line.trimStart().startsWith("#")) continue;
    out.push(line.replace(/'[^']*'/g, "''"));
  }
  return out.join("\n");
}

function parseBlockEnv(lines, start, targetIndent) {
  const keys = new Set();
  let inEnv = false;
  let envIndent = 0;
  for (let i = start; i < lines.length; i += 1) {
    const line = lines[i];
    const stripped = line.trim();
    if (!stripped || stripped.startsWith("#")) continue;
    const indent = line.length - line.trimStart().length;
    if (indent < targetIndent) break;
    if (inEnv) {
      if (indent <= envIndent) {
        inEnv = false;
      } else {
        const keyMatch = stripped.match(/^([A-Za-z_][A-Za-z0-9_]*)\s*:/);
        if (keyMatch) keys.add(keyMatch[1]);
        continue;
      }
    }
    if (indent === targetIndent && stripped === "env:") {
      inEnv = true;
      envIndent = indent;
    }
  }
  return keys;
}

export function checkBashStep(workflowName, lineNo, stepName, script, envVars) {
  const proc = spawnSync("bash", ["-n"], {
    input: `${script}\n`,
    encoding: "utf8",
  });
  if (proc.status !== 0) {
    fail(`bash -n failed in ${workflowName}:${lineNo} (${stepName}):\n${(proc.stderr ?? "").trim()}`);
  }
  if (!/^\s*set\s+-[a-zA-Z]*u/m.test(script)) return;

  const cleaned = stripNonExpandedBash(script);
  const assigned = new Set([...envVars, ...GITHUB_RUNNER_ENV, ...SHELL_BUILTINS]);
  for (const m of cleaned.matchAll(
    /^\s*(?:export\s+|local\s+|readonly\s+|declare\s+(?:-[a-zA-Z]+\s+)?)?([A-Za-z_][A-Za-z0-9_]*)\+?=/gm,
  )) {
    assigned.add(m[1]);
  }
  for (const m of cleaned.matchAll(/\bfor\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\b/g)) {
    assigned.add(m[1]);
  }
  for (const m of cleaned.matchAll(/\)\s*([A-Za-z_][A-Za-z0-9_]*)\+?=/g)) {
    assigned.add(m[1]);
  }

  const refs = new Set();
  for (const m of cleaned.matchAll(/\$\{([A-Za-z_][A-Za-z0-9_]*)(?:[:#%/\[\}-][^}]*)?\}/g)) {
    refs.add(m[1]);
  }
  for (const m of cleaned.matchAll(/(?<!\\)\$([A-Za-z_][A-Za-z0-9_]*)\b/g)) {
    refs.add(m[1]);
  }

  const defaulted = new Set();
  for (const m of cleaned.matchAll(/\$\{([A-Za-z_][A-Za-z0-9_]*):-/g)) {
    defaulted.add(m[1]);
  }

  const missing = [...refs].filter((name) => !assigned.has(name) && !defaulted.has(name)).sort();
  if (missing.length > 0) {
    fail(
      `Possible unbound bash variable(s) in ${workflowName}:${lineNo} (${stepName}): ${missing.join(", ")}`,
    );
  }
}

function checkYamlStructure(workflowPath, lines) {
  const name = path.basename(workflowPath);
  const seenTopLevel = new Set();
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (line.includes("\t")) fail(`Tab character in ${name}:${i + 1}`);
    if (line !== line.trimEnd()) fail(`Trailing whitespace in ${name}:${i + 1}`);
    const stripped = line.trim();
    if (!stripped || stripped.startsWith("#")) continue;
    const indent = line.length - line.trimStart().length;
    if (indent === 0) {
      const m = stripped.match(/^([A-Za-z0-9_-]+):/);
      if (!m || !ALLOWED_TOP_LEVEL_KEYS.has(m[1])) {
        fail(`Unexpected top-level YAML key in ${name}:${i + 1}: ${stripped}`);
      }
      if (seenTopLevel.has(m[1])) {
        fail(`Duplicate top-level YAML key in ${name}:${i + 1}: ${m[1]}`);
      }
      seenTopLevel.add(m[1]);
    }
  }
  if (!seenTopLevel.has("on") || !seenTopLevel.has("jobs")) {
    fail(`${name} must define both 'on:' and 'jobs:' top-level sections.`);
  }
}

function checkWorkflows() {
  const workflows = fs
    .readdirSync(WORKFLOWS_DIR)
    .filter((f) => f.endsWith(".yml"))
    .sort()
    .map((f) => path.join(WORKFLOWS_DIR, f));
  if (workflows.length === 0) fail("No GitHub workflow files found under .github/workflows/");

  for (const workflow of workflows) {
    const name = path.basename(workflow);
    const text = fs.readFileSync(workflow, "utf8");
    const lines = text.split(/\r?\n/);
    checkYamlStructure(workflow, lines);

    const wfEnv = parseBlockEnv(lines, 0, 0);
    let jobEnv = new Set();
    let stepEnv = new Set();
    let stepName = "";
    let stepShell = null;
    let inRun = false;
    let runIndent = 0;
    let runStart = 0;
    let runBuf = [];

    const flushRun = () => {
      if (!inRun) return;
      const script = runBuf.join("\n");
      const isBash = stepShell === null || stepShell === "bash";
      if (isBash && script.trim()) {
        checkBashStep(
          name,
          runStart,
          stepName,
          script,
          new Set([...wfEnv, ...jobEnv, ...stepEnv]),
        );
      }
      runBuf = [];
      inRun = false;
    };

    for (let idx = 0; idx < lines.length; idx += 1) {
      const line = lines[idx];
      const lineNo = idx + 1;
      const stripped = line.trim();
      const indent = line.length - line.trimStart().length;

      if (inRun) {
        if (stripped === "" || indent >= runIndent) {
          runBuf.push(line.length >= runIndent ? line.slice(runIndent) : "");
          continue;
        }
        flushRun();
      }

      if (!stripped.startsWith("#")) {
        if (/\bcargo\s+run\b/.test(line) && !/\s--(?:bin|example)\b/.test(line)) {
          fail(`Unqualified \`cargo run\` in ${name}:${lineNo}; pass \`--bin <name>\` explicitly.`);
        }
        if (/\bactions\/setup-python@/.test(line) || /\bpython3?\b/.test(line)) {
          fail(`Unexpected Python usage in ${name}:${lineNo}; use JS or Rust instead.`);
        }
      }

      if (indent === 2 && /^[A-Za-z0-9_-]+:\s*$/.test(stripped)) {
        jobEnv = parseBlockEnv(lines, lineNo, 4);
        stepEnv = new Set();
        stepShell = null;
      } else if (indent === 6 && stripped.startsWith("- name:")) {
        stepName = stripped.slice("- name:".length).trim();
        stepEnv = parseBlockEnv(lines, lineNo, 8);
        stepShell = null;
      } else if (indent === 8 && stripped.startsWith("shell:")) {
        stepShell = stripped.slice("shell:".length).trim();
      } else if (indent === 8 && /^run:\s*(\||\|-|>|>-)\s*$/.test(stripped)) {
        inRun = true;
        runIndent = 10;
        runStart = lineNo;
        runBuf = [];
      } else if (indent === 8 && stripped === "run:") {
        fail(`Empty \`run:\` step in ${name}:${lineNo} (${stepName})`);
      } else if (indent === 8 && stripped.startsWith("run:")) {
        const val = stripped.slice("run:".length).trim();
        if (!val) fail(`Empty \`run:\` step in ${name}:${lineNo} (${stepName})`);
        if (stepShell === null || stepShell === "bash") {
          checkBashStep(name, lineNo, stepName, val, new Set([...wfEnv, ...jobEnv, ...stepEnv]));
        }
      }
    }
    flushRun();

    for (let idx = 0; idx < lines.length; idx += 1) {
      if (/^\s+run:\s*\|\s*$/.test(lines[idx])) {
        const nextLine = lines[idx + 1] ?? "";
        const curIndent = lines[idx].length - lines[idx].trimStart().length;
        const nextIndent = nextLine.length - nextLine.trimStart().length;
        if (!nextLine.trim() || nextIndent <= curIndent) {
          fail(`Empty \`run: |\` block in ${name}:${idx + 1}`);
        }
      }
    }
  }

  const buildWf = fs.readFileSync(path.join(WORKFLOWS_DIR, "build-installers.yml"), "utf8");
  if (!buildWf.includes("production-guard")) {
    fail("build-installers.yml must keep its production branch guard.");
  }
  if (!buildWf.includes("VPNGATE_PRODUCTION_REF: refs/heads/main")) {
    fail("production branch guard must point at refs/heads/main.");
  }
  if (!buildWf.includes('validated_sha="$(git rev-parse HEAD)"')) {
    fail("publish-release must tag the checked-out commit via git rev-parse HEAD.");
  }
  if (buildWf.includes('git tag --force "$tag" "$GITHUB_SHA"')) {
    fail("publish-release must not tag $GITHUB_SHA instead of the validated HEAD commit.");
  }
  if (!buildWf.includes('checked_in_version="$(tr -d \'\\r\\n\' < assets/desktop-version.txt)"')) {
    fail("publish-release must verify assets/desktop-version.txt matches the release tag.");
  }
}

function parseNeedsList(lines, needsLineIndex, needsIndent) {
  const raw = lines[needsLineIndex].slice(lines[needsLineIndex].indexOf(":") + 1).trim();
  if (raw.startsWith("[")) {
    return raw
      .replace(/^\[/, "")
      .replace(/\]\s*$/, "")
      .split(",")
      .map((entry) => entry.trim())
      .filter(Boolean);
  }
  if (raw) return [raw];
  const entries = [];
  for (let i = needsLineIndex + 1; i < lines.length; i += 1) {
    const line = lines[i];
    if (!line.trim()) continue;
    const indent = line.length - line.trimStart().length;
    if (indent <= needsIndent) break;
    const match = line.trim().match(/^-\s*([A-Za-z0-9_-]+)\s*$/);
    if (match) entries.push(match[1]);
  }
  return entries;
}

// GitHub only exposes the `needs` context for a job's direct dependencies, so a job that
// reads needs.<id> without declaring <id> in its own `needs:` silently gets an empty value.
// Fail that statically instead of letting a run collapse on an empty pinned SHA.
function checkJobNeedsGraph() {
  const files = fs
    .readdirSync(WORKFLOWS_DIR)
    .filter((file) => file.endsWith(".yml"))
    .sort();
  for (const file of files) {
    const name = path.basename(file);
    const lines = fs.readFileSync(path.join(WORKFLOWS_DIR, file), "utf8").split(/\r?\n/);
    const jobsLine = lines.findIndex((line) => /^jobs:\s*$/.test(line));
    if (jobsLine === -1) continue;
    const jobStarts = [];
    for (let i = jobsLine + 1; i < lines.length; i += 1) {
      const match = lines[i].match(/^  ([A-Za-z0-9_-]+):\s*$/);
      if (match) jobStarts.push({ id: match[1], start: i });
    }
    for (let j = 0; j < jobStarts.length; j += 1) {
      const end = j + 1 < jobStarts.length ? jobStarts[j + 1].start : lines.length;
      const block = lines.slice(jobStarts[j].start, end);
      const needsLine = block.findIndex((line) => /^    needs:\s*/.test(line));
      if (needsLine === -1) continue;
      const direct = new Set(parseNeedsList(block, needsLine, 4));
      for (const match of block.join("\n").matchAll(/needs\.([A-Za-z0-9_-]+)/g)) {
        const referenced = match[1];
        if (!direct.has(referenced)) {
          const declared = [...direct].join(", ") || "none";
          fail(
            `${name}: job '${jobStarts[j].id}' reads needs.${referenced}, which is not a direct dependency (needs: ${declared}). ` +
              "The \`needs\` context only exposes direct dependencies.",
          );
        }
      }
    }
  }
}

function checkNoDisallowedScripts() {
  for (const relDir of [".github/scripts", "installer-packaging"]) {
    for (const file of listFilesRecursive(path.join(ROOT, relDir))) {
      if (/\.(py|sh|ps1)$/i.test(file)) {
        fail(`Disallowed script language file found: ${path.relative(ROOT, file)}`);
      }
    }
  }
}

function checkCargoDefaultRun() {
  const crateManifests = fs
    .readdirSync(path.join(ROOT, "crates"), { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => path.join(ROOT, "crates", entry.name, "Cargo.toml"))
    .sort();
  const manifests = [path.join(ROOT, "Cargo.toml"), path.join(ROOT, "web", "Cargo.toml"), ...crateManifests];

  for (const manifest of manifests) {
    if (!fs.existsSync(manifest)) continue;
    const sections = parseTomlSections(fs.readFileSync(manifest, "utf8"));
    const bins = sections.filter((s) => s.isArray && s.name === "bin").map((s) => s.values);
    if (bins.length <= 1) continue;
    const pkg = getTomlTable(sections, "package");
    const defaultRun = pkg["default-run"];
    const rel = path.relative(ROOT, manifest);
    if (!defaultRun) {
      const names = bins.map((b) => b.name ?? "?").join(", ");
      fail(`${rel} declares multiple [[bin]] targets (${names}) without \`default-run\`.`);
    }
    const target = bins.find((b) => b.name === defaultRun);
    if (!target) {
      fail(`${rel} sets default-run=${JSON.stringify(defaultRun)}, which is not a [[bin]].`);
    }
    if (target["required-features"]) {
      fail(`${rel} default-run binary ${JSON.stringify(defaultRun)} must not require optional features.`);
    }
  }
}

function checkVersions() {
  const version = fs.readFileSync(path.join(ROOT, "assets/desktop-version.txt"), "utf8").trim();
  const semverRe = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/;
  if (!semverRe.test(version)) {
    fail(`desktop version must be a bare X.Y.Z value: ${JSON.stringify(version)}`);
  }
  const rootSections = parseTomlSections(fs.readFileSync(path.join(ROOT, "Cargo.toml"), "utf8"));
  const cargo = getTomlTable(rootSections, "workspace.package").version;
  const guiSections = parseTomlSections(
    fs.readFileSync(path.join(ROOT, "crates/vpngate-gui/Cargo.toml"), "utf8"),
  );
  const gui = getTomlTable(guiSections, "package").version;
  const coreSource = fs.readFileSync(path.join(ROOT, "crates/vpngate-core/src/update.rs"), "utf8");
  const coreMatch = coreSource.match(/pub const PRODUCT_VERSION: &str = "([^"]+)";/);
  const core = coreMatch ? coreMatch[1] : null;
  if (version !== cargo || version !== gui || version !== core) {
    fail(
      `desktop/app version metadata differ: desktop=${version}, workspace=${cargo}, gui=${gui}, core=${core}`,
    );
  }

  // The Cloudflare profile portal is deployed independently from the desktop release.
  // Keep its version internally consistent without forcing it to the desktop version.
  const webSections = parseTomlSections(
    fs.readFileSync(path.join(ROOT, "web/Cargo.toml"), "utf8"),
  );
  const web = getTomlTable(webSections, "package").version;
  const webModel = fs.readFileSync(path.join(ROOT, "web/src/model.rs"), "utf8");
  const webAppMatch = webModel.match(/pub const APP_VERSION: &str = "([^"]+)";/);
  const webApp = webAppMatch ? webAppMatch[1] : null;
  if (!semverRe.test(web ?? "") || web !== webApp) {
    fail(
      `independent web Worker version metadata differ: Cargo=${web}, APP_VERSION=${webApp}`,
    );
  }

  const requested = (process.env.RELEASE_VERSION ?? "").trim();
  if (requested) {
    if (!semverRe.test(requested)) {
      fail(`release version must be bare X.Y.Z (without a leading v): ${JSON.stringify(requested)}`);
    }
    if (requested !== version) {
      fail(
        `workflow version ${requested} must match checked-in desktop/Cargo version ${version}; update the manifests in the selected commit first`,
      );
    }
    if (process.env.GITHUB_REF_TYPE === "tag" && process.env.GITHUB_REF_NAME !== requested) {
      fail(`release tag ${process.env.GITHUB_REF_NAME} must equal workflow version ${requested}`);
    }
  }
  console.log(`[ok] Desktop version metadata agree on ${version}; independent web Worker metadata agree on ${web}`);
}

export function stripXmlComments(xml) {
  const parts = [];
  let offset = 0;
  while (offset < xml.length) {
    const start = xml.indexOf("<!--", offset);
    if (start === -1) {
      parts.push(xml.slice(offset));
      break;
    }
    parts.push(xml.slice(offset, start));
    const end = xml.indexOf("-->", start + 4);
    if (end === -1) return null;
    const body = xml.slice(start + 4, end);
    // XML comments cannot contain `--` or end with a stray `-`.
    if (body.includes("--") || body.endsWith("-")) return null;
    offset = end + 3;
  }
  return parts.join("");
}

function checkWixPolicy() {
  const xml = fs.readFileSync(
    path.join(ROOT, "installer-packaging/windows/VpngateConnect.wxs"),
    "utf8",
  );
  const noComments = stripXmlComments(xml);
  if (noComments === null) {
    fail("WiX XML contains an unterminated or malformed comment.");
  }
  if (!/<Package\b[^>]*\bName="VPN Gate Connect"/.test(noComments)) {
    fail("WiX package must install the VPN Gate Connect Desktop app.");
  }
  const shortcutMatch = noComments.match(/<Shortcut\b[^>]*\bId="DesktopGuiShortcut"[^>]*>/);
  if (!shortcutMatch || !/\bTarget="\[#GuiExecutable\]"/.test(shortcutMatch[0])) {
    fail("WiX Start Menu shortcut must launch the prebuilt Desktop GUI.");
  }
  const featureMatch = noComments.match(/<Feature\b[^>]*\bId="MainFeature"[^>]*>([\s\S]*?)<\/Feature>/);
  if (!featureMatch || !/<ComponentGroupRef\b[^>]*\bId="DesktopPayloadComponents"/.test(featureMatch[1])) {
    fail("WiX MainFeature must include the direct Desktop payload.");
  }
  if (/<CustomAction\b/.test(noComments)) {
    fail("WiX must not install a separate helper or run download custom actions.");
  }
  console.log("[ok] WiX source XML, direct Desktop payload, and GUI shortcut validated");
}

export function checkWranglerPolicy() {
  const sections = parseTomlSections(fs.readFileSync(path.join(ROOT, "web/wrangler.toml"), "utf8"));
  const placement = getTomlTable(sections, "placement");
  if (placement.mode !== "smart" || "region" in placement) {
    fail('Worker placement must use Smart Placement (mode = "smart").');
  }
  const observability = getTomlTable(sections, "observability");
  const logs = getTomlTable(sections, "observability.logs");
  if (observability.enabled !== true || logs.enabled !== true || logs.invocation_logs !== true) {
    fail("Cloudflare Worker observability and invocation logs must be enabled.");
  }
  console.log("[ok] Cloudflare Worker placement and logging policy validated");
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  if (process.argv.includes("--wrangler-only")) {
    checkWranglerPolicy();
  } else {
    checkWorkflows();
    checkJobNeedsGraph();
    checkNoDisallowedScripts();
    checkCargoDefaultRun();
    checkVersions();
    checkWixPolicy();
    checkWranglerPolicy();
    console.log("[ok] Workflow, Cargo bin-default, version, WiX, and Worker policies validated");
  }
}

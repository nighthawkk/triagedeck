#!/usr/bin/env node
import { readFileSync, existsSync, mkdirSync, readdirSync, statSync, rmSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const EXT_DIR = join(ROOT, 'extension');
const DIST_DIR = join(ROOT, 'dist');

function walkFiles(dir) {
  const results = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) results.push(...walkFiles(full));
    else results.push(full);
  }
  return results;
}

function assertManifestValid() {
  const manifestPath = join(EXT_DIR, 'manifest.json');
  if (!existsSync(manifestPath)) {
    throw new Error('Missing extension/manifest.json');
  }
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
  if (manifest.manifest_version !== 3) {
    throw new Error('manifest_version must be 3');
  }
  if (!manifest.name || !manifest.version) {
    throw new Error('manifest.json missing name or version');
  }
  if (manifest.name.length > 75) {
    throw new Error(`manifest.name exceeds 75-character Chrome Web Store limit (${manifest.name.length} chars)`);
  }
  if (!manifest.description || manifest.description.length > 132) {
    throw new Error(
      `manifest.description must be 1-132 characters for Chrome Web Store (got ${manifest.description?.length || 0})`
    );
  }
  if (manifest.host_permissions && manifest.host_permissions.length > 0) {
    throw new Error('Unexpected install-time host_permissions found');
  }

  const requiredFiles = [
    manifest.side_panel?.default_path,
    manifest.background?.service_worker,
    ...Object.values(manifest.icons || {}),
    ...Object.values(manifest.action?.default_icon || {}),
  ].filter(Boolean);

  for (const rel of requiredFiles) {
    const target = join(EXT_DIR, rel);
    if (!existsSync(target)) {
      throw new Error(`Referenced file in manifest.json missing: ${rel}`);
    }
  }
  return manifest;
}

function assertSecurityHygiene() {
  const files = walkFiles(EXT_DIR);
  const htmlPath = join(EXT_DIR, 'sidepanel.html');
  const html = readFileSync(htmlPath, 'utf8');

  if (/<script(?![^>]*\bsrc=)[^>]*>/i.test(html)) {
    throw new Error('Inline <script> tag detected in sidepanel.html (violates MV3 CSP)');
  }
  if (/\son[a-z]+\s*=/i.test(html)) {
    throw new Error('Inline event handler attribute detected in sidepanel.html');
  }

  for (const file of files) {
    if (!file.endsWith('.js') && !file.endsWith('.mjs')) continue;
    const content = readFileSync(file, 'utf8');
    if (/\binnerHTML\b|\bouterHTML\b|\bdocument\.write\b|\beval\s*\(|new\s+Function\s*\(/i.test(content)) {
      throw new Error(`Forbidden unsafe DOM/eval pattern found in ${file}`);
    }
    execFileSync(process.execPath, ['--check', file], { stdio: 'pipe' });
  }
}

function runTests() {
  const testFiles = readdirSync(join(ROOT, 'tests'))
    .filter((f) => f.endsWith('.test.mjs'))
    .map((f) => join(ROOT, 'tests', f));
  execFileSync(process.execPath, ['--test', ...testFiles], { stdio: 'inherit' });
}

function buildZip(version) {
  mkdirSync(DIST_DIR, { recursive: true });
  const zipPath = join(DIST_DIR, `triagedeck-v${version}.zip`);
  if (existsSync(zipPath)) rmSync(zipPath);

  // Zip from inside extension/ so manifest.json is at archive root for Chrome Web Store
  execFileSync('zip', ['-r', '-q', zipPath, '.'], { cwd: EXT_DIR, stdio: 'inherit' });
  return zipPath;
}

function main() {
  console.log('1/4 Validating manifest.json and referenced assets...');
  const manifest = assertManifestValid();

  console.log('2/4 Checking MV3 CSP, JS syntax, and XSS hygiene...');
  assertSecurityHygiene();

  console.log('3/4 Running unit test suite...');
  runTests();

  console.log('4/4 Packaging Chrome Web Store ZIP...');
  const zipPath = buildZip(manifest.version);
  console.log(`SUCCESS: Built ${zipPath}`);
}

main();

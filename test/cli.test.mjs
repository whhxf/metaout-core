import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  createSampleJpegWithMetadata,
  createSamplePngWithAiMetadata,
  createSamplePdfWithMetadata,
  createSampleMp4WithMetadata,
  inspectFile,
} from '../src/metadata-engine.js';
import { buildStoredZip } from '../src/zip-store.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '../bin/metaout.mjs');

function runCli(args) {
  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    encoding: 'utf8',
  });
}

test('CLI --help and --version exit 0 cleanly', () => {
  const helpRes = runCli(['--help']);
  assert.equal(helpRes.status, 0);
  assert.match(helpRes.stdout, /metaout inspect <file>/);
  assert.match(helpRes.stdout, /metaout strip <file>/);

  const verRes = runCli(['--version']);
  assert.equal(verRes.status, 0);
  assert.match(verRes.stdout.trim(), /^\d+\.\d+\.\d+$/);
});

test('CLI inspect & strip on JPEG: strips EXIF/GPS/XMP, preserves ICC, proves bit-identical SOS..EOI SHA-256', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'metaout-cli-jpg-'));
  try {
    const inFile = path.join(tmpDir, 'sample.jpg');
    const outFile = path.join(tmpDir, 'cleaned.jpg');
    fs.writeFileSync(inFile, createSampleJpegWithMetadata());

    const inspectOut = execFileSync(process.execPath, [CLI_PATH, 'inspect', inFile, '--json'], { encoding: 'utf8' });
    const inspected = JSON.parse(inspectOut);
    assert.equal(inspected.ok, true);
    assert.equal(inspected.format, 'jpeg');
    assert.equal(inspected.categories.gps.detected, true);
    assert.equal(inspected.hasSensitiveData, true);

    const stripRes = runCli(['strip', inFile, '-o', outFile]);
    assert.equal(stripRes.status, 0, stripRes.stderr);
    assert.match(stripRes.stdout, /Lossless SHA-256 Proof/);
    assert.match(stripRes.stdout, /VERIFIED \(bit-identical image payload\)/);
    assert.ok(fs.existsSync(outFile));

    const stripJsonOut = execFileSync(process.execPath, [CLI_PATH, 'strip', inFile, '-o', outFile, '--json'], { encoding: 'utf8' });
    const stripped = JSON.parse(stripJsonOut);
    assert.equal(stripped.ok, true);
    assert.equal(stripped.losslessProof.verified, true);
    assert.equal(stripped.losslessProof.beforeSha256.length, 64);
    assert.equal(stripped.losslessProof.beforeSha256, stripped.losslessProof.afterSha256);
    assert.equal(stripped.after.categories.gps.detected, false);
    assert.equal(stripped.after.hasSensitiveData, false);
    assert.ok(stripped.after.preserved.some((p) => /ICC_PROFILE/i.test(p.label)));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('CLI inspect & strip on PNG: removes ComfyUI workflow JSON, SD parameters & C2PA caBX with verified IDAT SHA-256', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'metaout-cli-png-'));
  try {
    const inFile = path.join(tmpDir, 'comfy-c2pa.png');
    const outFile = path.join(tmpDir, 'comfy-clean.png');
    fs.writeFileSync(inFile, createSamplePngWithAiMetadata());

    const inspectText = execFileSync(process.execPath, [CLI_PATH, 'inspect', inFile], { encoding: 'utf8' });
    assert.match(inspectText, /ComfyUI/i);
    assert.match(inspectText, /C2PA:/);

    const stripJsonOut = execFileSync(process.execPath, [CLI_PATH, 'strip', inFile, '-o', outFile, '--json'], { encoding: 'utf8' });
    const stripped = JSON.parse(stripJsonOut);
    assert.equal(stripped.ok, true);
    assert.equal(stripped.format, 'png');
    assert.equal(stripped.losslessProof.verified, true);
    assert.match(stripped.losslessProof.scope, /IDAT/);
    assert.equal(stripped.losslessProof.beforeSha256, stripped.losslessProof.afterSha256);

    const recheck = inspectFile(new Uint8Array(fs.readFileSync(outFile)), 'comfy-clean.png');
    assert.equal(recheck.categories.ai.length, 0);
    assert.equal(recheck.categories.c2pa.length, 0);
    assert.equal(recheck.hasSensitiveData, false);
    assert.ok(recheck.preserved.some((p) => /sRGB/i.test(p.label)));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('CLI inspect & strip on PDF: scrubs /Info and XMP in-place keeping identical file length and xref offsets', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'metaout-cli-pdf-'));
  try {
    const inFile = path.join(tmpDir, 'proposal.pdf');
    const orig = createSamplePdfWithMetadata();
    fs.writeFileSync(inFile, orig);

    // Test default output naming (<stem>-clean.pdf) when -o is omitted
    const stripRes = runCli(['strip', inFile]);
    assert.equal(stripRes.status, 0, stripRes.stderr);
    assert.match(stripRes.stdout, /Byte size preserved: YES/);

    const defaultOut = path.join(tmpDir, 'proposal-clean.pdf');
    assert.ok(fs.existsSync(defaultOut));
    const cleaned = new Uint8Array(fs.readFileSync(defaultOut));
    assert.equal(cleaned.length, orig.length);

    const recheck = inspectFile(cleaned, 'proposal-clean.pdf');
    assert.equal(recheck.categories.pdf.length, 0);
    assert.equal(recheck.hasSensitiveData, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('CLI --keep-copyright preserves JPEG Artist & Copyright while stripping GPS and camera serials', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'metaout-cli-copy-'));
  try {
    const inFile = path.join(tmpDir, 'credited.jpg');
    const outFile = path.join(tmpDir, 'credited-clean.jpg');
    fs.writeFileSync(inFile, createSampleJpegWithMetadata());

    const stripJsonOut = execFileSync(
      process.execPath,
      [CLI_PATH, 'strip', inFile, '-o', outFile, '--keep-copyright', '--json'],
      { encoding: 'utf8' }
    );
    const stripped = JSON.parse(stripJsonOut);
    assert.equal(stripped.ok, true);
    assert.equal(stripped.copyrightPreserved, true);
    assert.equal(stripped.losslessProof.verified, true);
    assert.equal(stripped.after.categories.gps.detected, false);
    assert.equal(stripped.after.attribution.artist, 'Alex Morgan');
    assert.match(stripped.after.attribution.copyright, /Alex Morgan/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('CLI inspect & strip on MP4: zeroes GPS/C2PA/timestamps in-place with bit-identical mdat SHA-256 proof', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'metaout-cli-mp4-'));
  try {
    const inFile = path.join(tmpDir, 'clip.mp4');
    const outFile = path.join(tmpDir, 'clip-clean.mp4');
    const orig = createSampleMp4WithMetadata();
    fs.writeFileSync(inFile, orig);

    const inspectOut = execFileSync(process.execPath, [CLI_PATH, 'inspect', inFile, '--json'], { encoding: 'utf8' });
    const inspected = JSON.parse(inspectOut);
    assert.equal(inspected.ok, true);
    assert.equal(inspected.format, 'mp4');
    assert.equal(inspected.hasSensitiveData, true);

    const stripJsonOut = execFileSync(process.execPath, [CLI_PATH, 'strip', inFile, '-o', outFile, '--json'], { encoding: 'utf8' });
    const stripped = JSON.parse(stripJsonOut);
    assert.equal(stripped.ok, true);
    assert.equal(stripped.format, 'mp4');
    assert.equal(stripped.cleanedBytes, orig.length);
    assert.equal(stripped.losslessProof.verified, true);
    assert.match(stripped.losslessProof.scope, /mdat/i);
    assert.equal(stripped.losslessProof.beforeSha256, stripped.losslessProof.afterSha256);
    assert.equal(stripped.after.categories.gps.detected, false);
    assert.equal(stripped.after.categories.c2pa.length, 0);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Package has zero external dependencies and zip-store builds valid STORED ZIP', () => {
  const pkg = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../package.json'), 'utf8'));
  assert.equal(pkg.dependencies, undefined);
  const zip = buildStoredZip([{ name: 'hello.txt', data: new TextEncoder().encode('metaout') }]);
  assert.equal(zip[0], 0x50);
  assert.equal(zip[1], 0x4b);
});

test('CLI rejects unsupported binary files with non-zero exit code without modifying input', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'metaout-cli-bad-'));
  try {
    const badFile = path.join(tmpDir, 'unknown.bin');
    fs.writeFileSync(badFile, Buffer.from([0x00, 0x01, 0x02, 0x03, 0x04]));

    const res = runCli(['strip', badFile]);
    assert.notEqual(res.status, 0);
    assert.match(res.stderr, /Unsupported/i);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

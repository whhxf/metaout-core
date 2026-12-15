#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  inspectFile,
  stripFile,
  computeLosslessProof,
} from '../src/metadata-engine.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../package.json'), 'utf8'));

function printHelp() {
  console.log(`metaout v${pkg.version} — Zero-dependency lossless metadata inspector & stripper

Usage:
  metaout inspect <file> [--json]
  metaout strip <file> [-o <output>] [options]

Options (strip):
  -o, --output <path>     Write cleaned file to <path> (default: <name>-clean.<ext>)
  --no-icc                Drop ICC / sRGB color profiles instead of preserving them
  --strip-orientation     Drop JPEG EXIF Orientation tag too (may rotate portrait photos)
  --keep-copyright        Preserve JPEG Artist & Copyright tags while stripping GPS/EXIF
  --json                  Output machine-readable JSON report

Examples:
  metaout inspect photo.jpg
  metaout strip comfyui-output.png -o clean.png
  metaout strip portrait.jpg --keep-copyright
  metaout strip contract.pdf -o contract-clean.pdf`);
}

function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function parseArgs(argv) {
  const args = argv.slice(2);
  if (args.length === 0 || args.includes('-h') || args.includes('--help')) {
    return { command: 'help' };
  }
  if (args.includes('-v') || args.includes('--version')) {
    return { command: 'version' };
  }
  const command = args[0];
  const rest = args.slice(1);
  const opts = {
    file: null,
    output: null,
    json: false,
    preserveColorProfile: true,
    keepOrientationOnly: 'auto',
    keepCopyrightOnly: false,
  };

  for (let i = 0; i < rest.length; i += 1) {
    const token = rest[i];
    if (token === '-o' || token === '--output') {
      if (i + 1 >= rest.length) {
        throw new Error(`Missing path after ${token}`);
      }
      opts.output = rest[++i];
    } else if (token === '--json') {
      opts.json = true;
    } else if (token === '--no-icc') {
      opts.preserveColorProfile = false;
    } else if (token === '--strip-orientation') {
      opts.keepOrientationOnly = false;
    } else if (token === '--keep-copyright') {
      opts.keepCopyrightOnly = true;
    } else if (token.startsWith('-')) {
      throw new Error(`Unknown option: ${token}`);
    } else if (!opts.file) {
      opts.file = token;
    } else {
      throw new Error(`Unexpected extra argument: ${token}`);
    }
  }
  return { command, opts };
}

function printInspectText(report) {
  console.log(`File:      ${report.fileName}`);
  console.log(`Format:    ${report.format.toUpperCase()} (${formatBytes(report.originalBytes)})`);
  console.log(`Metadata:  ${report.totalFields} field(s) detected | Sensitive: ${report.hasSensitiveData ? 'YES' : 'NO'}`);

  const { categories: c } = report;
  if (c.gps.detected) {
    console.log(`GPS:       ${c.gps.latitude}, ${c.gps.longitude} (${c.gps.fields.length} tag(s))`);
  }
  if (report.aiSummary && report.aiSummary.detected) {
    const parts = [report.aiSummary.generator || 'AI Metadata'];
    if (report.aiSummary.nodeCount) parts.push(`${report.aiSummary.nodeCount} nodes`);
    if (report.aiSummary.model) parts.push(`model=${report.aiSummary.model}`);
    if (report.aiSummary.sampler) parts.push(`sampler=${report.aiSummary.sampler}`);
    if (report.aiSummary.steps) parts.push(`steps=${report.aiSummary.steps}`);
    console.log(`AI Graph:  ${parts.join(' | ')}`);
  }
  if (report.c2paDetails && report.c2paDetails.present) {
    const signers = report.c2paDetails.signers.length > 0 ? report.c2paDetails.signers.join(', ') : 'present';
    console.log(`C2PA:      ${report.c2paDetails.containerBox || 'JUMBF'} | signers: ${signers}`);
  }

  const buckets = [
    ['EXIF', c.exif],
    ['AI', c.ai],
    ['C2PA', c.c2pa],
    ['XMP', c.xmp],
    ['IPTC', c.iptc],
    ['PDF', c.pdf],
    ['Other', c.other],
  ];
  for (const [label, list] of buckets) {
    if (!list || list.length === 0) continue;
    console.log(`\n[${label}] (${list.length})`);
    for (const item of list) {
      const k = item.key || item.label || item.source || 'field';
      const v = item.value !== undefined ? item.value : '';
      console.log(`  - ${k}: ${v}`);
    }
  }

  if (report.preserved && report.preserved.length > 0) {
    console.log(`\n[Preserved Color / Structural Profiles]`);
    for (const p of report.preserved) {
      console.log(`  - ${p.label} (${formatBytes(p.bytes)})`);
    }
  }

  if (report.pdfWarnings && report.pdfWarnings.partialScrub) {
    console.log(`\n[PDF Warning — Partial Scrub Risk]`);
    for (const r of report.pdfWarnings.reasons) {
      console.log(`  ! ${r}`);
    }
  }
}

async function runInspect(opts) {
  if (!opts.file) {
    console.error('Error: inspect requires a <file> path.');
    process.exit(1);
  }
  const inputPath = path.resolve(opts.file);
  if (!fs.existsSync(inputPath)) {
    console.error(`Error: file not found: ${inputPath}`);
    process.exit(1);
  }
  const bytes = new Uint8Array(fs.readFileSync(inputPath));
  const report = inspectFile(bytes, path.basename(inputPath));
  if (!report.ok) {
    if (opts.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.error(`Error: ${report.error}`);
    }
    process.exit(1);
  }
  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    printInspectText(report);
  }
}

async function runStrip(opts) {
  if (!opts.file) {
    console.error('Error: strip requires a <file> path.');
    process.exit(1);
  }
  const inputPath = path.resolve(opts.file);
  if (!fs.existsSync(inputPath)) {
    console.error(`Error: file not found: ${inputPath}`);
    process.exit(1);
  }
  const origBytes = new Uint8Array(fs.readFileSync(inputPath));
  const result = stripFile(origBytes, path.basename(inputPath), {
    preserveColorProfile: opts.preserveColorProfile,
    keepOrientationOnly: opts.keepOrientationOnly,
    keepCopyrightOnly: opts.keepCopyrightOnly,
  });

  if (!result.ok) {
    if (opts.json) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.error(`Error: ${result.error}`);
    }
    process.exit(1);
  }

  const outPath = opts.output
    ? path.resolve(opts.output)
    : path.join(path.dirname(inputPath), result.cleanFileName);
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, result.cleanBytes);

  const proof = await computeLosslessProof(result.format, origBytes, result.cleanBytes);

  if (opts.json) {
    const { cleanBytes: _omit, ...rest } = result;
    console.log(JSON.stringify({
      ...rest,
      outputPath: outPath,
      losslessProof: proof,
    }, null, 2));
    return;
  }

  console.log(`Input:     ${inputPath} (${formatBytes(result.originalBytes)})`);
  console.log(`Output:    ${outPath} (${formatBytes(result.cleanedBytes)})`);
  console.log(`Format:    ${result.format.toUpperCase()} | Stripped: ${formatBytes(result.removedBytes)} (${result.removedSegments.length} segment(s))`);

  if (result.preservedSegments.length > 0) {
    console.log(`Preserved: ${result.preservedSegments.map((s) => s.label).join(', ')}`);
  }

  if (proof.supported) {
    console.log(`\n[Lossless SHA-256 Proof]`);
    console.log(`  Scope:   ${proof.scope}`);
    console.log(`  Before:  ${proof.beforeSha256}`);
    console.log(`  After:   ${proof.afterSha256}`);
    console.log(`  Status:  ${proof.verified ? 'VERIFIED (bit-identical image payload)' : 'MISMATCH'}`);
  } else if (result.format === 'pdf') {
    console.log(`\n[PDF In-Place Integrity]`);
    console.log(`  Byte size preserved: ${result.originalBytes === result.cleanedBytes ? 'YES' : 'NO'} (${result.cleanedBytes} B) — xref offsets intact`);
  }

  console.log(`\n[Post-Strip Re-Inspect]`);
  console.log(`  Remaining fields: ${result.after.totalFields} | Sensitive data: ${result.after.hasSensitiveData ? 'YES' : 'NONE'}`);

  if (result.partialScrub && result.warnings.length > 0) {
    console.log(`\n[Partial Scrub Warning]`);
    for (const w of result.warnings) {
      console.log(`  ! ${w}`);
    }
  }
}

async function main() {
  let parsed;
  try {
    parsed = parseArgs(process.argv);
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  }

  if (parsed.command === 'help') {
    printHelp();
    return;
  }
  if (parsed.command === 'version') {
    console.log(pkg.version);
    return;
  }
  if (parsed.command === 'inspect') {
    await runInspect(parsed.opts);
    return;
  }
  if (parsed.command === 'strip') {
    await runStrip(parsed.opts);
    return;
  }

  console.error(`Unknown command: ${parsed.command}. Run "metaout --help" for usage.`);
  process.exit(1);
}

main().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});

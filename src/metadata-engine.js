/**
 * MetaOut Lossless Binary Metadata Engine (Zero Dependencies, 100% Browser-Local)
 *
 * Inspects and losslessly strips metadata from JPEG, PNG, WebP, PDF, and MP4/MOV
 * files at the binary container level (no re-encoding, preserves ICC color
 * profiles, supports A1 Orientation-Only Preservation for rotated JPEGs, and
 * preserves PDF xref & MP4/MOV stco/co64 byte offsets via in-place scrubbing).
 */

import {
  isMp4Bytes,
  processMp4,
  extractMp4MdatBytes,
  createSampleMp4WithMetadata,
} from './mp4-engine.js';

export { createSampleMp4WithMetadata };

const textEncoder = new TextEncoder();
const textDecoderLatin1 = new TextDecoder('latin1');
const textDecoderUtf8 = new TextDecoder('utf-8', { fatal: false });
const textDecoderUtf8Strict = new TextDecoder('utf-8', { fatal: true });

// ---------------------------------------------------------------------------
// CRC32 (ISO 3309 / PNG)
// ---------------------------------------------------------------------------
const CRC_TABLE = (() => {
  const tbl = new Uint32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    tbl[n] = c >>> 0;
  }
  return tbl;
})();

export function crc32(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i += 1) {
    c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

// ---------------------------------------------------------------------------
// Binary helpers
// ---------------------------------------------------------------------------
function toBytes(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  throw new TypeError('Expected Uint8Array or ArrayBuffer');
}

function concatBytes(...chunks) {
  const total = chunks.reduce((sum, c) => sum + c.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

function readU16(bytes, off, le) {
  return le ? (bytes[off] | (bytes[off + 1] << 8)) : ((bytes[off] << 8) | bytes[off + 1]);
}

function readU32(bytes, off, le) {
  if (le) {
    return (bytes[off] | (bytes[off + 1] << 8) | (bytes[off + 2] << 16) | (bytes[off + 3] << 24)) >>> 0;
  }
  return ((bytes[off] << 24) | (bytes[off + 1] << 16) | (bytes[off + 2] << 8) | bytes[off + 3]) >>> 0;
}

function writeU32BE(n) {
  return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
}

function writeU32LE(n) {
  return new Uint8Array([n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff]);
}

function writeU16BE(n) {
  return new Uint8Array([(n >>> 8) & 0xff, n & 0xff]);
}

function startsWithAscii(bytes, offset, str) {
  if (offset + str.length > bytes.length) return false;
  for (let i = 0; i < str.length; i += 1) {
    if (bytes[offset + i] !== str.charCodeAt(i)) return false;
  }
  return true;
}

function sanitizeValue(val, maxLen = 280) {
  const clean = String(val || '').replace(/\0/g, '').replace(/\s+/g, ' ').trim();
  if (clean.length <= maxLen) return clean;
  return clean.slice(0, maxLen - 1) + '…';
}

const VALID_EXTS_BY_FORMAT = {
  jpeg: new Set(['jpg', 'jpeg']),
  png: new Set(['png']),
  webp: new Set(['webp']),
  pdf: new Set(['pdf']),
  mp4: new Set(['mp4', 'mov', 'm4v', 'm4a']),
};

function makeCleanFileName(fileName, format) {
  const fallbackExt = format === 'jpeg' ? 'jpg' : (format || 'bin');
  const validExts = VALID_EXTS_BY_FORMAT[format];
  const raw = String(fileName || `file.${fallbackExt}`).trim() || `file.${fallbackExt}`;
  const dot = raw.lastIndexOf('.');
  let stem = raw;
  let ext = fallbackExt;
  if (dot > 0 && dot < raw.length - 1) {
    stem = raw.slice(0, dot);
    const candidateExt = raw.slice(dot + 1);
    ext = !validExts || validExts.has(candidateExt.toLowerCase()) ? candidateExt : fallbackExt;
  }
  const cleanStem = /-clean$/i.test(stem) ? stem : `${stem}-clean`;
  return `${cleanStem}.${ext}`;
}

function createEmptyReport(format, fileName, originalBytes) {
  return {
    ok: true,
    format,
    fileName: fileName || 'file',
    originalBytes,
    orientation: null,
    aiTriggerRisk: { detected: false, signals: [] },
    aiSummary: {
      detected: false,
      generator: null,
      nodeCount: null,
      model: null,
      sampler: null,
      steps: null,
      seed: null,
      promptExcerpt: null,
    },
    attribution: {
      detected: false,
      artist: null,
      copyright: null,
    },
    c2paDetails: {
      present: false,
      containerBox: null,
      signers: [],
      actions: [],
      digitalSourceTypes: [],
      manifestUrns: [],
      rawExcerpt: '',
    },
    pdfWarnings: {
      encrypted: false,
      hasObjStm: false,
      hasCompressedMetadata: false,
      embeddedImageExifCount: 0,
      partialScrub: false,
      reasons: [],
    },
    categories: {
      exif: [],
      gps: { detected: false, latitude: null, longitude: null, fields: [] },
      ai: [],
      c2pa: [],
      xmp: [],
      iptc: [],
      pdf: [],
      other: [],
    },
    preserved: [],
    totalFields: 0,
    hasMetadata: false,
    hasSensitiveData: false,
  };
}

function finalizeReport(report, options = {}) {
  const c = report.categories;
  const count =
    c.exif.length +
    c.gps.fields.length +
    c.ai.length +
    c.c2pa.length +
    c.xmp.length +
    c.iptc.length +
    c.pdf.length +
    c.other.length;
  report.totalFields = count;
  report.hasMetadata = count > 0 || c.gps.detected;

  const signals = [];
  if (c.c2pa.length > 0) signals.push('C2PA Content Credentials');
  for (const item of c.ai) {
    const label = item.source || item.key;
    if (label && !signals.includes(label)) signals.push(label);
  }
  report.aiTriggerRisk = { detected: signals.length > 0, signals };

  const allowAttribution = Boolean(options && options.keepCopyrightOnly);
  report.hasSensitiveData =
    c.gps.detected ||
    c.ai.length > 0 ||
    c.c2pa.length > 0 ||
    c.exif.some((f) => {
      if (f.key === 'Orientation') return false;
      if (allowAttribution && (f.key === 'Artist' || f.key === 'Copyright')) return false;
      return /Make|Model|Serial|Owner|Artist|Host|Software|DateTime/i.test(f.key);
    }) ||
    c.pdf.length > 0;
  return report;
}

// ---------------------------------------------------------------------------
// Format detection
// ---------------------------------------------------------------------------
export function detectFormat(input) {
  const bytes = toBytes(input);
  if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xd8) return 'jpeg';
  if (
    bytes.length >= 8 &&
    bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47 &&
    bytes[4] === 0x0d && bytes[5] === 0x0a && bytes[6] === 0x1a && bytes[7] === 0x0a
  ) {
    return 'png';
  }
  if (
    bytes.length >= 12 &&
    startsWithAscii(bytes, 0, 'RIFF') &&
    startsWithAscii(bytes, 8, 'WEBP')
  ) {
    return 'webp';
  }
  const headLen = Math.min(bytes.length, 1024);
  const head = textDecoderLatin1.decode(bytes.subarray(0, headLen));
  if (head.includes('%PDF-')) return 'pdf';
  if (isMp4Bytes(bytes)) return 'mp4';
  return null;
}

function detectUnsupportedHint(bytes, fileName) {
  const lower = String(fileName || '').toLowerCase();
  if (bytes.length >= 12 && startsWithAscii(bytes, 4, 'ftyp')) {
    const brand = textDecoderLatin1.decode(bytes.subarray(8, 12));
    if (/heic|heix|mif1|msf1/i.test(brand) || lower.endsWith('.heic') || lower.endsWith('.heif')) {
      return 'HEIC/HEIF lossless container stripping is not supported in browser v1 — your file was neither modified nor uploaded.';
    }
    if (/avif|avis/i.test(brand) || lower.endsWith('.avif')) {
      return 'AVIF lossless container stripping is not supported in browser v1 — your file was neither modified nor uploaded.';
    }
  }
  if (/\.(heic|heif|avif)$/.test(lower)) {
    return 'This format is not supported for lossless container stripping in browser v1 — your file was neither modified nor uploaded.';
  }
  if (/\.(mp4|mov|m4v|m4a)$/.test(lower)) {
    return 'Corrupted or unsupported MP4/MOV video container — your file was neither modified nor uploaded.';
  }
  return 'Unsupported or corrupted file format. MetaOut supports lossless JPEG, PNG, WebP, PDF, and MP4/MOV files only — your file was not modified or uploaded.';
}

// ---------------------------------------------------------------------------
// AI / C2PA heuristics for text & XMP
// ---------------------------------------------------------------------------
function classifyAiText(key, value) {
  const k = String(key || '').toLowerCase();
  const v = String(value || '');
  if (k === 'parameters' || /Steps:\s*\d+.*Sampler:/is.test(v) || /Negative prompt:/i.test(v)) {
    return 'Stable Diffusion';
  }
  if (k === 'prompt' || k === 'workflow') {
    if (v.trim().startsWith('{') || /KSampler|CheckpointLoader|CLIPTextEncode|nodes/i.test(v)) {
      return 'ComfyUI';
    }
    return 'AI Prompt';
  }
  if (/invokeai|sd-metadata|dream/i.test(k)) return 'InvokeAI';
  if (/novelai/i.test(v) || (k === 'comment' && /"steps":/i.test(v) && /"uc":/i.test(v))) {
    return 'NovelAI';
  }
  if (/midjourney/i.test(v)) return 'Midjourney';
  if (/dall[\s·-]?e|openai|chatgpt/i.test(v)) return 'OpenAI / DALL-E';
  if (/trainedalgorithmicmedia|compositewithtrainedalgorithmicmedia|digitalSourceType/i.test(v)) {
    return 'AI DigitalSourceType';
  }
  if (/stable diffusion|comfyui|automatic1111|flux\.?1|firefly|imagen/i.test(v)) {
    return 'AI Generator';
  }
  return null;
}

const MODEL_FILE_RE = /\.(safetensors|ckpt|gguf|pt|pth|bin)$/i;

function parseComfyWorkflowJson(obj) {
  if (!obj || typeof obj !== 'object' || !Array.isArray(obj.nodes)) return null;
  const nodes = obj.nodes.filter((n) => n && typeof n === 'object');
  const nodeCount = nodes.length;

  const nodeById = new Map();
  for (const n of nodes) {
    if (n.id !== undefined && n.id !== null) nodeById.set(String(n.id), n);
  }

  // Map link_id -> origin_node_id from ComfyUI links array: [link_id, origin_id, origin_slot, target_id, target_slot, type]
  const linkOriginById = new Map();
  if (Array.isArray(obj.links)) {
    for (const lnk of obj.links) {
      if (Array.isArray(lnk) && lnk.length >= 2) {
        linkOriginById.set(lnk[0], String(lnk[1]));
      }
    }
  }

  let primaryModel = null;
  let secondaryModel = null;
  let fallbackLora = null;
  let sampler = null;
  let steps = null;
  let seed = null;
  const positiveNodeIds = new Set();
  const negativeNodeIds = new Set();

  for (const node of nodes) {
    const type = String(node.type || '');
    const w = Array.isArray(node.widgets_values) ? node.widgets_values : [];

    // Identify linked positive / negative prompt origin nodes
    if (Array.isArray(node.inputs)) {
      for (const inp of node.inputs) {
        if (!inp || typeof inp !== 'object' || inp.link === null || inp.link === undefined) continue;
        const originId = linkOriginById.get(inp.link);
        if (!originId) continue;
        if (/^positive$/i.test(String(inp.name || ''))) positiveNodeIds.add(originId);
        if (/^negative$/i.test(String(inp.name || ''))) negativeNodeIds.add(originId);
      }
    }

    // Model extraction
    if (/CheckpointLoader|UNETLoader|DiffusionModelLoader|LoadCheckpoint|UnetLoader|GGUFLoader/i.test(type)) {
      const m = w.find((v) => typeof v === 'string' && MODEL_FILE_RE.test(v.trim())) ||
        w.find((v) => typeof v === 'string' && v.trim().length > 0);
      if (m && !primaryModel) primaryModel = sanitizeValue(m, 120);
    } else if (/LoraLoader/i.test(type)) {
      const m = w.find((v) => typeof v === 'string' && MODEL_FILE_RE.test(v.trim()));
      if (m && !fallbackLora) fallbackLora = sanitizeValue(m, 120);
    } else if (!/VAELoader|CLIPLoader|DualCLIPLoader/i.test(type)) {
      const m = w.find((v) => typeof v === 'string' && MODEL_FILE_RE.test(v.trim()));
      if (m && !secondaryModel) secondaryModel = sanitizeValue(m, 120);
    }

    // Sampler, steps, seed extraction
    if (/^KSamplerAdvanced$/i.test(type)) {
      if (!seed && typeof w[1] === 'number') seed = String(w[1]);
      if (typeof w[2] === 'string' && /^(fixed|randomize|increment|decrement)$/i.test(w[2])) {
        if (!steps && typeof w[3] === 'number') steps = String(w[3]);
        if (!sampler && typeof w[5] === 'string' && w[5].trim()) sampler = sanitizeValue(w[5], 60);
      } else {
        if (!steps && typeof w[2] === 'number') steps = String(w[2]);
        if (!sampler && typeof w[4] === 'string' && w[4].trim()) sampler = sanitizeValue(w[4], 60);
      }
    } else if (/^KSamplerSelect$/i.test(type)) {
      if (!sampler && typeof w[0] === 'string' && w[0].trim()) sampler = sanitizeValue(w[0], 60);
    } else if (/^KSampler/i.test(type)) {
      if (!seed && typeof w[0] === 'number') seed = String(w[0]);
      if (typeof w[1] === 'string' && /^(fixed|randomize|increment|decrement)$/i.test(w[1])) {
        if (!steps && typeof w[2] === 'number') steps = String(w[2]);
        if (!sampler && typeof w[4] === 'string' && w[4].trim()) sampler = sanitizeValue(w[4], 60);
      } else if (typeof w[1] === 'number') {
        if (!steps) steps = String(w[1]);
        if (!sampler && typeof w[3] === 'string' && w[3].trim()) sampler = sanitizeValue(w[3], 60);
      }
    } else if (/^BasicScheduler$/i.test(type)) {
      if (!steps && typeof w[1] === 'number') steps = String(w[1]);
    } else if (/^RandomNoise$/i.test(type)) {
      if (!seed && typeof w[0] === 'number') seed = String(w[0]);
    }
  }

  // Prompt excerpt extraction (prefer KSampler-linked positive node, then non-negative CLIPTextEncode)
  let promptExcerpt = null;
  const extractNodeText = (node) => {
    if (!node || !Array.isArray(node.widgets_values)) return null;
    const s = node.widgets_values.find((v) => typeof v === 'string' && v.trim().length > 0);
    return s ? sanitizeValue(s, 160) : null;
  };
  for (const pid of positiveNodeIds) {
    const txt = extractNodeText(nodeById.get(pid));
    if (txt) {
      promptExcerpt = txt;
      break;
    }
  }
  if (!promptExcerpt) {
    for (const node of nodes) {
      const type = String(node.type || '');
      if (!/CLIPTextEncode|Prompt|TextEncode/i.test(type)) continue;
      if (negativeNodeIds.has(String(node.id))) continue;
      if (/negative/i.test(String(node.title || ''))) continue;
      const txt = extractNodeText(node);
      if (txt) {
        promptExcerpt = txt;
        break;
      }
    }
  }

  return {
    detected: true,
    generator: 'ComfyUI',
    nodeCount,
    model: primaryModel || secondaryModel || fallbackLora || null,
    sampler,
    steps,
    seed,
    promptExcerpt,
  };
}

function parseComfyPromptJson(obj) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return null;
  const entries = Object.entries(obj).filter(
    ([, val]) => val && typeof val === 'object' && typeof val.class_type === 'string'
  );
  if (entries.length === 0) return null;

  const nodeMap = new Map(entries);
  const positiveNodeIds = new Set();
  const negativeNodeIds = new Set();
  let primaryModel = null;
  let fallbackLora = null;
  let sampler = null;
  let steps = null;
  let seed = null;

  for (const [, node] of entries) {
    const inputs = (node.inputs && typeof node.inputs === 'object') ? node.inputs : {};
    if (Array.isArray(inputs.positive) && inputs.positive.length >= 1) {
      positiveNodeIds.add(String(inputs.positive[0]));
    }
    if (Array.isArray(inputs.negative) && inputs.negative.length >= 1) {
      negativeNodeIds.add(String(inputs.negative[0]));
    }

    const modelVal = inputs.ckpt_name || inputs.unet_name || inputs.model_name || inputs.checkpoint;
    if (!primaryModel && typeof modelVal === 'string' && modelVal.trim()) {
      primaryModel = sanitizeValue(modelVal, 120);
    }
    if (!fallbackLora && typeof inputs.lora_name === 'string' && inputs.lora_name.trim()) {
      fallbackLora = sanitizeValue(inputs.lora_name, 120);
    }

    const samplerVal = inputs.sampler_name || inputs.sampler;
    if (!sampler && typeof samplerVal === 'string' && samplerVal.trim()) {
      sampler = sanitizeValue(samplerVal, 60);
    }
    if (!steps && (typeof inputs.steps === 'number' || (typeof inputs.steps === 'string' && inputs.steps.trim()))) {
      steps = String(inputs.steps).trim();
    }
    const seedVal = inputs.seed !== undefined ? inputs.seed : inputs.noise_seed;
    if (!seed && (typeof seedVal === 'number' || (typeof seedVal === 'string' && seedVal.trim()))) {
      seed = String(seedVal).trim();
    }
  }

  const readPromptInput = (node) => {
    const inputs = (node && node.inputs && typeof node.inputs === 'object') ? node.inputs : null;
    if (!inputs) return null;
    for (const field of ['text', 'clip_l', 't5xxl', 'prompt', 'string']) {
      if (typeof inputs[field] === 'string' && inputs[field].trim()) {
        return sanitizeValue(inputs[field], 160);
      }
    }
    return null;
  };

  let promptExcerpt = null;
  for (const pid of positiveNodeIds) {
    const txt = readPromptInput(nodeMap.get(pid));
    if (txt) {
      promptExcerpt = txt;
      break;
    }
  }
  if (!promptExcerpt) {
    for (const [id, node] of entries) {
      if (negativeNodeIds.has(id)) continue;
      if (/negative/i.test(String(node._meta?.title || ''))) continue;
      if (!/CLIPTextEncode|Prompt|TextEncode/i.test(node.class_type)) continue;
      const txt = readPromptInput(node);
      if (txt) {
        promptExcerpt = txt;
        break;
      }
    }
  }

  return {
    detected: true,
    generator: 'ComfyUI',
    nodeCount: entries.length,
    model: primaryModel || fallbackLora || null,
    sampler,
    steps,
    seed,
    promptExcerpt,
  };
}

function parseA1111ParametersText(text) {
  const raw = String(text || '').trim();
  if (!raw) return null;

  const negIdx = raw.search(/\n?Negative prompt:/i);
  const stepsIdx = raw.search(/\n?Steps:\s*\d+/i);
  const cutIndices = [negIdx, stepsIdx].filter((idx) => idx >= 0);
  const promptEnd = cutIndices.length > 0 ? Math.min(...cutIndices) : raw.length;
  const promptPart = sanitizeValue(raw.slice(0, promptEnd), 160) || null;

  const metaSlice = stepsIdx >= 0 ? raw.slice(stepsIdx) : raw;
  const stepsMatch = metaSlice.match(/\bSteps:\s*([^,\n]+)/i);
  const samplerMatch = metaSlice.match(/\bSampler:\s*([^,\n]+)/i);
  const seedMatch = metaSlice.match(/\bSeed:\s*([^,\n]+)/i);
  const modelMatch = metaSlice.match(/\bModel:\s*([^,\n]+)/i);

  const steps = stepsMatch ? sanitizeValue(stepsMatch[1], 40) : null;
  const sampler = samplerMatch ? sanitizeValue(samplerMatch[1], 60) : null;
  const seed = seedMatch ? sanitizeValue(seedMatch[1], 40) : null;
  const model = modelMatch ? sanitizeValue(modelMatch[1], 120) : null;

  if (!promptPart && !steps && !sampler && !seed && !model) return null;

  return {
    detected: true,
    generator: 'Stable Diffusion',
    nodeCount: null,
    model,
    sampler,
    steps,
    seed,
    promptExcerpt: promptPart,
  };
}

function collectPngAiChunk(key, value, aiCandidates, isCompressed) {
  const k = String(key || '').toLowerCase();
  if (k !== 'workflow' && k !== 'prompt' && k !== 'parameters') return;

  if (isCompressed || value === null || value === undefined) {
    if (!aiCandidates.compressed) {
      aiCandidates.compressed = {
        detected: true,
        generator: k === 'parameters' ? 'Stable Diffusion' : 'ComfyUI',
        nodeCount: null,
        model: null,
        sampler: null,
        steps: null,
        seed: null,
        promptExcerpt: null,
      };
    } else if (k !== 'parameters') {
      aiCandidates.compressed.generator = 'ComfyUI';
    }
    return;
  }

  const trimmed = String(value).trim();
  if (!trimmed) return;

  if (k === 'workflow' || k === 'prompt') {
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        const parsed = JSON.parse(trimmed);
        if (k === 'workflow' && parsed && Array.isArray(parsed.nodes)) {
          aiCandidates.workflow = parseComfyWorkflowJson(parsed);
        } else if (parsed && Array.isArray(parsed.nodes)) {
          aiCandidates.workflow = aiCandidates.workflow || parseComfyWorkflowJson(parsed);
        } else {
          const p = parseComfyPromptJson(parsed);
          if (p) aiCandidates.prompt = p;
        }
      } catch {
        // Safely ignore malformed JSON without throwing
      }
    }
    return;
  }

  if (k === 'parameters') {
    const p = parseA1111ParametersText(trimmed);
    if (p) aiCandidates.parameters = p;
  }
}

function applyAiSummary(report, aiCandidates) {
  const ordered = [
    aiCandidates.workflow,
    aiCandidates.prompt,
    aiCandidates.parameters,
    aiCandidates.compressed,
  ].filter(Boolean);

  if (ordered.length === 0) return;

  const isComfy = Boolean(
    aiCandidates.workflow ||
    aiCandidates.prompt ||
    (aiCandidates.compressed && aiCandidates.compressed.generator === 'ComfyUI')
  );

  const nodeCounts = [aiCandidates.workflow?.nodeCount, aiCandidates.prompt?.nodeCount].filter(
    (n) => typeof n === 'number' && n > 0
  );

  const pick = (field) => {
    for (const item of ordered) {
      if (item[field] !== null && item[field] !== undefined && item[field] !== '') {
        return item[field];
      }
    }
    return null;
  };

  report.aiSummary = {
    detected: true,
    generator: isComfy ? 'ComfyUI' : (pick('generator') || 'Stable Diffusion'),
    nodeCount: nodeCounts.length > 0 ? Math.max(...nodeCounts) : null,
    model: pick('model'),
    sampler: pick('sampler'),
    steps: pick('steps'),
    seed: pick('seed'),
    promptExcerpt: pick('promptExcerpt'),
  };
}

function pushUnique(arr, value) {
  const clean = sanitizeValue(value, 120);
  if (clean && !arr.includes(clean)) arr.push(clean);
}

function parseC2paBox(bytes, containerBox, report) {
  const ascii = textDecoderLatin1.decode(bytes);
  const d = report.c2paDetails;
  d.present = true;
  if (!d.containerBox) d.containerBox = containerBox;
  else if (!d.containerBox.includes(containerBox)) d.containerBox += `, ${containerBox}`;

  const signerPatterns = [
    /OpenAI OpCo,?\s*LLC/gi,
    /OpenAI Media Service/gi,
    /SSL\.com C2PA(?: [A-Za-z0-9.-]+){1,4}/gi,
    /C2PA Test Signing Cert/gi,
    /make test images(?:\/[0-9.]+)?/gi,
    /claim_generator[:=\s]+([A-Za-z0-9 ._/\-()]{3,50})/gi,
    /(?:Adobe Photoshop|Adobe Firefly|Adobe Lightroom|DALL-E|Truepic|Leica|Sony|Nikon|Canon)(?: [A-Za-z0-9.-]+){0,3}/gi,
  ];
  for (const rx of signerPatterns) {
    let m;
    while ((m = rx.exec(ascii)) !== null) {
      let val = m[1] || m[0];
      // If match sits inside an X.509 DER UTF8String/PrintableString/IA5String TLV, honor exact DER length
      if (!m[1] && m.index >= 2) {
        const derTag = bytes[m.index - 2];
        const derLen = bytes[m.index - 1];
        if ((derTag === 0x0c || derTag === 0x13 || derTag === 0x16) && derLen >= 4 && derLen <= 127 && m.index + derLen <= bytes.length) {
          val = ascii.slice(m.index, m.index + derLen);
        }
      }
      pushUnique(d.signers, val);
    }
  }

  const actionRx = /c2pa\.(created|edited|converted|drawing|cropped|resized|filtered|opened|placed|published|transcoded|color_adjustments)/gi;
  let am;
  while ((am = actionRx.exec(ascii)) !== null) {
    pushUnique(d.actions, am[0].toLowerCase());
  }

  const dstRx = /(trainedAlgorithmicMedia|compositeWithTrainedAlgorithmicMedia|algorithmicMedia|digitalCapture|compositeSynthetic|trainedAlgorithmicData)/gi;
  let dm;
  while ((dm = dstRx.exec(ascii)) !== null) {
    pushUnique(d.digitalSourceTypes, dm[1]);
  }

  const urnRx = /urn:(?:uuid|c2pa):[A-Za-z0-9:_-]{8,90}/g;
  let um;
  while ((um = urnRx.exec(ascii)) !== null) {
    pushUnique(d.manifestUrns, um[0]);
  }

  const runs = ascii.match(/[A-Za-z0-9][A-Za-z0-9 .,:;_/\\()\-@]{5,120}/g) || [];
  const filtered = [];
  for (const r of runs) {
    const trimmed = r.trim();
    if (trimmed.length >= 6 && !filtered.includes(trimmed)) filtered.push(trimmed);
    if (filtered.join('\n').length > 900) break;
  }
  if (filtered.length > 0 && !d.rawExcerpt) {
    d.rawExcerpt = filtered.join('\n').slice(0, 950);
  }

  const summaryParts = [];
  if (d.signers.length) summaryParts.push(d.signers[0]);
  if (d.actions.length) summaryParts.push(d.actions.slice(0, 3).join(', '));
  if (d.digitalSourceTypes.length) summaryParts.push(d.digitalSourceTypes[0]);
  if (d.manifestUrns.length) summaryParts.push(d.manifestUrns[0]);
  return summaryParts.length ? summaryParts.join(' · ') : 'JUMBF / C2PA Content Credentials box';
}

function parseXmpXml(xmlText, report, byteLength) {
  const trimmed = xmlText.trim();
  if (!trimmed) return;
  const tagSpecs = [
    { rx: /<dc:creator[^>]*>[\s\S]*?<rdf:li[^>]*>([\s\S]*?)<\/rdf:li>/i, key: 'dc:creator' },
    { rx: /<dc:creator[^>]*>([^<]+)<\/dc:creator>/i, key: 'dc:creator' },
    { rx: /<dc:description[^>]*>[\s\S]*?<rdf:li[^>]*>([\s\S]*?)<\/rdf:li>/i, key: 'dc:description' },
    { rx: /<dc:title[^>]*>[\s\S]*?<rdf:li[^>]*>([\s\S]*?)<\/rdf:li>/i, key: 'dc:title' },
    { rx: /<xmp:CreatorTool[^>]*>([^<]+)<\/xmp:CreatorTool>/i, key: 'xmp:CreatorTool' },
    { rx: /xmp:CreatorTool="([^"]+)"/i, key: 'xmp:CreatorTool' },
    { rx: /<xmp:CreateDate[^>]*>([^<]+)<\/xmp:CreateDate>/i, key: 'xmp:CreateDate' },
    { rx: /<photoshop:Credit[^>]*>([^<]+)<\/photoshop:Credit>/i, key: 'photoshop:Credit' },
    { rx: /<pdf:Producer[^>]*>([^<]+)<\/pdf:Producer>/i, key: 'pdf:Producer' },
    { rx: /<iptcExt:DigitalSourceType[^>]*>([^<]+)<\/iptcExt:DigitalSourceType>/i, key: 'DigitalSourceType' },
    { rx: /DigitalSourceType="([^"]+)"/i, key: 'DigitalSourceType' },
    { rx: /<c2pa:manifest[^>]*>([^<]+)<\/c2pa:manifest>/i, key: 'c2pa:manifest' },
  ];

  let foundSpecific = false;
  for (const spec of tagSpecs) {
    const m = trimmed.match(spec.rx);
    if (m && m[1] && m[1].trim()) {
      const val = sanitizeValue(m[1]);
      foundSpecific = true;
      if (/^c2pa:/i.test(spec.key) || /c2pa/i.test(val)) {
        report.categories.c2pa.push({ key: spec.key, value: val, boxType: 'XMP', bytes: byteLength });
      } else {
        const aiSrc = classifyAiText(spec.key, val);
        if (aiSrc) report.categories.ai.push({ key: spec.key, value: val, source: aiSrc });
        report.categories.xmp.push({ key: spec.key, value: val, bytes: byteLength });
      }
    }
  }

  if (/c2pa\.org|c2pa:manifest|dcterms:provenance/i.test(trimmed) && report.categories.c2pa.length === 0) {
    report.categories.c2pa.push({
      key: 'XMP C2PA Reference',
      value: 'C2PA provenance namespace detected in XMP packet',
      boxType: 'XMP',
      bytes: byteLength,
    });
  }

  if (!foundSpecific) {
    const plain = sanitizeValue(trimmed.replace(/<[^>]+>/g, ' '), 160);
    const readable = plain && plain.length >= 4 && !/^[\d\s.,-]+$/.test(plain)
      ? plain
      : `XMP XML packet (${byteLength} bytes)`;
    report.categories.xmp.push({
      key: 'XMP Packet',
      value: readable,
      bytes: byteLength,
    });
  }
}

// ---------------------------------------------------------------------------
// TIFF / EXIF IFD Parser & 1-Tag Orientation-Only APP1 Builder (A1)
// ---------------------------------------------------------------------------
const IFD0_TAGS = {
  0x010e: 'ImageDescription',
  0x010f: 'Make',
  0x0110: 'Model',
  0x0112: 'Orientation',
  0x0131: 'Software',
  0x0132: 'DateTime',
  0x013b: 'Artist',
  0x013c: 'HostComputer',
  0x8298: 'Copyright',
  0x8769: 'ExifIFDPointer',
  0x8825: 'GPSInfoIFDPointer',
};

const EXIF_TAGS = {
  0x829a: 'ExposureTime',
  0x829d: 'FNumber',
  0x8827: 'ISOSpeedRatings',
  0x9003: 'DateTimeOriginal',
  0x9004: 'DateTimeDigitized',
  0x920a: 'FocalLength',
  0x9286: 'UserComment',
  0xa430: 'CameraOwnerName',
  0xa431: 'BodySerialNumber',
  0xa433: 'LensMake',
  0xa434: 'LensModel',
  0xa435: 'LensSerialNumber',
};

const GPS_TAGS = {
  0x0001: 'GPSLatitudeRef',
  0x0002: 'GPSLatitude',
  0x0003: 'GPSLongitudeRef',
  0x0004: 'GPSLongitude',
  0x0006: 'GPSAltitude',
  0x001d: 'GPSDateStamp',
};

const TYPE_SIZE = { 2: 1, 3: 2, 4: 4, 5: 8, 7: 1 };

function buildMinimalExifApp1({ orientation = null, artist = null, copyright = null } = {}) {
  const entries = [];
  if (orientation !== null && orientation !== undefined) {
    const orient = Math.max(1, Math.min(8, Number(orientation) || 1));
    entries.push({
      tag: 0x0112,
      type: 3, // SHORT
      count: 1,
      inline: new Uint8Array([0x00, orient, 0x00, 0x00]),
    });
  }
  const addAscii = (tag, text) => {
    const clean = sanitizeValue(text, 280);
    if (!clean) return;
    const raw = textEncoder.encode(clean + '\0');
    if (raw.length <= 4) {
      const inline = new Uint8Array(4);
      inline.set(raw, 0);
      entries.push({ tag, type: 2, count: raw.length, inline });
    } else {
      entries.push({ tag, type: 2, count: raw.length, data: raw });
    }
  };
  if (artist) addAscii(0x013b, artist);
  if (copyright) addAscii(0x8298, copyright);
  if (entries.length === 0) return null;

  entries.sort((a, b) => a.tag - b.tag);

  const ifdEnd = 8 + 2 + entries.length * 12 + 4;
  let heapLen = 0;
  for (const e of entries) {
    if (e.data) heapLen += e.data.length + (e.data.length % 2);
  }
  const tiff = new Uint8Array(ifdEnd + heapLen);
  const view = new DataView(tiff.buffer);
  tiff[0] = 0x4d;
  tiff[1] = 0x4d;
  view.setUint16(2, 0x002a, false);
  view.setUint32(4, 8, false);
  view.setUint16(8, entries.length, false);

  let entryPos = 10;
  let heapPos = ifdEnd;
  for (const e of entries) {
    view.setUint16(entryPos, e.tag, false);
    view.setUint16(entryPos + 2, e.type, false);
    view.setUint32(entryPos + 4, e.count, false);
    if (e.inline) {
      tiff.set(e.inline, entryPos + 8);
    } else {
      view.setUint32(entryPos + 8, heapPos, false);
      tiff.set(e.data, heapPos);
      heapPos += e.data.length + (e.data.length % 2);
    }
    entryPos += 12;
  }
  view.setUint32(entryPos, 0, false);

  const payload = concatBytes(textEncoder.encode('Exif\0\0'), tiff);
  return concatBytes(new Uint8Array([0xff, 0xe1]), writeU16BE(payload.length + 2), payload);
}

function readIfdValue(tiff, type, count, valueOffsetFieldPos, le) {
  const unit = TYPE_SIZE[type];
  if (!unit || count === 0) return null;
  const totalBytes = unit * count;
  const dataPos = totalBytes <= 4 ? valueOffsetFieldPos : readU32(tiff, valueOffsetFieldPos, le);
  if (dataPos < 0 || dataPos + totalBytes > tiff.length) return null;

  if (type === 2) {
    const slice = tiff.subarray(dataPos, dataPos + totalBytes);
    let decoded;
    try {
      decoded = textDecoderUtf8Strict.decode(slice);
    } catch {
      decoded = textDecoderLatin1.decode(slice);
    }
    return decoded.replace(/\0+$/, '').trim();
  }
  if (type === 7) return tiff.subarray(dataPos, dataPos + totalBytes);
  if (type === 3) {
    if (count === 1) return readU16(tiff, dataPos, le);
    const arr = [];
    for (let i = 0; i < Math.min(count, 8); i += 1) arr.push(readU16(tiff, dataPos + i * 2, le));
    return arr;
  }
  if (type === 4) {
    if (count === 1) return readU32(tiff, dataPos, le);
    const arr = [];
    for (let i = 0; i < Math.min(count, 8); i += 1) arr.push(readU32(tiff, dataPos + i * 4, le));
    return arr;
  }
  if (type === 5) {
    const arr = [];
    for (let i = 0; i < Math.min(count, 8); i += 1) {
      const num = readU32(tiff, dataPos + i * 8, le);
      const den = readU32(tiff, dataPos + i * 8 + 4, le);
      arr.push(den ? num / den : 0);
    }
    return count === 1 ? arr[0] : arr;
  }
  return null;
}

function decodeUserComment(raw) {
  if (!(raw instanceof Uint8Array)) return sanitizeValue(raw);
  if (raw.length >= 8) {
    const prefix = textDecoderLatin1.decode(raw.subarray(0, 8));
    if (prefix.startsWith('ASCII')) return sanitizeValue(textDecoderUtf8.decode(raw.subarray(8)));
    if (prefix.startsWith('UNICODE')) {
      const body = raw.subarray(8);
      let zeroEven = 0;
      let zeroOdd = 0;
      for (let i = 0; i < Math.min(body.length, 40); i += 1) {
        if (body[i] === 0) (i % 2 === 0 ? (zeroEven += 1) : (zeroOdd += 1));
      }
      try {
        return sanitizeValue(new TextDecoder(zeroEven > zeroOdd ? 'utf-16be' : 'utf-16le').decode(body));
      } catch {
        return sanitizeValue(textDecoderUtf8.decode(body));
      }
    }
  }
  return sanitizeValue(textDecoderUtf8.decode(raw));
}

function parseIfd(tiff, ifdOffset, tagMap, le) {
  const out = {};
  if (ifdOffset <= 0 || ifdOffset + 2 > tiff.length) return out;
  const count = readU16(tiff, ifdOffset, le);
  const maxEntries = Math.min(count, 200);
  for (let i = 0; i < maxEntries; i += 1) {
    const entryOff = ifdOffset + 2 + i * 12;
    if (entryOff + 12 > tiff.length) break;
    const tag = readU16(tiff, entryOff, le);
    const name = tagMap[tag];
    if (!name) continue;
    const type = readU16(tiff, entryOff + 2, le);
    const valCount = readU32(tiff, entryOff + 4, le);
    const val = readIfdValue(tiff, type, valCount, entryOff + 8, le);
    if (val !== null && val !== undefined) out[name] = val;
  }
  return out;
}

function parseTiffExif(payload, report) {
  const start = startsWithAscii(payload, 0, 'Exif\0\0') ? 6 : 0;
  const tiff = payload.subarray(start);
  if (tiff.length < 8) {
    report.categories.exif.push({ key: 'EXIF Block', value: `${payload.length} bytes`, group: 'EXIF' });
    return;
  }
  const bo = textDecoderLatin1.decode(tiff.subarray(0, 2));
  if (bo !== 'II' && bo !== 'MM') {
    report.categories.exif.push({ key: 'EXIF Block', value: `${payload.length} bytes`, group: 'EXIF' });
    return;
  }
  const le = bo === 'II';
  if (readU16(tiff, 2, le) !== 0x002a) return;
  const firstIfd = readU32(tiff, 4, le);

  const ifd0 = parseIfd(tiff, firstIfd, IFD0_TAGS, le);
  let parsedAny = false;

  if (typeof ifd0.Orientation === 'number' && ifd0.Orientation >= 1 && ifd0.Orientation <= 8) {
    report.orientation = ifd0.Orientation;
  }

  for (const [k, v] of Object.entries(ifd0)) {
    if (k === 'ExifIFDPointer' || k === 'GPSInfoIFDPointer') continue;
    const str = sanitizeValue(v);
    if (!str) continue;
    parsedAny = true;
    report.categories.exif.push({ key: k, value: str, group: 'IFD0' });
    if (k === 'Artist' && !report.attribution.artist) {
      report.attribution.artist = str;
      report.attribution.detected = true;
    } else if (k === 'Copyright' && !report.attribution.copyright) {
      report.attribution.copyright = str;
      report.attribution.detected = true;
    }
    const aiSrc = classifyAiText(k, str);
    if (aiSrc) report.categories.ai.push({ key: `EXIF:${k}`, value: str, source: aiSrc });
  }

  if (typeof ifd0.ExifIFDPointer === 'number') {
    const exif = parseIfd(tiff, ifd0.ExifIFDPointer, EXIF_TAGS, le);
    for (const [k, v] of Object.entries(exif)) {
      let str;
      if (k === 'UserComment') {
        str = decodeUserComment(v);
      } else if (k === 'ExposureTime' && typeof v === 'number' && v > 0) {
        str = v < 1 ? `1/${Math.round(1 / v)} s` : `${Number(v.toFixed(2))} s`;
      } else if (k === 'FNumber' && typeof v === 'number' && v > 0) {
        str = `f/${Number(v.toFixed(1))}`;
      } else if (k === 'FocalLength' && typeof v === 'number' && v > 0) {
        str = `${Number(v.toFixed(1))} mm`;
      } else {
        str = sanitizeValue(v);
      }
      if (!str) continue;
      parsedAny = true;
      report.categories.exif.push({ key: k, value: str, group: 'ExifIFD' });
      const aiSrc = classifyAiText(k, str);
      if (aiSrc) report.categories.ai.push({ key: `EXIF:${k}`, value: str, source: aiSrc });
    }
  }

  if (typeof ifd0.GPSInfoIFDPointer === 'number') {
    const gps = parseIfd(tiff, ifd0.GPSInfoIFDPointer, GPS_TAGS, le);
    const hasCoords = Array.isArray(gps.GPSLatitude) && gps.GPSLatitude.length >= 3 &&
      Array.isArray(gps.GPSLongitude) && gps.GPSLongitude.length >= 3;
    if (Object.keys(gps).length > 0) {
      parsedAny = true;
      if (hasCoords) {
        report.categories.gps.detected = true;
        let lat = gps.GPSLatitude[0] + gps.GPSLatitude[1] / 60 + gps.GPSLatitude[2] / 3600;
        if (String(gps.GPSLatitudeRef || '').toUpperCase().startsWith('S')) lat = -lat;
        report.categories.gps.latitude = Number(lat.toFixed(6));
        report.categories.gps.fields.push({
          key: 'GPSLatitude',
          value: `${Math.abs(lat).toFixed(5)}° ${lat >= 0 ? 'N' : 'S'}`,
        });

        let lon = gps.GPSLongitude[0] + gps.GPSLongitude[1] / 60 + gps.GPSLongitude[2] / 3600;
        if (String(gps.GPSLongitudeRef || '').toUpperCase().startsWith('W')) lon = -lon;
        report.categories.gps.longitude = Number(lon.toFixed(6));
        report.categories.gps.fields.push({
          key: 'GPSLongitude',
          value: `${Math.abs(lon).toFixed(5)}° ${lon >= 0 ? 'E' : 'W'}`,
        });
      }
      if (typeof gps.GPSAltitude === 'number') {
        report.categories.gps.fields.push({ key: 'GPSAltitude', value: `${gps.GPSAltitude.toFixed(1)} m` });
      }
      if (gps.GPSDateStamp) {
        report.categories.gps.fields.push({ key: 'GPSDateStamp', value: sanitizeValue(gps.GPSDateStamp) });
      }
    }
  }

  if (!parsedAny) {
    report.categories.exif.push({
      key: 'EXIF Header',
      value: `Empty/raw EXIF TIFF segment (${payload.length} bytes)`,
      group: 'EXIF',
    });
  }
}

// ---------------------------------------------------------------------------
// JPEG Inspect & Lossless Strip
// ---------------------------------------------------------------------------
function processJpeg(bytes, fileName, doStrip, options) {
  const preserveColorProfile = options.preserveColorProfile !== false;
  const keepOrientationPref = options.keepOrientationOnly === undefined ? 'auto' : options.keepOrientationOnly;
  const keepCopyrightOnly = Boolean(options.keepCopyrightOnly);
  const report = createEmptyReport('jpeg', fileName, bytes.length);
  const kept = [];
  const removedSegments = [];
  const preservedSegments = [];

  if (bytes.length < 4 || bytes[0] !== 0xff || bytes[1] !== 0xd8) {
    return { ok: false, error: 'Invalid JPEG header (missing SOI marker).' };
  }

  kept.push(bytes.subarray(0, 2)); // SOI
  let pos = 2;
  let insertOrientIdx = 1;
  let sawSos = false;

  while (pos < bytes.length) {
    if (bytes[pos] !== 0xff) {
      return { ok: false, error: 'Corrupted or truncated JPEG structure — file was not modified or uploaded.' };
    }
    while (pos + 1 < bytes.length && bytes[pos + 1] === 0xff) pos += 1;
    if (pos + 1 >= bytes.length) break;

    const marker = bytes[pos + 1];
    if (marker === 0xd9) {
      kept.push(bytes.subarray(pos, pos + 2));
      pos += 2;
      break;
    }
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      kept.push(bytes.subarray(pos, pos + 2));
      pos += 2;
      continue;
    }
    if (marker === 0xda) {
      sawSos = true;
      kept.push(bytes.subarray(pos));
      break;
    }
    if (pos + 4 > bytes.length) {
      return { ok: false, error: 'Corrupted or truncated JPEG marker header — file was not modified or uploaded.' };
    }
    const segLen = (bytes[pos + 2] << 8) | bytes[pos + 3];
    if (segLen < 2 || pos + 2 + segLen > bytes.length) {
      return { ok: false, error: 'Corrupted or truncated JPEG segment — file was not modified or uploaded.' };
    }

    const segment = bytes.subarray(pos, pos + 2 + segLen);
    const payload = bytes.subarray(pos + 4, pos + 2 + segLen);

    let shouldDrop = false;
    let dropLabel = '';
    let dropType = '';

    if (marker === 0xe0) {
      if (startsWithAscii(payload, 0, 'JFIF\0')) {
        preservedSegments.push({ type: 'APP0', label: 'JFIF Header', bytes: segment.length });
        insertOrientIdx = kept.length + 1;
      } else {
        shouldDrop = true;
        dropType = 'APP0';
        dropLabel = 'APP0 Extension';
        report.categories.other.push({ key: 'APP0 Extension', value: `${payload.length} bytes`, bytes: segment.length });
      }
    } else if (marker === 0xe1) {
      shouldDrop = true;
      dropType = 'APP1';
      if (startsWithAscii(payload, 0, 'Exif\0\0')) {
        dropLabel = 'EXIF / GPS Metadata';
        parseTiffExif(payload, report);
      } else if (
        startsWithAscii(payload, 0, 'http://ns.adobe.com/xap/1.0/\0') ||
        startsWithAscii(payload, 0, 'http://ns.adobe.com/xmp/extension/\0')
      ) {
        dropLabel = 'XMP Metadata';
        const nul = payload.indexOf(0);
        parseXmpXml(textDecoderUtf8.decode(payload.subarray(nul + 1)), report, segment.length);
      } else {
        dropLabel = 'APP1 Metadata';
        report.categories.other.push({ key: 'APP1 Segment', value: `${payload.length} bytes`, bytes: segment.length });
      }
    } else if (marker === 0xe2) {
      if (startsWithAscii(payload, 0, 'ICC_PROFILE\0') && preserveColorProfile) {
        report.preserved.push({ label: 'ICC_PROFILE (Color Space)', bytes: segment.length });
        preservedSegments.push({ type: 'APP2', label: 'ICC_PROFILE', bytes: segment.length });
      } else {
        shouldDrop = true;
        dropType = 'APP2';
        dropLabel = startsWithAscii(payload, 0, 'MPF\0') ? 'MPF Multi-Picture Metadata' : 'APP2 Metadata';
        report.categories.other.push({ key: dropLabel, value: `${payload.length} bytes`, bytes: segment.length });
      }
    } else if (marker === 0xeb) {
      shouldDrop = true;
      dropType = 'APP11';
      const ascii = textDecoderLatin1.decode(payload);
      if (/jumb|c2pa|c2cl|c2ma/i.test(ascii)) {
        dropLabel = 'C2PA Content Credentials (JUMBF)';
        report.categories.c2pa.push({
          key: 'JPEG APP11 JUMBF',
          value: parseC2paBox(payload, 'JPEG/APP11 (JUMBF)', report),
          boxType: 'JPEG/APP11 (JUMBF)',
          bytes: segment.length,
        });
      } else {
        dropLabel = 'APP11 Segment';
        report.categories.other.push({ key: 'APP11 Segment', value: `${payload.length} bytes`, bytes: segment.length });
      }
    } else if (marker === 0xed) {
      shouldDrop = true;
      dropType = 'APP13';
      dropLabel = 'IPTC / Photoshop Metadata';
      report.categories.iptc.push({
        key: 'IPTC / Photoshop APP13',
        value: `IPTC / 8BIM resource block (${payload.length} bytes)`,
        bytes: segment.length,
      });
    } else if (marker === 0xee) {
      if (startsWithAscii(payload, 0, 'Adobe')) {
        report.preserved.push({ label: 'Adobe Color Transform (APP14)', bytes: segment.length });
        preservedSegments.push({ type: 'APP14', label: 'Adobe APP14', bytes: segment.length });
      } else {
        shouldDrop = true;
        dropType = 'APP14';
        dropLabel = 'APP14 Metadata';
        report.categories.other.push({ key: 'APP14 Segment', value: `${payload.length} bytes`, bytes: segment.length });
      }
    } else if (marker === 0xfe) {
      shouldDrop = true;
      dropType = 'COM';
      dropLabel = 'JPEG Comment';
      const comment = sanitizeValue(textDecoderUtf8.decode(payload));
      const aiSrc = classifyAiText('Comment', comment);
      if (aiSrc) report.categories.ai.push({ key: 'JPEG Comment', value: comment, source: aiSrc });
      report.categories.other.push({ key: 'COM Comment', value: comment || `${payload.length} bytes`, bytes: segment.length });
    } else if (marker >= 0xe3 && marker <= 0xef) {
      shouldDrop = true;
      dropType = `APP${marker - 0xe0}`;
      dropLabel = `APP${marker - 0xe0} Metadata`;
      report.categories.other.push({ key: dropLabel, value: `${payload.length} bytes`, bytes: segment.length });
    }

    if (shouldDrop) {
      removedSegments.push({ type: dropType, label: dropLabel, bytes: segment.length });
    } else {
      kept.push(segment);
    }

    pos += 2 + segLen;
  }

  if (!sawSos) {
    return { ok: false, error: 'Corrupted or truncated JPEG (missing image scan data) — file was not modified or uploaded.' };
  }

  finalizeReport(report, doStrip ? {} : options);
  if (!doStrip) return report;

  const shouldKeepOrientation =
    Boolean(report.orientation && report.orientation !== 1) &&
    (keepOrientationPref === 'auto' || keepOrientationPref === true);

  const keptArtist = keepCopyrightOnly ? report.attribution.artist : null;
  const keptCopyright = keepCopyrightOnly ? report.attribution.copyright : null;
  const shouldKeepCopyright = Boolean(keptArtist || keptCopyright);

  if (shouldKeepOrientation || shouldKeepCopyright) {
    const minimalApp1 = buildMinimalExifApp1({
      orientation: shouldKeepOrientation ? report.orientation : null,
      artist: keptArtist,
      copyright: keptCopyright,
    });
    if (minimalApp1) {
      kept.splice(insertOrientIdx, 0, minimalApp1);
      if (shouldKeepOrientation) {
        preservedSegments.push({
          type: 'APP1/Orientation',
          label: `Orientation=${report.orientation} (1-tag non-identifying)`,
          bytes: minimalApp1.length,
        });
      }
      if (shouldKeepCopyright) {
        const attrTags = [keptArtist ? 'Artist' : null, keptCopyright ? 'Copyright' : null].filter(Boolean).join(' & ');
        preservedSegments.push({
          type: 'APP1/Attribution',
          label: `${attrTags} (non-identifying attribution)`,
          bytes: minimalApp1.length,
        });
      }
    }
  }

  const cleanBytes = concatBytes(...kept);
  const after = processJpeg(cleanBytes, fileName, false, options);
  return {
    ok: true,
    format: 'jpeg',
    fileName: fileName || 'image.jpg',
    cleanFileName: makeCleanFileName(fileName, 'jpeg'),
    cleanBytes,
    originalBytes: bytes.length,
    cleanedBytes: cleanBytes.length,
    removedBytes: bytes.length - cleanBytes.length,
    orientationPreserved: shouldKeepOrientation,
    orientationValue: shouldKeepOrientation ? report.orientation : null,
    copyrightPreserved: shouldKeepCopyright,
    partialScrub: false,
    warnings: [],
    removedSegments,
    preservedSegments,
    before: report,
    after,
    lossless: true,
  };
}

// ---------------------------------------------------------------------------
// PNG Inspect & Lossless Strip
// ---------------------------------------------------------------------------
const PNG_COLOR_AND_CRITICAL = new Set([
  'IHDR', 'PLTE', 'IDAT', 'IEND',
  'tRNS', 'gAMA', 'cHRM', 'sRGB', 'iCCP', 'cICP', 'mDCv', 'cLLi',
  'bKGD', 'pHYs', 'sBIT', 'acTL', 'fcTL', 'fdAT',
]);

const PNG_METADATA_CHUNKS = new Set(['tEXt', 'iTXt', 'zTXt', 'eXIf', 'tIME', 'caBX']);

function processPng(bytes, fileName, doStrip, options) {
  const preserveColorProfile = options.preserveColorProfile !== false;
  const report = createEmptyReport('png', fileName, bytes.length);
  const aiCandidates = { workflow: null, prompt: null, parameters: null, compressed: null };
  const kept = [bytes.subarray(0, 8)];
  const removedSegments = [];
  const preservedSegments = [];

  let pos = 8;
  let sawIhdr = false;
  let sawIdat = false;
  let sawIend = false;
  while (pos < bytes.length) {
    if (pos + 12 > bytes.length) {
      return { ok: false, error: 'Corrupted or truncated PNG chunk header — file was not modified or uploaded.' };
    }
    const len = readU32(bytes, pos, false);
    if (pos + 12 + len > bytes.length) {
      return { ok: false, error: 'Corrupted or truncated PNG chunk payload — file was not modified or uploaded.' };
    }
    const type = textDecoderLatin1.decode(bytes.subarray(pos + 4, pos + 8));
    if (type === 'IHDR') sawIhdr = true;
    else if (type === 'IDAT') sawIdat = true;
    else if (type === 'IEND') sawIend = true;
    const chunkBytes = bytes.subarray(pos, pos + 12 + len);
    const data = bytes.subarray(pos + 8, pos + 8 + len);

    if (PNG_METADATA_CHUNKS.has(type)) {
      removedSegments.push({ type, label: `PNG ${type}`, bytes: chunkBytes.length });
      if (type === 'tEXt') {
        const nul = data.indexOf(0);
        const key = nul >= 0 ? textDecoderLatin1.decode(data.subarray(0, nul)) : 'tEXt';
        const val = nul >= 0 ? textDecoderLatin1.decode(data.subarray(nul + 1)) : '';
        collectPngAiChunk(key, val, aiCandidates, false);
        const aiSrc = classifyAiText(key, val);
        if (aiSrc) report.categories.ai.push({ key, value: sanitizeValue(val), source: aiSrc });
        else report.categories.other.push({ key: `tEXt:${key}`, value: sanitizeValue(val), bytes: chunkBytes.length });
      } else if (type === 'iTXt') {
        const nul1 = data.indexOf(0);
        if (nul1 < 0) {
          report.categories.other.push({ key: 'iTXt', value: `Malformed iTXt (${data.length} bytes)`, bytes: chunkBytes.length });
        } else {
          const key = textDecoderLatin1.decode(data.subarray(0, nul1));
          const compFlag = nul1 + 1 < data.length ? data[nul1 + 1] : 0;
          let p = nul1 + 3;
          const nulLang = p < data.length ? data.indexOf(0, p) : -1;
          p = nulLang >= 0 ? nulLang + 1 : data.length;
          const nulTrans = p < data.length ? data.indexOf(0, p) : -1;
          p = nulTrans >= 0 ? nulTrans + 1 : data.length;
          const textVal = compFlag === 0 ? textDecoderUtf8.decode(data.subarray(p)) : `(compressed iTXt, ${data.length - p} bytes)`;
          if (key === 'XML:com.adobe.xmp' && compFlag === 0) {
            parseXmpXml(textVal, report, chunkBytes.length);
          } else {
            collectPngAiChunk(key, compFlag === 0 ? textVal : null, aiCandidates, compFlag !== 0);
            const aiSrc = classifyAiText(key, textVal);
            if (aiSrc) report.categories.ai.push({ key, value: sanitizeValue(textVal), source: aiSrc });
            else report.categories.other.push({ key: `iTXt:${key}`, value: sanitizeValue(textVal), bytes: chunkBytes.length });
          }
        }
      } else if (type === 'zTXt') {
        const nul = data.indexOf(0);
        const key = nul >= 0 ? textDecoderLatin1.decode(data.subarray(0, nul)) : 'zTXt';
        collectPngAiChunk(key, null, aiCandidates, true);
        const aiSrc = classifyAiText(key, '');
        if (aiSrc) report.categories.ai.push({ key, value: `Compressed zTXt (${data.length} bytes)`, source: aiSrc });
        else report.categories.other.push({ key: `zTXt:${key}`, value: `Compressed text chunk (${data.length} bytes)`, bytes: chunkBytes.length });
      } else if (type === 'eXIf') {
        parseTiffExif(data, report);
      } else if (type === 'tIME' && data.length === 7) {
        const yr = readU16(data, 0, false);
        const pad2 = (n) => String(n).padStart(2, '0');
        report.categories.other.push({
          key: 'PNG tIME',
          value: `${yr}-${pad2(data[2])}-${pad2(data[3])} ${pad2(data[4])}:${pad2(data[5])}:${pad2(data[6])} UTC`,
          bytes: chunkBytes.length,
        });
      } else if (type === 'caBX') {
        report.categories.c2pa.push({
          key: 'PNG caBX (C2PA)',
          value: parseC2paBox(data, 'PNG/caBX', report),
          boxType: 'PNG/caBX',
          bytes: chunkBytes.length,
        });
      }
    } else if (PNG_COLOR_AND_CRITICAL.has(type)) {
      if ((type === 'iCCP' || type === 'sRGB' || type === 'gAMA' || type === 'cHRM') && !preserveColorProfile) {
        removedSegments.push({ type, label: `PNG ${type}`, bytes: chunkBytes.length });
      } else {
        kept.push(chunkBytes);
        if (type === 'iCCP' || type === 'sRGB' || type === 'gAMA' || type === 'cHRM') {
          report.preserved.push({ label: `${type} (Color Profile)`, bytes: chunkBytes.length });
          preservedSegments.push({ type, label: type, bytes: chunkBytes.length });
        }
      }
    } else {
      const isAncillary = (type.charCodeAt(0) & 0x20) !== 0;
      if (isAncillary) {
        removedSegments.push({ type, label: `PNG ${type}`, bytes: chunkBytes.length });
        report.categories.other.push({ key: `PNG:${type}`, value: `Ancillary chunk (${len} bytes)`, bytes: chunkBytes.length });
      } else {
        kept.push(chunkBytes);
      }
    }

    pos += 12 + len;
    if (type === 'IEND') break;
  }

  if (!sawIhdr || !sawIdat || !sawIend) {
    return { ok: false, error: 'Corrupted or truncated PNG (missing required IHDR/IDAT/IEND chunks) — file was not modified or uploaded.' };
  }

  applyAiSummary(report, aiCandidates);
  finalizeReport(report);
  if (!doStrip) return report;

  const cleanBytes = concatBytes(...kept);
  const after = processPng(cleanBytes, fileName, false, options);
  return {
    ok: true,
    format: 'png',
    fileName: fileName || 'image.png',
    cleanFileName: makeCleanFileName(fileName, 'png'),
    cleanBytes,
    originalBytes: bytes.length,
    cleanedBytes: cleanBytes.length,
    removedBytes: bytes.length - cleanBytes.length,
    orientationPreserved: false,
    orientationValue: null,
    copyrightPreserved: false,
    partialScrub: false,
    warnings: [],
    removedSegments,
    preservedSegments,
    before: report,
    after,
    lossless: true,
  };
}

// ---------------------------------------------------------------------------
// WebP Inspect & Lossless Strip
// ---------------------------------------------------------------------------
const WEBP_METADATA_FOURCC = new Set(['EXIF', 'XMP ', 'C2PA', 'JUMB']);

function processWebp(bytes, fileName, doStrip, options) {
  const preserveColorProfile = options.preserveColorProfile !== false;
  const report = createEmptyReport('webp', fileName, bytes.length);
  const keptChunks = [];
  const removedSegments = [];
  const preservedSegments = [];

  let pos = 12;
  let sawImageChunk = false;
  while (pos < bytes.length) {
    if (pos + 8 > bytes.length) {
      return { ok: false, error: 'Corrupted or truncated WebP chunk header — file was not modified or uploaded.' };
    }
    const fourcc = textDecoderLatin1.decode(bytes.subarray(pos, pos + 4));
    const size = readU32(bytes, pos + 4, true);
    const padded = size + (size % 2);
    if (pos + 8 + size > bytes.length) {
      return { ok: false, error: 'Corrupted or truncated WebP chunk payload — file was not modified or uploaded.' };
    }
    if (fourcc === 'VP8 ' || fourcc === 'VP8L' || fourcc === 'VP8X') sawImageChunk = true;

    const payload = bytes.subarray(pos + 8, pos + 8 + size);
    const fullChunk = bytes.subarray(pos, Math.min(bytes.length, pos + 8 + padded));

    if (WEBP_METADATA_FOURCC.has(fourcc)) {
      removedSegments.push({ type: fourcc.trim(), label: `WebP ${fourcc.trim()}`, bytes: fullChunk.length });
      if (fourcc === 'EXIF') parseTiffExif(payload, report);
      else if (fourcc === 'XMP ') parseXmpXml(textDecoderUtf8.decode(payload), report, fullChunk.length);
      else {
        report.categories.c2pa.push({
          key: `WebP ${fourcc.trim()}`,
          value: parseC2paBox(payload, `WebP/${fourcc.trim()}`, report),
          boxType: `WebP/${fourcc.trim()}`,
          bytes: fullChunk.length,
        });
      }
    } else if (fourcc === 'ICCP') {
      if (preserveColorProfile) {
        report.preserved.push({ label: 'ICCP (Color Profile)', bytes: fullChunk.length });
        preservedSegments.push({ type: 'ICCP', label: 'ICCP', bytes: fullChunk.length });
        keptChunks.push(fullChunk);
      } else {
        removedSegments.push({ type: 'ICCP', label: 'WebP ICCP', bytes: fullChunk.length });
      }
    } else if (fourcc === 'VP8X') {
      const copy = new Uint8Array(fullChunk);
      if (doStrip && copy.length >= 18) {
        copy[8] &= ~(0x08 | 0x04);
        if (!preserveColorProfile) copy[8] &= ~0x20;
      }
      keptChunks.push(copy);
    } else {
      keptChunks.push(fullChunk);
    }

    pos += 8 + padded;
  }

  if (!sawImageChunk) {
    return { ok: false, error: 'Corrupted or truncated WebP (missing image bitstream) — file was not modified or uploaded.' };
  }

  finalizeReport(report);
  if (!doStrip) return report;

  const body = concatBytes(textEncoder.encode('WEBP'), ...keptChunks);
  const cleanBytes = concatBytes(textEncoder.encode('RIFF'), writeU32LE(body.length), body);
  const after = processWebp(cleanBytes, fileName, false, options);

  return {
    ok: true,
    format: 'webp',
    fileName: fileName || 'image.webp',
    cleanFileName: makeCleanFileName(fileName, 'webp'),
    cleanBytes,
    originalBytes: bytes.length,
    cleanedBytes: cleanBytes.length,
    removedBytes: bytes.length - cleanBytes.length,
    orientationPreserved: false,
    orientationValue: null,
    copyrightPreserved: false,
    partialScrub: false,
    warnings: [],
    removedSegments,
    preservedSegments,
    before: report,
    after,
    lossless: true,
  };
}

// ---------------------------------------------------------------------------
// PDF Inspect & Lossless In-Place Scrubber (Preserves Exact Byte Length & xref!)
// ---------------------------------------------------------------------------
const PDF_INFO_KEYS = [
  'Title', 'Author', 'Subject', 'Keywords',
  'Creator', 'Producer', 'CreationDate', 'ModDate', 'Trapped',
];

function unescapePdfLiteralBytes(rawBytes) {
  const out = [];
  for (let i = 0; i < rawBytes.length; i += 1) {
    const ch = rawBytes[i];
    if (ch === 0x5c && i + 1 < rawBytes.length) { // backslash
      const next = rawBytes[i + 1];
      if (next === 0x0d) {
        i += (i + 2 < rawBytes.length && rawBytes[i + 2] === 0x0a) ? 2 : 1;
        continue;
      }
      if (next === 0x0a) {
        i += 1;
        continue;
      }
      if (next >= 0x30 && next <= 0x37) {
        let val = next - 0x30;
        let consumed = 1;
        for (let k = 2; k <= 3 && i + k < rawBytes.length; k += 1) {
          const d = rawBytes[i + k];
          if (d >= 0x30 && d <= 0x37) {
            val = (val * 8) + (d - 0x30);
            consumed += 1;
          } else {
            break;
          }
        }
        out.push(val & 0xff);
        i += consumed;
        continue;
      }
      if (next === 0x6e) { out.push(0x0a); i += 1; continue; }
      if (next === 0x72) { out.push(0x0d); i += 1; continue; }
      if (next === 0x74) { out.push(0x09); i += 1; continue; }
      if (next === 0x62) { out.push(0x08); i += 1; continue; }
      if (next === 0x66) { out.push(0x0c); i += 1; continue; }
      out.push(next);
      i += 1;
      continue;
    }
    out.push(ch);
  }
  return new Uint8Array(out);
}

function decodePdfLiteralBytes(rawBytes) {
  const bytes = unescapePdfLiteralBytes(rawBytes);
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    try {
      return sanitizeValue(new TextDecoder('utf-16be').decode(bytes.subarray(2)));
    } catch {
      let out = '';
      for (let i = 2; i + 1 < bytes.length; i += 2) {
        out += String.fromCharCode((bytes[i] << 8) | bytes[i + 1]);
      }
      return sanitizeValue(out);
    }
  }
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    return sanitizeValue(textDecoderUtf8.decode(bytes.subarray(3)));
  }
  return sanitizeValue(textDecoderLatin1.decode(bytes));
}

function decodePdfHexString(hex) {
  const clean = hex.replace(/\s+/g, '');
  const buf = new Uint8Array(Math.floor(clean.length / 2));
  for (let i = 0; i < buf.length; i += 1) {
    buf[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16) || 0;
  }
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    try {
      return sanitizeValue(new TextDecoder('utf-16be').decode(buf.subarray(2)));
    } catch {
      return sanitizeValue(textDecoderLatin1.decode(buf));
    }
  }
  return sanitizeValue(textDecoderLatin1.decode(buf));
}

function scanPdfStringAt(text, rawBytes, pos) {
  let i = pos;
  while (i < text.length && /\s/.test(text[i])) i += 1;
  if (i >= text.length) return null;
  if (text[i] === '(') {
    const start = i;
    let depth = 1;
    let j = i + 1;
    while (j < text.length && depth > 0) {
      if (text[j] === '\\') { j += 2; continue; }
      if (text[j] === '(') depth += 1;
      else if (text[j] === ')') depth -= 1;
      j += 1;
    }
    if (depth === 0) {
      return { kind: 'literal', start, end: j, value: decodePdfLiteralBytes(rawBytes.subarray(start + 1, j - 1)) };
    }
  } else if (text[i] === '<' && text[i + 1] !== '<') {
    const start = i;
    const close = text.indexOf('>', start + 1);
    if (close > start) {
      return { kind: 'hex', start, end: close + 1, value: decodePdfHexString(text.slice(start + 1, close)) };
    }
  }
  return null;
}

function findEmbeddedJpegExifSpans(bytes) {
  const hits = [];
  for (let i = 0; i + 10 < bytes.length; i += 1) {
    if (
      bytes[i] === 0xff &&
      bytes[i + 1] === 0xe1 &&
      bytes[i + 4] === 0x45 && // E
      bytes[i + 5] === 0x78 && // x
      bytes[i + 6] === 0x69 && // i
      bytes[i + 7] === 0x66 && // f
      bytes[i + 8] === 0x00 &&
      bytes[i + 9] === 0x00
    ) {
      const segLen = (bytes[i + 2] << 8) | bytes[i + 3];
      if (segLen >= 10 && i + 2 + segLen <= bytes.length) {
        // Verify this sits inside a JPEG stream (SOI 0xFF 0xD8 within preceding 4096 bytes)
        let foundSoi = false;
        const backLimit = Math.max(0, i - 4096);
        for (let b = i - 2; b >= backLimit; b -= 1) {
          if (bytes[b] === 0xff && bytes[b + 1] === 0xd8) {
            foundSoi = true;
            break;
          }
        }
        if (foundSoi) {
          hits.push({
            start: i,
            end: i + 2 + segLen,
            payload: bytes.subarray(i + 4, i + 2 + segLen),
          });
          i += 2 + segLen - 1;
        }
      }
    }
  }
  return hits;
}

function findPdfMetadataSpans(bytes) {
  const text = textDecoderLatin1.decode(bytes);
  const infoHits = [];
  const seenStarts = new Set();
  const xmpHits = [];

  const pushInfoHit = (key, parsed) => {
    if (!parsed || !parsed.value || seenStarts.has(parsed.start)) return;
    seenStarts.add(parsed.start);
    infoHits.push({ key, ...parsed });
  };

  // 1. Parse ALL keys (standard + custom) inside referenced /Info indirect objects
  const infoRefRx = /\/Info\s+(\d+)\s+(\d+)\s+R/g;
  const infoObjIds = new Set();
  let rm;
  while ((rm = infoRefRx.exec(text)) !== null) {
    infoObjIds.add(`${rm[1]} ${rm[2]}`);
  }
  for (const objId of infoObjIds) {
    const [num, gen] = objId.split(' ');
    const objRx = new RegExp(`(?:^|[\\r\\n\\s])${num}\\s+${gen}\\s+obj\\b`, 'g');
    let om;
    while ((om = objRx.exec(text)) !== null) {
      const endObjIdx = text.indexOf('endobj', om.index);
      if (endObjIdx < 0) continue;
      const dictStart = text.indexOf('<<', om.index);
      const dictEnd = text.lastIndexOf('>>', endObjIdx);
      if (dictStart < 0 || dictEnd <= dictStart) continue;
      // Scan every /Key (...) or /Key <HEX> pair inside this /Info dictionary
      let p = dictStart + 2;
      while (p < dictEnd) {
        while (p < dictEnd && /\s/.test(text[p])) p += 1;
        if (p >= dictEnd) break;
        if (text[p] === '/') {
          let kEnd = p + 1;
          while (kEnd < dictEnd && !/[\s\/<>\(\)\[\]{}%]/.test(text[kEnd])) kEnd += 1;
          const key = text.slice(p + 1, kEnd);
          const parsed = scanPdfStringAt(text, bytes, kEnd);
          if (parsed && parsed.end <= dictEnd) {
            pushInfoHit(key, parsed);
            p = parsed.end;
            continue;
          }
          p = kEnd;
        } else {
          p += 1;
        }
      }
    }
  }

  // 2. Fallback scan ONLY when no indirect /Info object reference exists,
  //    skipping non-/Info dictionaries (such as /Outlines bookmarks or annotations).
  if (infoObjIds.size === 0) {
    for (const key of PDF_INFO_KEYS) {
      const keyRx = new RegExp(`/${key}(?=\\s*[\\(<])`, 'g');
      let m;
      while ((m = keyRx.exec(text)) !== null) {
        const dictStart = text.lastIndexOf('<<', m.index);
        const dictEnd = text.indexOf('>>', m.index);
        if (dictStart >= 0 && dictEnd > m.index) {
          const dictSlice = text.slice(dictStart, dictEnd + 2);
          if (/\/(?:Parent|Dest|Subtype|Outlines|Annot|Widget)\b/.test(dictSlice)) continue;
        }
        pushInfoHit(key, scanPdfStringAt(text, bytes, m.index + m[0].length));
      }
    }
  }

  // 3. Uncompressed XMP packets
  const xmpRx = /(<\?xpacket\s+begin=[\s\S]*?<\?xpacket\s+end=["'][rw]["']\?>)|(<x:xmpmeta[\s\S]*?<\/x:xmpmeta>)/gi;
  let xm;
  while ((xm = xmpRx.exec(text)) !== null) {
    xmpHits.push({ start: xm.index, end: xm.index + xm[0].length, xml: xm[0] });
  }

  // 4. Embedded JPEG EXIF blocks inside PDF DCTDecode streams + /ObjStm, /Encrypt & compressed /Metadata detection
  const embeddedExifHits = findEmbeddedJpegExifSpans(bytes);
  const hasObjStm = /\/ObjStm\b/.test(text);
  const encrypted = /\/Encrypt\b/.test(text);
  let hasCompressedMetadata = false;
  const dictRx = /<<(?:[^<>]|<<[^<>]*>>)*>>/g;
  let dm;
  while ((dm = dictRx.exec(text)) !== null) {
    const d = dm[0];
    if (/\/Filter\b/.test(d) && (/\/Type\s*\/Metadata\b/.test(d) || /\/Subtype\s*\/XML\b/.test(d))) {
      hasCompressedMetadata = true;
      break;
    }
  }
  if (!hasCompressedMetadata) {
    const metaRefRx = /\/Metadata\s+(\d+)\s+(\d+)\s+R/g;
    let mrm;
    while ((mrm = metaRefRx.exec(text)) !== null) {
      const objRx = new RegExp(`(?:^|[\\r\\n\\s])${mrm[1]}\\s+${mrm[2]}\\s+obj\\b`, 'g');
      const om = objRx.exec(text);
      if (om) {
        const endObjIdx = text.indexOf('endobj', om.index);
        const streamIdx = text.indexOf('stream', om.index);
        const limit = streamIdx > om.index && (endObjIdx < 0 || streamIdx < endObjIdx) ? streamIdx : endObjIdx;
        if (limit > om.index && /\/Filter\b/.test(text.slice(om.index, limit))) {
          hasCompressedMetadata = true;
          break;
        }
      }
    }
  }
  const hasEof = text.includes('%%EOF');

  return { infoHits, xmpHits, embeddedExifHits, hasObjStm, hasCompressedMetadata, encrypted, hasEof };
}

function processPdf(bytes, fileName, doStrip) {
  const report = createEmptyReport('pdf', fileName, bytes.length);
  const { infoHits, xmpHits, embeddedExifHits, hasObjStm, hasCompressedMetadata, encrypted, hasEof } = findPdfMetadataSpans(bytes);
  if (!hasEof) {
    return { ok: false, error: 'Corrupted or truncated PDF (missing %%EOF marker) — file was not modified or uploaded.' };
  }
  const removedSegments = [];

  for (const hit of infoHits) report.categories.pdf.push({ key: hit.key, value: hit.value });
  for (const xh of xmpHits) parseXmpXml(xh.xml, report, xh.end - xh.start);
  for (const eh of embeddedExifHits) parseTiffExif(eh.payload, report);

  const warningReasons = [];
  if (encrypted) warningReasons.push('PDF contains /Encrypt encryption dictionary');
  if (hasObjStm) warningReasons.push('PDF contains /ObjStm compressed object streams that cannot be verified in-place');
  if (hasCompressedMetadata) warningReasons.push('PDF contains compressed /Metadata (XMP) stream that cannot be scrubbed or verified in-place');

  report.pdfWarnings = {
    encrypted,
    hasObjStm,
    hasCompressedMetadata,
    embeddedImageExifCount: embeddedExifHits.length,
    partialScrub: warningReasons.length > 0,
    reasons: warningReasons,
  };

  finalizeReport(report);
  if (!doStrip) return report;

  const cleanBytes = new Uint8Array(bytes);
  for (const hit of infoHits) {
    if (hit.kind === 'literal') {
      for (let p = hit.start + 1; p < hit.end - 1; p += 1) cleanBytes[p] = 0x20;
    } else if (hit.kind === 'hex') {
      cleanBytes[hit.start] = 0x3c;
      cleanBytes[hit.start + 1] = 0x3e;
      for (let p = hit.start + 2; p < hit.end; p += 1) cleanBytes[p] = 0x20;
    }
    removedSegments.push({ type: 'PDF/Info', label: `/${hit.key}`, bytes: hit.end - hit.start });
  }

  for (const xh of xmpHits) {
    for (let p = xh.start; p < xh.end; p += 1) cleanBytes[p] = 0x20;
    removedSegments.push({ type: 'PDF/XMP', label: 'PDF XMP Metadata Packet', bytes: xh.end - xh.start });
  }

  // Equal-length in-place scrub of embedded JPEG APP1 EXIF: rewrite marker FF E1 -> FF FE (COM) + spaces
  for (const eh of embeddedExifHits) {
    cleanBytes[eh.start + 1] = 0xfe; // COM comment marker (identical 2-byte segLen preserved)
    for (let p = eh.start + 4; p < eh.end; p += 1) cleanBytes[p] = 0x20;
    removedSegments.push({
      type: 'PDF/EmbeddedEXIF',
      label: 'Embedded JPEG EXIF inside PDF stream',
      bytes: eh.end - eh.start,
    });
  }

  const after = processPdf(cleanBytes, fileName, false);
  return {
    ok: true,
    format: 'pdf',
    fileName: fileName || 'document.pdf',
    cleanFileName: makeCleanFileName(fileName, 'pdf'),
    cleanBytes,
    originalBytes: bytes.length,
    cleanedBytes: cleanBytes.length,
    removedBytes: removedSegments.reduce((s, r) => s + r.bytes, 0),
    orientationPreserved: false,
    orientationValue: null,
    copyrightPreserved: false,
    partialScrub: warningReasons.length > 0,
    warnings: warningReasons,
    removedSegments,
    preservedSegments: [{ type: 'PDF/xref', label: 'PDF xref offsets & page streams (in-place)', bytes: cleanBytes.length }],
    before: report,
    after,
    lossless: true,
  };
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------
const mp4Helpers = {
  createEmptyReport,
  finalizeReport,
  makeCleanFileName,
  parseC2paBox,
  parseXmpXml,
  classifyAiText,
  sanitizeValue,
};

export function inspectFile(input, fileName = 'file') {
  const bytes = toBytes(input);
  const format = detectFormat(bytes);
  if (!format) {
    return { ok: false, fileName, error: detectUnsupportedHint(bytes, fileName) };
  }
  if (format === 'jpeg') return processJpeg(bytes, fileName, false, {});
  if (format === 'png') return processPng(bytes, fileName, false, {});
  if (format === 'webp') return processWebp(bytes, fileName, false, {});
  if (format === 'mp4') return processMp4(bytes, fileName, false, {}, mp4Helpers);
  return processPdf(bytes, fileName, false);
}

export function stripFile(input, fileName = 'file', options = {}) {
  const opts = { preserveColorProfile: true, keepOrientationOnly: 'auto', keepCopyrightOnly: false, ...options };
  const bytes = toBytes(input);
  const format = detectFormat(bytes);
  if (!format) {
    return { ok: false, fileName, error: detectUnsupportedHint(bytes, fileName) };
  }
  if (format === 'jpeg') return processJpeg(bytes, fileName, true, opts);
  if (format === 'png') return processPng(bytes, fileName, true, opts);
  if (format === 'webp') return processWebp(bytes, fileName, true, opts);
  if (format === 'mp4') return processMp4(bytes, fileName, true, opts, mp4Helpers);
  return processPdf(bytes, fileName, true);
}

// ---------------------------------------------------------------------------
// Cryptographic Bit-Identical Lossless Proof (JPEG SOS..EOI & PNG IDAT SHA-256)
// ---------------------------------------------------------------------------
function extractJpegScanBytes(bytes) {
  if (!bytes || bytes.length < 4 || bytes[0] !== 0xff || bytes[1] !== 0xd8) return null;
  let offset = 2;
  while (offset + 1 < bytes.length) {
    if (bytes[offset] !== 0xff) return null;
    while (offset < bytes.length && bytes[offset] === 0xff) offset += 1;
    if (offset >= bytes.length) return null;
    const marker = bytes[offset];
    offset += 1;
    if (marker === 0xda) {
      return bytes.subarray(offset - 2);
    }
    if (marker === 0xd9) return null;
    if ((marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) continue;
    if (offset + 2 > bytes.length) return null;
    const segLen = (bytes[offset] << 8) | bytes[offset + 1];
    if (segLen < 2 || offset + segLen > bytes.length) return null;
    offset += segLen;
  }
  return null;
}

function extractPngIdatBytes(bytes) {
  if (!bytes || bytes.length < 16) return null;
  const parts = [];
  let offset = 8;
  while (offset + 12 <= bytes.length) {
    const view = new DataView(bytes.buffer, bytes.byteOffset + offset, 8);
    const len = view.getUint32(0, false);
    const type = String.fromCharCode(
      bytes[offset + 4], bytes[offset + 5], bytes[offset + 6], bytes[offset + 7]
    );
    const dataStart = offset + 8;
    const dataEnd = dataStart + len;
    if (dataEnd + 4 > bytes.length) return null;
    if (type === 'IDAT') {
      parts.push(bytes.subarray(dataStart, dataEnd));
    }
    offset = dataEnd + 4;
    if (type === 'IEND') break;
  }
  if (parts.length === 0) return null;
  return concatBytes(...parts);
}

const WEBP_BITSTREAM_FOURCC = new Set(['VP8 ', 'VP8L', 'ALPH', 'ANIM', 'ANMF']);

function extractWebpBitstreamBytes(bytes) {
  if (!bytes || bytes.length < 12) return null;
  if (!startsWithAscii(bytes, 0, 'RIFF') || !startsWithAscii(bytes, 8, 'WEBP')) return null;
  const parts = [];
  let offset = 12;
  while (offset < bytes.length) {
    if (offset + 8 > bytes.length) return null;
    const fourcc = textDecoderLatin1.decode(bytes.subarray(offset, offset + 4));
    const size = readU32(bytes, offset + 4, true);
    const padded = size + (size % 2);
    if (offset + 8 + size > bytes.length) return null;
    if (WEBP_BITSTREAM_FOURCC.has(fourcc)) {
      parts.push(bytes.subarray(offset, offset + 8 + size));
    }
    offset += 8 + padded;
  }
  if (parts.length === 0) return null;
  return concatBytes(...parts);
}

async function sha256Hex(bytes) {
  const subtle = globalThis.crypto && globalThis.crypto.subtle;
  if (!subtle) return null;
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await subtle.digest('SHA-256', copy);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function computeLosslessProof(format, originalBytes, cleanBytes) {
  let scope = null;
  let beforeSlice = null;
  let afterSlice = null;

  let origBuf = null;
  let cleanBuf = null;
  try {
    if (originalBytes) origBuf = toBytes(originalBytes);
    if (cleanBytes) cleanBuf = toBytes(cleanBytes);
  } catch {
    return { verified: false, supported: false, scope: null, beforeSha256: null, afterSha256: null };
  }

  if (format === 'jpeg') {
    scope = 'JPEG DCT scan stream (SOS..EOI)';
    beforeSlice = extractJpegScanBytes(origBuf);
    afterSlice = extractJpegScanBytes(cleanBuf);
  } else if (format === 'png') {
    scope = 'PNG pixel payload (IDAT chunks)';
    beforeSlice = extractPngIdatBytes(origBuf);
    afterSlice = extractPngIdatBytes(cleanBuf);
  } else if (format === 'webp') {
    scope = 'WebP image bitstream (VP8/VP8L/ALPH)';
    beforeSlice = extractWebpBitstreamBytes(origBuf);
    afterSlice = extractWebpBitstreamBytes(cleanBuf);
  } else if (format === 'mp4' || format === 'mov') {
    scope = 'MP4/MOV media bitstream (mdat boxes)';
    beforeSlice = extractMp4MdatBytes(origBuf);
    afterSlice = extractMp4MdatBytes(cleanBuf);
  } else {
    return { verified: false, supported: false, scope: null, beforeSha256: null, afterSha256: null };
  }

  if (!beforeSlice || !afterSlice) {
    return { verified: false, supported: true, scope, beforeSha256: null, afterSha256: null };
  }

  const [beforeSha256, afterSha256] = await Promise.all([
    sha256Hex(beforeSlice),
    sha256Hex(afterSlice),
  ]);

  return {
    verified: Boolean(beforeSha256 && afterSha256 && beforeSha256 === afterSha256),
    supported: true,
    scope,
    beforeSha256,
    afterSha256,
  };
}

// ---------------------------------------------------------------------------
// Built-in Valid Binary Sample Generators (MetaOut branded, 0 external assets)
// ---------------------------------------------------------------------------
function makeJpegSegment(markerByte, payload) {
  return concatBytes(new Uint8Array([0xff, markerByte]), writeU16BE(payload.length + 2), payload);
}

function buildSampleTiffExif() {
  const buf = new Uint8Array(1024);
  const view = new DataView(buf.buffer);
  let heap = 512;

  const allocAscii = (str) => {
    const raw = textEncoder.encode(str + '\0');
    const off = heap;
    buf.set(raw, off);
    heap += raw.length + (raw.length % 2);
    return { off, len: raw.length };
  };
  const allocBytes = (arr) => {
    const off = heap;
    buf.set(arr, off);
    heap += arr.length + (arr.length % 2);
    return { off, len: arr.length };
  };
  const allocRationals = (pairs) => {
    const off = heap;
    for (let i = 0; i < pairs.length; i += 1) {
      view.setUint32(off + i * 8, pairs[i][0], false);
      view.setUint32(off + i * 8 + 4, pairs[i][1], false);
    }
    heap += pairs.length * 8;
    return { off, count: pairs.length };
  };
  const writeIfdAt = (offset, entries) => {
    view.setUint16(offset, entries.length, false);
    let p = offset + 2;
    for (const [tag, type, count, valOrOff, inlineBytes] of entries) {
      view.setUint16(p, tag, false);
      view.setUint16(p + 2, type, false);
      view.setUint32(p + 4, count, false);
      if (inlineBytes) buf.set(inlineBytes, p + 8);
      else view.setUint32(p + 8, valOrOff, false);
      p += 12;
    }
    view.setUint32(p, 0, false);
  };

  buf[0] = 0x4d; buf[1] = 0x4d;
  view.setUint16(2, 0x002a, false);
  view.setUint32(4, 8, false);

  const make = allocAscii('Apple');
  const model = allocAscii('iPhone 16 Pro');
  const soft = allocAscii('iOS 18.2');
  const dt = allocAscii('2026:11:29 14:22:05');
  const artist = allocAscii('Alex Morgan');
  const copyright = allocAscii('© 2026 Alex Morgan');
  const uc = allocBytes(concatBytes(
    textEncoder.encode('ASCII\0\0\0'),
    textEncoder.encode('Golden hour street photo, 35mm lens.')
  ));
  const latRat = allocRationals([[37, 1], [46, 1], [2964, 100]]);
  const lonRat = allocRationals([[122, 1], [25, 1], [984, 100]]);

  const exifIfdOff = 128;
  const gpsIfdOff = 224;

  writeIfdAt(8, [
    [0x010f, 2, make.len, make.off],
    [0x0110, 2, model.len, model.off],
    [0x0131, 2, soft.len, soft.off],
    [0x0132, 2, dt.len, dt.off],
    [0x013b, 2, artist.len, artist.off],
    [0x8298, 2, copyright.len, copyright.off],
    [0x8769, 4, 1, exifIfdOff],
    [0x8825, 4, 1, gpsIfdOff],
  ]);
  writeIfdAt(exifIfdOff, [
    [0x9003, 2, dt.len, dt.off],
    [0x9286, 7, uc.len, uc.off],
  ]);
  writeIfdAt(gpsIfdOff, [
    [0x0001, 2, 2, 0, new Uint8Array([0x4e, 0x00, 0x00, 0x00])],
    [0x0002, 5, latRat.count, latRat.off],
    [0x0003, 2, 2, 0, new Uint8Array([0x57, 0x00, 0x00, 0x00])],
    [0x0004, 5, lonRat.count, lonRat.off],
  ]);

  return concatBytes(textEncoder.encode('Exif\0\0'), buf.subarray(0, heap));
}

export function createSampleJpegWithMetadata() {
  const jfif = makeJpegSegment(0xe0, new Uint8Array([
    0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
  ]));
  const exifSeg = makeJpegSegment(0xe1, buildSampleTiffExif());
  const xmpXml =
    '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">' +
    '<rdf:Description xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:xmp="http://ns.adobe.com/xap/1.0/">' +
    '<dc:creator><rdf:Seq><rdf:li>Alex Morgan</rdf:li></rdf:Seq></dc:creator>' +
    '<xmp:CreatorTool>Adobe Photoshop 26.0</xmp:CreatorTool>' +
    '</rdf:Description></rdf:RDF></x:xmpmeta>';
  const xmpSeg = makeJpegSegment(0xe1, concatBytes(textEncoder.encode('http://ns.adobe.com/xap/1.0/\0'), textEncoder.encode(xmpXml)));
  const iccSeg = makeJpegSegment(0xe2, concatBytes(textEncoder.encode('ICC_PROFILE\0\x01\x01'), textEncoder.encode('sRGB IEC61966-2.1')));
  const comSeg = makeJpegSegment(0xfe, textEncoder.encode('MetaOut sample photo with EXIF, GPS, and XMP metadata'));
  const imageBody = new Uint8Array([
    0xff, 0xdb, 0x00, 0x43, 0x00,
    ...new Array(64).fill(16),
    0xff, 0xc0, 0x00, 0x0b, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00,
    0xff, 0xc4, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xc4, 0x00, 0x14, 0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00,
    0x7f, 0x00,
    0xff, 0xd9,
  ]);
  return concatBytes(new Uint8Array([0xff, 0xd8]), jfif, exifSeg, xmpSeg, iccSeg, comSeg, imageBody);
}

function makePngChunk(type, data) {
  const body = concatBytes(textEncoder.encode(type), data);
  return concatBytes(writeU32BE(data.length), body, writeU32BE(crc32(body)));
}

export function createSamplePngWithAiMetadata() {
  const sig = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdrData = new Uint8Array([0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]);
  const srgbData = new Uint8Array([0]);
  const sdParams = makePngChunk(
    'tEXt',
    textEncoder.encode('parameters\0minimalist studio product shot, soft daylight\nNegative prompt: blurry, watermark\nSteps: 30, Sampler: DPM++ 2M Karras, CFG scale: 7, Seed: 41298744, Model: flux1-dev')
  );
  const comfyPrompt = makePngChunk(
    'tEXt',
    textEncoder.encode(
      'prompt\0' + JSON.stringify({
        3: { class_type: 'KSampler', inputs: { seed: 41298744, steps: 25, cfg: 7, sampler_name: 'euler', scheduler: 'normal', positive: ['6', 0], negative: ['7', 0], model: ['4', 0] } },
        4: { class_type: 'CheckpointLoaderSimple', inputs: { ckpt_name: 'flux1-dev.safetensors' } },
        6: { class_type: 'CLIPTextEncode', inputs: { text: 'editorial ceramic vase on warm travertine plinth, soft studio daylight' } },
        7: { class_type: 'CLIPTextEncode', inputs: { text: 'blurry, watermark, low quality' } },
      })
    )
  );
  const comfyWorkflow = makePngChunk(
    'tEXt',
    textEncoder.encode(
      'workflow\0' + JSON.stringify({
        last_node_id: 9,
        last_link_id: 2,
        nodes: [
          { id: 4, type: 'CheckpointLoaderSimple', widgets_values: ['flux1-dev.safetensors'] },
          { id: 5, type: 'EmptyLatentImage', widgets_values: [1024, 1024, 1] },
          { id: 6, type: 'CLIPTextEncode', title: 'Positive Prompt', widgets_values: ['editorial ceramic vase on warm travertine plinth, soft studio daylight'] },
          { id: 7, type: 'CLIPTextEncode', title: 'Negative Prompt', widgets_values: ['blurry, watermark, low quality'] },
          { id: 3, type: 'KSampler', inputs: [{ name: 'positive', link: 1 }, { name: 'negative', link: 2 }], widgets_values: [41298744, 'fixed', 25, 7, 'euler', 'normal', 1] },
          { id: 8, type: 'VAEDecode', widgets_values: [] },
          { id: 9, type: 'SaveImage', widgets_values: ['ComfyUI'] },
        ],
        links: [
          [1, 6, 0, 3, 1, 'CONDITIONING'],
          [2, 7, 0, 3, 2, 'CONDITIONING'],
        ],
      })
    )
  );
  const xmpItxt = makePngChunk(
    'iTXt',
    concatBytes(
      textEncoder.encode('XML:com.adobe.xmp\0\x00\x00\0\0'),
      textEncoder.encode('<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description xmlns:xmp="http://ns.adobe.com/xap/1.0/" xmlns:iptcExt="http://iptc.org/std/Iptc4xmpExt/2008-02-29/"><xmp:CreatorTool>ComfyUI 0.3</xmp:CreatorTool><iptcExt:DigitalSourceType>http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia</iptcExt:DigitalSourceType></rdf:Description></rdf:RDF></x:xmpmeta>')
    )
  );
  const cabx = makePngChunk(
    'caBX',
    textEncoder.encode('jumbc2pa\x00claim_generator:OpenAI Media Service / Content Credentials urn:uuid:metaout-demo-c2pa-0002 c2pa.created c2pa.converted trainedAlgorithmicMedia')
  );
  const timeChunk = makePngChunk('tIME', new Uint8Array([0x07, 0xea, 11, 29, 14, 22, 5]));
  const idatData = new Uint8Array([0x78, 0x9c, 0x63, 0x18, 0x5c, 0x44, 0x00, 0x00, 0x00, 0xbd, 0x00, 0xbc]);

  return concatBytes(
    sig,
    makePngChunk('IHDR', ihdrData),
    makePngChunk('sRGB', srgbData),
    sdParams,
    comfyPrompt,
    comfyWorkflow,
    xmpItxt,
    cabx,
    timeChunk,
    makePngChunk('IDAT', idatData),
    makePngChunk('IEND', new Uint8Array(0))
  );
}

export function createSamplePdfWithMetadata() {
  const xmp =
    '<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>' +
    '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">' +
    '<rdf:Description xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:xmp="http://ns.adobe.com/xap/1.0/">' +
    '<dc:creator><rdf:Seq><rdf:li>Jane Doe</rdf:li></rdf:Seq></dc:creator>' +
    '<xmp:CreatorTool>Adobe InDesign 20.1</xmp:CreatorTool>' +
    '</rdf:Description></rdf:RDF></x:xmpmeta>' +
    '<?xpacket end="w"?>';

  const objs = [
    '1 0 obj\n<< /Type /Catalog /Pages 2 0 R /Metadata 5 0 R >>\nendobj\n',
    '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n',
    '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n',
    '4 0 obj\n<< /Title (Q4 Partner Proposal) /Author (Jane Doe) /Subject (Confidential Draft) /Creator (Adobe InDesign 20.1) /Producer (macOS Quartz PDFContext) /Company (Acme Labs) /CreationDate (D:20261129142205Z) >>\nendobj\n',
    `5 0 obj\n<< /Type /Metadata /Subtype /XML /Length ${xmp.length} >>\nstream\n${xmp}\nendstream\nendobj\n`,
  ];

  let out = '%PDF-1.7\n';
  const offsets = [0];
  for (const obj of objs) {
    offsets.push(out.length);
    out += obj;
  }
  const xrefPos = out.length;
  out += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i < offsets.length; i += 1) {
    out += String(offsets[i]).padStart(10, '0') + ' 00000 n \n';
  }
  out += `trailer\n<< /Size ${objs.length + 1} /Root 1 0 R /Info 4 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;
  return textEncoder.encode(out);
}

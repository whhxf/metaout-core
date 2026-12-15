/**
 * MetaOut Lossless ISO BMFF (MP4 / MOV) Binary Metadata Engine
 * (Zero Dependencies, 100% Browser-Local)
 *
 * Inspects and losslessly scrubs MP4 / QuickTime MOV containers in-place:
 * - Overwrites metadata boxes (`udta`, `meta`, C2PA `uuid`, XMP `uuid`, `jumb`)
 *   with equal-length `'free'` boxes + zeroed payloads so ZERO byte offsets
 *   (`stco` / `co64`) ever shift and `mdat` stays 100% bit-identical.
 * - Zeroes non-zero `mvhd`, `tkhd`, and `mdhd` creation/modification timestamps
 *   in-place (both v0 32-bit and v1 64-bit FullBox layouts).
 * - Flags encrypted/DRM streams (`encv`, `enca`, `sinf`, `pssh`) or unrecognized
 *   non-metadata `uuid` boxes honestly with `partialScrub: true`.
 */

const textEncoder = new TextEncoder();
const textDecoderLatin1 = new TextDecoder('latin1');
const textDecoderUtf8 = new TextDecoder('utf-8', { fatal: false });

const QT_EPOCH_OFFSET_SEC = 2082844800; // 1904-01-01 to 1970-01-01

export const MP4_C2PA_UUID = 'd8fec3d6-1b0e-483c-9297-5828877ec481';
export const MP4_XMP_UUID = 'be7acfcb-97a9-42e8-9c71-999491e3afac';

const HEIF_AVIF_BRANDS = new Set([
  'heic', 'heix', 'hevc', 'hevx', 'heim', 'heis', 'mif1', 'msf1', 'avif', 'avis', 'miaf',
]);

const MP4_MOV_BRANDS = new Set([
  'isom', 'iso2', 'iso3', 'iso4', 'iso5', 'iso6',
  'mp41', 'mp42', 'M4V ', 'M4A ', 'M4B ', 'M4P ',
  'qt  ', 'avc1', 'mp4v', 'f4v ', 'mmp4',
  '3gp4', '3gp5', '3gp6', '3g2a', 'XAVC',
]);

const META_CHILD_HINTS = new Set([
  'hdlr', 'keys', 'ilst', 'pitm', 'dinf', 'iinf', 'iloc', 'xml ', 'bxml', 'free', 'skip', 'uuid',
]);

const ENCRYPTED_SAMPLE_ENTRIES = new Set(['encv', 'enca', 'encs', 'enct', 'sinf', 'schm']);

const ILST_TAG_LABELS = {
  '\u00a9nam': { key: 'Title', bucket: 'exif' },
  '\u00a9ART': { key: 'Artist', bucket: 'exif', attr: 'artist' },
  'aART': { key: 'AlbumArtist', bucket: 'exif' },
  '\u00a9alb': { key: 'Album', bucket: 'exif' },
  '\u00a9cmt': { key: 'Comment', bucket: 'exif' },
  '\u00a9too': { key: 'Software', bucket: 'exif' },
  '\u00a9swr': { key: 'Software', bucket: 'exif' },
  '\u00a9day': { key: 'DateTime', bucket: 'exif' },
  '\u00a9mak': { key: 'Make', bucket: 'exif' },
  '\u00a9mod': { key: 'Model', bucket: 'exif' },
  '\u00a9wrt': { key: 'Author', bucket: 'exif', attr: 'artist' },
  '\u00a9cpy': { key: 'Copyright', bucket: 'exif', attr: 'copyright' },
  'cprt': { key: 'Copyright', bucket: 'exif', attr: 'copyright' },
  '\u00a9xyz': { key: 'GPSLocation', bucket: 'gps' },
  'desc': { key: 'Description', bucket: 'exif' },
  'ldes': { key: 'Description', bucket: 'exif' },
  'purd': { key: 'PurchaseDate', bucket: 'exif' },
  'ownr': { key: 'Owner', bucket: 'exif' },
  'apID': { key: 'AppleID', bucket: 'exif' },
};

const MDTA_KEY_LABELS = {
  'com.apple.quicktime.make': { key: 'Make', bucket: 'exif' },
  'com.apple.quicktime.model': { key: 'Model', bucket: 'exif' },
  'com.apple.quicktime.software': { key: 'Software', bucket: 'exif' },
  'com.apple.quicktime.author': { key: 'Artist', bucket: 'exif', attr: 'artist' },
  'com.apple.quicktime.artist': { key: 'Artist', bucket: 'exif', attr: 'artist' },
  'com.apple.quicktime.creationdate': { key: 'DateTime', bucket: 'exif' },
  'com.apple.quicktime.location.iso6709': { key: 'GPSLocation', bucket: 'gps' },
  'com.apple.quicktime.copyright': { key: 'Copyright', bucket: 'exif', attr: 'copyright' },
  'com.apple.quicktime.title': { key: 'Title', bucket: 'exif' },
  'com.apple.quicktime.comment': { key: 'Comment', bucket: 'exif' },
  'com.apple.quicktime.description': { key: 'Description', bucket: 'exif' },
  'com.apple.quicktime.displayname': { key: 'Title', bucket: 'exif' },
  'title': { key: 'Title', bucket: 'exif' },
  'artist': { key: 'Artist', bucket: 'exif', attr: 'artist' },
  'author': { key: 'Artist', bucket: 'exif', attr: 'artist' },
  'encoder': { key: 'Software', bucket: 'exif' },
  'software': { key: 'Software', bucket: 'exif' },
  'comment': { key: 'Comment', bucket: 'exif' },
  'description': { key: 'Description', bucket: 'exif' },
  'copyright': { key: 'Copyright', bucket: 'exif', attr: 'copyright' },
  'make': { key: 'Make', bucket: 'exif' },
  'model': { key: 'Model', bucket: 'exif' },
  'location': { key: 'GPSLocation', bucket: 'gps' },
  'location-eng': { key: 'GPSLocation', bucket: 'gps' },
};

// ---------------------------------------------------------------------------
// Low-level binary helpers
// ---------------------------------------------------------------------------
function readU16BE(bytes, off) {
  return ((bytes[off] << 8) | bytes[off + 1]) >>> 0;
}

function readU32BE(bytes, off) {
  return ((bytes[off] << 24) | (bytes[off + 1] << 16) | (bytes[off + 2] << 8) | bytes[off + 3]) >>> 0;
}

function readI32BE(bytes, off) {
  return ((bytes[off] << 24) | (bytes[off + 1] << 16) | (bytes[off + 2] << 8) | bytes[off + 3]) | 0;
}

function readU64BE(bytes, off) {
  const hi = readU32BE(bytes, off);
  const lo = readU32BE(bytes, off + 4);
  if (hi > 0x1fffff) return null; // exceeds Number.MAX_SAFE_INTEGER
  return hi * 4294967296 + lo;
}

function writeU16BE(n) {
  return new Uint8Array([(n >>> 8) & 0xff, n & 0xff]);
}

function writeU32BE(n) {
  return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
}

function concatBytes(...chunks) {
  const total = chunks.reduce((sum, c) => sum + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

function asciiAt(bytes, off, len) {
  return textDecoderLatin1.decode(bytes.subarray(off, off + len));
}

function formatUuid(bytes, off) {
  const hex = [];
  for (let i = 0; i < 16; i += 1) {
    hex.push(bytes[off + i].toString(16).padStart(2, '0'));
  }
  return `${hex.slice(0, 4).join('')}-${hex.slice(4, 6).join('')}-${hex.slice(6, 8).join('')}-${hex.slice(8, 10).join('')}-${hex.slice(10, 16).join('')}`;
}

function uuidStringToBytes(uuid) {
  const clean = uuid.replace(/-/g, '');
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i += 1) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16) || 0;
  }
  return out;
}

function formatQtTimestamp(sec) {
  if (!sec || sec <= 0) return null;
  const unixMs = (sec - QT_EPOCH_OFFSET_SEC) * 1000;
  if (!Number.isFinite(unixMs)) return null;
  try {
    const d = new Date(unixMs);
    if (Number.isNaN(d.getTime())) return null;
    return d.toISOString().replace('.000Z', 'Z');
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Format detection (ISO BMFF MP4 / MOV)
// ---------------------------------------------------------------------------
export function isMp4Bytes(bytes) {
  if (!bytes || bytes.length < 12) return false;
  if (bytes[4] !== 0x66 || bytes[5] !== 0x74 || bytes[6] !== 0x79 || bytes[7] !== 0x70) {
    return false; // not 'ftyp'
  }
  const major = asciiAt(bytes, 8, 4);
  if (HEIF_AVIF_BRANDS.has(major.toLowerCase())) return false;
  if (MP4_MOV_BRANDS.has(major)) return true;

  // Check compatible brands if ftyp box fits within bytes
  const boxSize = readU32BE(bytes, 0);
  const ftypEnd = boxSize >= 16 && boxSize <= bytes.length ? boxSize : bytes.length;
  for (let p = 16; p + 4 <= ftypEnd; p += 4) {
    const brand = asciiAt(bytes, p, 4);
    if (HEIF_AVIF_BRANDS.has(brand.toLowerCase())) return false;
    if (MP4_MOV_BRANDS.has(brand)) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Safe ISO BMFF box reader
// ---------------------------------------------------------------------------
function readBoxHeader(bytes, offset, end) {
  if (offset + 8 > end) {
    return { valid: false, error: 'Truncated ISO BMFF box header' };
  }
  const size32 = readU32BE(bytes, offset);
  const type = asciiAt(bytes, offset + 4, 4);
  let headerSize = 8;
  let size = size32;

  if (size32 === 1) {
    if (offset + 16 > end) {
      return { valid: false, error: 'Truncated 64-bit ISO BMFF box header' };
    }
    const size64 = readU64BE(bytes, offset + 8);
    if (size64 === null) {
      return { valid: false, error: 'ISO BMFF 64-bit box size exceeds safe integer range' };
    }
    headerSize = 16;
    size = size64;
  } else if (size32 === 0) {
    size = end - offset;
  }

  if (size < headerSize || offset + size > end) {
    return { valid: false, error: `Invalid ISO BMFF box size for '${type}'` };
  }

  return {
    valid: true,
    type,
    start: offset,
    headerSize,
    payloadStart: offset + headerSize,
    end: offset + size,
    size,
  };
}

// ---------------------------------------------------------------------------
// GPS helpers (ISO 6709 string + 3GPP loci box)
// ---------------------------------------------------------------------------
function recordGpsCoordinates(report, lat, lon, alt = null) {
  if (!Number.isFinite(lat) || !Number.isFinite(lon)) return false;
  if (Math.abs(lat) > 90 || Math.abs(lon) > 180) return false;

  report.categories.gps.detected = true;
  if (report.categories.gps.latitude === null) {
    report.categories.gps.latitude = Number(lat.toFixed(6));
  }
  if (report.categories.gps.longitude === null) {
    report.categories.gps.longitude = Number(lon.toFixed(6));
  }

  const pushUniqueField = (key, value) => {
    if (!report.categories.gps.fields.some((f) => f.key === key && f.value === value)) {
      report.categories.gps.fields.push({ key, value });
    }
  };

  pushUniqueField('GPSLatitude', `${Math.abs(lat).toFixed(5)}° ${lat >= 0 ? 'N' : 'S'}`);
  pushUniqueField('GPSLongitude', `${Math.abs(lon).toFixed(5)}° ${lon >= 0 ? 'E' : 'W'}`);
  if (alt !== null && Number.isFinite(alt)) {
    pushUniqueField('GPSAltitude', `${Number(alt).toFixed(1)} m`);
  }
  return true;
}

function parseIso6709(rawStr) {
  const s = String(rawStr || '').trim();
  const m = s.match(/^([+-]\d{2}(?:\.\d+)?)([+-]\d{3}(?:\.\d+)?)([+-]\d+(?:\.\d+)?)?\/?$/);
  if (!m) return null;
  const lat = Number(m[1]);
  const lon = Number(m[2]);
  const alt = m[3] !== undefined ? Number(m[3]) : null;
  if (!Number.isFinite(lat) || !Number.isFinite(lon)) return null;
  return { lat, lon, alt };
}

function parseLociBox(bytes, payloadStart, end, report) {
  // 3GPP TS 26.244 loci box:
  // 4B version/flags + 2B lang + null-terminated place_name + 1B role
  // + 4B signed 16.16 longitude + 4B signed 16.16 latitude + 4B signed 16.16 altitude
  let p = payloadStart + 6;
  if (p >= end) return false;
  while (p < end && bytes[p] !== 0) p += 1;
  p += 1; // skip null terminator of place name
  p += 1; // skip 1-byte role
  if (p + 12 > end) return false;
  const lon = readI32BE(bytes, p) / 65536;
  const lat = readI32BE(bytes, p + 4) / 65536;
  const alt = readI32BE(bytes, p + 8) / 65536;
  return recordGpsCoordinates(report, lat, lon, alt !== 0 ? alt : null);
}

// ---------------------------------------------------------------------------
// Metadata value decoding (QuickTime / iTunes / ISO BMFF)
// ---------------------------------------------------------------------------
function decodeIlstDataBox(bytes, payloadStart, end) {
  // data box payload: 4B type_indicator + 4B locale + value bytes
  if (payloadStart + 8 > end) return null;
  const typeIndicator = readU32BE(bytes, payloadStart);
  const valSlice = bytes.subarray(payloadStart + 8, end);
  if (valSlice.length === 0) return null;

  if (typeIndicator === 1 || typeIndicator === 0) {
    return textDecoderUtf8.decode(valSlice).replace(/\0+$/, '').trim();
  }
  if (typeIndicator === 2) {
    try {
      return new TextDecoder('utf-16be').decode(valSlice).replace(/\0+$/, '').trim();
    } catch {
      return textDecoderUtf8.decode(valSlice).replace(/\0+$/, '').trim();
    }
  }
  if (typeIndicator === 21 || typeIndicator === 22) {
    if (valSlice.length === 1) return String(valSlice[0]);
    if (valSlice.length === 2) return String(readU16BE(valSlice, 0));
    if (valSlice.length === 4) return String(readU32BE(valSlice, 0));
  }
  return textDecoderUtf8.decode(valSlice).replace(/\0+$/, '').trim();
}

function decodeQuickTimeText(bytes, payloadStart, end) {
  const len = end - payloadStart;
  if (len <= 0) return '';
  // QuickTime international text atom: [u16 textLen][u16 langCode][text...]
  if (len >= 4) {
    const strLen = readU16BE(bytes, payloadStart);
    if (strLen > 0 && strLen + 4 <= len) {
      return textDecoderUtf8.decode(bytes.subarray(payloadStart + 4, payloadStart + 4 + strLen)).trim();
    }
  }
  return textDecoderUtf8.decode(bytes.subarray(payloadStart, end)).replace(/\0+$/, '').trim();
}

function detectMetaChildrenStart(bytes, payloadStart, end) {
  if (payloadStart + 8 <= end) {
    const firstSize = readU32BE(bytes, payloadStart);
    const firstType = asciiAt(bytes, payloadStart + 4, 4);
    if (META_CHILD_HINTS.has(firstType) && firstSize >= 8 && payloadStart + firstSize <= end) {
      return payloadStart; // QuickTime meta without 4-byte version/flags
    }
  }
  return Math.min(end, payloadStart + 4); // ISO BMFF FullBox meta (4-byte version/flags)
}

function recordTagField(report, keySpec, rawValue, rawKey, helpers, byteLen) {
  const val = helpers.sanitizeValue(rawValue);
  if (!val) return false;

  if (keySpec && keySpec.bucket === 'gps') {
    const coords = parseIso6709(val);
    if (coords && recordGpsCoordinates(report, coords.lat, coords.lon, coords.alt)) {
      return true;
    }
    report.categories.gps.detected = true;
    report.categories.gps.fields.push({ key: 'GPSLocation', value: val });
    return true;
  }

  const label = keySpec ? keySpec.key : rawKey;
  if (keySpec && keySpec.attr === 'artist' && !report.attribution.artist) {
    report.attribution.artist = val;
    report.attribution.detected = true;
  } else if (keySpec && keySpec.attr === 'copyright' && !report.attribution.copyright) {
    report.attribution.copyright = val;
    report.attribution.detected = true;
  }

  const aiSrc = helpers.classifyAiText(label, val);
  if (aiSrc) {
    report.categories.ai.push({ key: `MP4:${label}`, value: val, source: aiSrc });
  }

  if (keySpec && keySpec.bucket === 'exif') {
    report.categories.exif.push({ key: label, value: val, group: 'MP4/QuickTime' });
  } else {
    report.categories.other.push({ key: label, value: val, bytes: byteLen });
  }
  return true;
}

function parseMetaBox(bytes, box, report, helpers) {
  let foundFields = 0;
  const childStart = detectMetaChildrenStart(bytes, box.payloadStart, box.end);
  const keysMap = new Map();
  let ilstBox = null;

  let pos = childStart;
  while (pos + 8 <= box.end) {
    const child = readBoxHeader(bytes, pos, box.end);
    if (!child.valid) break;
    if (child.type === 'keys') {
      // keys FullBox: 4B version/flags + 4B entry_count + entries([4B size][4B ns][keyBytes])
      if (child.payloadStart + 8 <= child.end) {
        const entryCount = readU32BE(bytes, child.payloadStart + 4);
        let kp = child.payloadStart + 8;
        for (let idx = 1; idx <= entryCount && kp + 8 <= child.end; idx += 1) {
          const kSize = readU32BE(bytes, kp);
          if (kSize < 8 || kp + kSize > child.end) break;
          const keyName = textDecoderUtf8.decode(bytes.subarray(kp + 8, kp + kSize)).replace(/\0+$/, '').trim();
          keysMap.set(idx, keyName);
          kp += kSize;
        }
      }
    } else if (child.type === 'ilst') {
      ilstBox = child;
    } else if (child.type === 'xml ') {
      const xml = textDecoderUtf8.decode(bytes.subarray(child.payloadStart + 4, child.end));
      if (xml.trim()) {
        helpers.parseXmpXml(xml, report, child.size);
        foundFields += 1;
      }
    } else if (child.type === 'uuid') {
      foundFields += inspectUuidBox(bytes, child, report, helpers, true);
    }
    pos = child.end;
  }

  if (ilstBox) {
    let ip = ilstBox.payloadStart;
    while (ip + 8 <= ilstBox.end) {
      const item = readBoxHeader(bytes, ip, ilstBox.end);
      if (!item.valid) break;

      const idxCandidate = readU32BE(bytes, item.start + 4);
      const mdtaKey = keysMap.get(idxCandidate);

      if (item.type === '----') {
        // Freeform iTunes atom: mean + name + data
        let mean = '';
        let name = '';
        let dataVal = '';
        let sp = item.payloadStart;
        while (sp + 8 <= item.end) {
          const sub = readBoxHeader(bytes, sp, item.end);
          if (!sub.valid) break;
          if (sub.type === 'mean' && sub.payloadStart + 4 <= sub.end) {
            mean = textDecoderUtf8.decode(bytes.subarray(sub.payloadStart + 4, sub.end)).trim();
          } else if (sub.type === 'name' && sub.payloadStart + 4 <= sub.end) {
            name = textDecoderUtf8.decode(bytes.subarray(sub.payloadStart + 4, sub.end)).trim();
          } else if (sub.type === 'data') {
            dataVal = decodeIlstDataBox(bytes, sub.payloadStart, sub.end) || dataVal;
          }
          sp = sub.end;
        }
        if (dataVal) {
          const fullKey = [mean, name].filter(Boolean).join(':') || 'iTunes:Freeform';
          const spec = MDTA_KEY_LABELS[name.toLowerCase()] || null;
          if (recordTagField(report, spec, dataVal, fullKey, helpers, item.size)) foundFields += 1;
        }
      } else {
        // Extract all `data` sub-boxes inside this ilst item
        let sp = item.payloadStart;
        let sawData = false;
        while (sp + 8 <= item.end) {
          const sub = readBoxHeader(bytes, sp, item.end);
          if (!sub.valid) break;
          if (sub.type === 'data') {
            sawData = true;
            const val = decodeIlstDataBox(bytes, sub.payloadStart, sub.end);
            if (val) {
              if (mdtaKey) {
                const spec = MDTA_KEY_LABELS[mdtaKey.toLowerCase()] || null;
                const displayKey = spec ? spec.key : `QuickTime:${mdtaKey}`;
                if (recordTagField(report, spec, val, displayKey, helpers, item.size)) foundFields += 1;
              } else {
                const spec = ILST_TAG_LABELS[item.type] || null;
                const displayKey = spec ? spec.key : `MP4:${item.type}`;
                if (recordTagField(report, spec, val, displayKey, helpers, item.size)) foundFields += 1;
              }
            }
          }
          sp = sub.end;
        }
        if (!sawData && mdtaKey) {
          const fallbackVal = decodeQuickTimeText(bytes, item.payloadStart, item.end);
          if (fallbackVal) {
            const spec = MDTA_KEY_LABELS[mdtaKey.toLowerCase()] || null;
            if (recordTagField(report, spec, fallbackVal, `QuickTime:${mdtaKey}`, helpers, item.size)) foundFields += 1;
          }
        }
      }

      ip = item.end;
    }
  }

  return foundFields;
}

function parseUdtaBox(bytes, box, report, helpers) {
  let foundFields = 0;
  let pos = box.payloadStart;
  while (pos + 8 <= box.end) {
    const child = readBoxHeader(bytes, pos, box.end);
    if (!child.valid) break;
    if (child.type === 'meta') {
      foundFields += parseMetaBox(bytes, child, report, helpers);
    } else if (child.type === 'loci') {
      if (parseLociBox(bytes, child.payloadStart, child.end, report)) foundFields += 1;
    } else if (child.type === 'XMP_') {
      const xml = textDecoderUtf8.decode(bytes.subarray(child.payloadStart, child.end));
      if (xml.trim()) {
        helpers.parseXmpXml(xml, report, child.size);
        foundFields += 1;
      }
    } else if (child.type === 'uuid') {
      foundFields += inspectUuidBox(bytes, child, report, helpers, true);
    } else if (child.type === '\u00a9xyz' || ILST_TAG_LABELS[child.type]) {
      // Could be QuickTime international text OR contain a nested `data` box
      let val = '';
      if (child.payloadStart + 8 <= child.end && asciiAt(bytes, child.payloadStart + 4, 4) === 'data') {
        const sub = readBoxHeader(bytes, child.payloadStart, child.end);
        if (sub.valid) val = decodeIlstDataBox(bytes, sub.payloadStart, sub.end) || '';
      }
      if (!val) val = decodeQuickTimeText(bytes, child.payloadStart, child.end);
      const spec = ILST_TAG_LABELS[child.type];
      if (val && recordTagField(report, spec, val, `MP4:${child.type}`, helpers, child.size)) {
        foundFields += 1;
      }
    } else if (child.type !== 'free' && child.type !== 'skip') {
      const preview = helpers.sanitizeValue(decodeQuickTimeText(bytes, child.payloadStart, child.end), 120);
      const val = preview && /[A-Za-z0-9]{2,}/.test(preview)
        ? preview
        : `User data atom (${child.size} bytes)`;
      report.categories.other.push({ key: `udta:${child.type}`, value: val, bytes: child.size });
      foundFields += 1;
    }
    pos = child.end;
  }
  return foundFields;
}

/**
 * Inspect a `uuid` box.
 * Returns { count, shouldScrub, uuid, label } when insideParentScrub is false,
 * or just count when already inside a scrubbed `udta`/`meta` parent.
 */
function classifyUuidBox(bytes, box) {
  if (box.end - box.payloadStart < 16) {
    return { kind: 'malformed', uuid: 'invalid', payload: bytes.subarray(box.payloadStart, box.end) };
  }
  const uuid = formatUuid(bytes, box.payloadStart);
  const payload = bytes.subarray(box.payloadStart + 16, box.end);
  if (uuid === MP4_C2PA_UUID) {
    return { kind: 'c2pa', uuid, payload };
  }
  if (uuid === MP4_XMP_UUID) {
    return { kind: 'xmp', uuid, payload };
  }
  const ascii = textDecoderLatin1.decode(payload.subarray(0, Math.min(payload.length, 4096)));
  if (/<\?xpacket|<x:xmpmeta/i.test(ascii)) {
    return { kind: 'xmp', uuid, payload };
  }
  if (/jumb/i.test(ascii) && /c2pa|c2cl|c2ma/i.test(ascii)) {
    return { kind: 'c2pa', uuid, payload };
  }
  return { kind: 'unknown', uuid, payload };
}

function inspectUuidBox(bytes, box, report, helpers, insideParentScrub) {
  const info = classifyUuidBox(bytes, box);
  if (info.kind === 'c2pa') {
    const summary = helpers.parseC2paBox(info.payload, 'MP4/uuid (C2PA JUMBF)', report);
    report.categories.c2pa.push({
      key: 'MP4 C2PA uuid (JUMBF)',
      value: summary,
      boxType: 'MP4/uuid (C2PA JUMBF)',
      bytes: box.size,
    });
    return 1;
  }
  if (info.kind === 'xmp') {
    helpers.parseXmpXml(textDecoderUtf8.decode(info.payload), report, box.size);
    return 1;
  }
  if (insideParentScrub) {
    report.categories.other.push({
      key: `MP4 uuid (${info.uuid.slice(0, 8)})`,
      value: `Embedded UUID metadata box (${box.size} bytes)`,
      bytes: box.size,
    });
    return 1;
  }
  return 0;
}

function inspectStsdForEncryption(bytes, stsdBox, warnings) {
  // stsd FullBox: 4B version/flags + 4B entry_count + SampleEntry boxes
  if (stsdBox.payloadStart + 8 > stsdBox.end) return;
  const entryCount = readU32BE(bytes, stsdBox.payloadStart + 4);
  let pos = stsdBox.payloadStart + 8;
  for (let i = 0; i < Math.min(entryCount, 32) && pos + 8 <= stsdBox.end; i += 1) {
    const entry = readBoxHeader(bytes, pos, stsdBox.end);
    if (!entry.valid) break;
    if (ENCRYPTED_SAMPLE_ENTRIES.has(entry.type)) {
      const msg = `Encrypted/DRM sample entry (${entry.type}) detected — protected streams cannot be inspected or scrubbed in-place`;
      if (!warnings.includes(msg)) warnings.push(msg);
    } else {
      // Check nested sinf inside visual/audio sample entries (skip fixed header: 78B for video or 28B for audio)
      const rawEntry = textDecoderLatin1.decode(bytes.subarray(entry.payloadStart, entry.end));
      if (rawEntry.includes('sinf') && rawEntry.includes('schm')) {
        const msg = `Protection scheme (sinf) detected inside '${entry.type}' — encrypted tracks cannot be scrubbed in-place`;
        if (!warnings.includes(msg)) warnings.push(msg);
      }
    }
    pos = entry.end;
  }
}

function inspectHeaderTimestampBox(bytes, box, label, report, tsScrubSpans) {
  const payloadLen = box.end - box.payloadStart;
  if (payloadLen < 12) return;
  const version = bytes[box.payloadStart];
  let creation = 0;
  let modification = 0;
  let tsStart = box.payloadStart + 4;
  let tsEnd = tsStart + 8;

  if (version === 0) {
    if (payloadLen < 12) return;
    creation = readU32BE(bytes, tsStart);
    modification = readU32BE(bytes, tsStart + 4);
    tsEnd = tsStart + 8;
  } else if (version === 1) {
    if (payloadLen < 20) return;
    creation = readU64BE(bytes, tsStart) || 0;
    modification = readU64BE(bytes, tsStart + 8) || 0;
    tsEnd = tsStart + 16;
  } else {
    return;
  }

  if (creation > 0 || modification > 0) {
    const primaryTs = creation > 0 ? creation : modification;
    const formatted = formatQtTimestamp(primaryTs) || `QuickTime epoch +${primaryTs}s`;
    const key = `${label} CreationDateTime`;
    if (!report.categories.exif.some((f) => f.key === key && f.value === formatted)) {
      report.categories.exif.push({ key, value: formatted, group: 'MP4/Header' });
    }
    tsScrubSpans.push({
      start: tsStart,
      end: tsEnd,
      type: box.type,
      label: `${box.type} creation/modification timestamps`,
    });
  }
}

// ---------------------------------------------------------------------------
// Main MP4 / MOV Inspect & Lossless In-Place Scrubber
// ---------------------------------------------------------------------------
export function processMp4(bytes, fileName, doStrip, options, helpers) {
  const report = helpers.createEmptyReport('mp4', fileName, bytes.length);

  if (bytes.length < 16) {
    return {
      ok: false,
      fileName,
      error: 'Corrupted or truncated MP4/MOV video container — your file was neither modified nor uploaded.',
    };
  }

  let sawFtyp = false;
  let sawMoov = false;
  let sawMdat = false;
  let totalMdatBytes = 0;
  const scrubBoxes = [];
  const tsScrubSpans = [];
  const warnings = [];

  const handleMetadataContainer = (box, pathLabel) => {
    const beforeTotal =
      report.categories.exif.length +
      report.categories.gps.fields.length +
      report.categories.ai.length +
      report.categories.c2pa.length +
      report.categories.xmp.length +
      report.categories.other.length;

    if (box.type === 'udta') {
      parseUdtaBox(bytes, box, report, helpers);
    } else if (box.type === 'meta') {
      parseMetaBox(bytes, box, report, helpers);
    }

    const afterTotal =
      report.categories.exif.length +
      report.categories.gps.fields.length +
      report.categories.ai.length +
      report.categories.c2pa.length +
      report.categories.xmp.length +
      report.categories.other.length;

    if (afterTotal === beforeTotal) {
      report.categories.other.push({
        key: `${pathLabel}/${box.type}`,
        value: `Container metadata atom (${box.size} bytes)`,
        bytes: box.size,
      });
    }

    scrubBoxes.push({
      start: box.start,
      headerSize: box.headerSize,
      end: box.end,
      type: box.type,
      label: `${pathLabel}/${box.type} metadata box`,
    });
  };

  const handleUuidOrJumb = (box, pathLabel) => {
    if (box.type === 'jumb') {
      const payload = bytes.subarray(box.payloadStart, box.end);
      const ascii = textDecoderLatin1.decode(payload);
      if (/c2pa|c2cl|c2ma/i.test(ascii)) {
        const summary = helpers.parseC2paBox(payload, 'MP4/jumb (C2PA JUMBF)', report);
        report.categories.c2pa.push({
          key: 'MP4 C2PA jumb (JUMBF)',
          value: summary,
          boxType: 'MP4/jumb (C2PA JUMBF)',
          bytes: box.size,
        });
      } else {
        report.categories.other.push({
          key: `${pathLabel}/jumb`,
          value: `JUMBF box (${box.size} bytes)`,
          bytes: box.size,
        });
      }
      scrubBoxes.push({
        start: box.start,
        headerSize: box.headerSize,
        end: box.end,
        type: 'jumb',
        label: 'MP4 JUMBF / C2PA box',
      });
      return;
    }

    const info = classifyUuidBox(bytes, box);
    if (info.kind === 'c2pa' || info.kind === 'xmp') {
      inspectUuidBox(bytes, box, report, helpers, false);
      scrubBoxes.push({
        start: box.start,
        headerSize: box.headerSize,
        end: box.end,
        type: 'uuid',
        label: info.kind === 'c2pa' ? 'MP4 C2PA JUMBF uuid box' : 'MP4 XMP uuid box',
      });
    } else {
      const msg = `Unrecognized uuid box (${info.uuid}) in ${pathLabel} preserved to protect container integrity`;
      if (!warnings.includes(msg)) warnings.push(msg);
    }
  };

  const walkContainer = (start, end, depth, pathLabel) => {
    if (depth > 8) return true;
    let pos = start;
    while (pos < end) {
      const box = readBoxHeader(bytes, pos, end);
      if (!box.valid) return false;

      if (depth === 0) {
        if (box.type === 'ftyp') sawFtyp = true;
        else if (box.type === 'moov') sawMoov = true;
        else if (box.type === 'mdat') {
          sawMdat = true;
          totalMdatBytes += box.end - box.payloadStart;
        }
      }

      if (box.type === 'udta' || box.type === 'meta') {
        handleMetadataContainer(box, pathLabel);
      } else if (box.type === 'uuid' || box.type === 'jumb') {
        handleUuidOrJumb(box, pathLabel);
      } else if (box.type === 'pssh' || box.type === 'sinf') {
        const msg = `DRM/protection box (${box.type}) detected — encrypted content cannot be scrubbed in-place`;
        if (!warnings.includes(msg)) warnings.push(msg);
      } else if (box.type === 'mvhd') {
        inspectHeaderTimestampBox(bytes, box, 'MovieHeader', report, tsScrubSpans);
      } else if (box.type === 'tkhd') {
        inspectHeaderTimestampBox(bytes, box, 'TrackHeader', report, tsScrubSpans);
      } else if (box.type === 'mdhd') {
        inspectHeaderTimestampBox(bytes, box, 'MediaHeader', report, tsScrubSpans);
      } else if (box.type === 'stsd') {
        inspectStsdForEncryption(bytes, box, warnings);
      } else if (box.type === 'moov' || box.type === 'trak' || box.type === 'mdia' || box.type === 'minf' || box.type === 'stbl') {
        const okChild = walkContainer(box.payloadStart, box.end, depth + 1, `${pathLabel}/${box.type}`);
        if (!okChild) return false;
      }

      pos = box.end;
    }
    return true;
  };

  const treeValid = walkContainer(0, bytes.length, 0, 'root');
  if (!treeValid || !sawFtyp || !sawMoov || !sawMdat) {
    return {
      ok: false,
      fileName,
      error: 'Corrupted or truncated MP4/MOV video container (missing required ftyp/moov/mdat boxes) — your file was neither modified nor uploaded.',
    };
  }

  report.preserved.push({
    label: 'MP4/MOV media bitstream (mdat) & stco/co64 offsets',
    bytes: totalMdatBytes,
  });

  helpers.finalizeReport(report);
  if (!doStrip) {
    if (warnings.length > 0) {
      report.mp4Warnings = { partialScrub: true, reasons: warnings };
    }
    return report;
  }

  // Lossless equal-length in-place scrub: ZERO offset shifts, ZERO re-encoding
  const cleanBytes = new Uint8Array(bytes);
  const removedSegments = [];

  for (const b of scrubBoxes) {
    // Rewrite 4CC type -> 'free', preserving 4-byte (or 16-byte extended) size intact
    cleanBytes[b.start + 4] = 0x66; // 'f'
    cleanBytes[b.start + 5] = 0x72; // 'r'
    cleanBytes[b.start + 6] = 0x65; // 'e'
    cleanBytes[b.start + 7] = 0x65; // 'e'
    cleanBytes.fill(0, b.start + b.headerSize, b.end);
    removedSegments.push({
      type: `MP4/${b.type}`,
      label: b.label,
      bytes: b.end - b.start,
    });
  }

  for (const ts of tsScrubSpans) {
    cleanBytes.fill(0, ts.start, ts.end);
    removedSegments.push({
      type: `MP4/${ts.type}`,
      label: ts.label,
      bytes: ts.end - ts.start,
    });
  }

  const after = processMp4(cleanBytes, fileName, false, options, helpers);
  const partialScrub = warnings.length > 0;

  return {
    ok: true,
    format: 'mp4',
    fileName: fileName || 'video.mp4',
    cleanFileName: helpers.makeCleanFileName(fileName, 'mp4'),
    cleanBytes,
    originalBytes: bytes.length,
    cleanedBytes: cleanBytes.length,
    removedBytes: removedSegments.reduce((sum, r) => sum + r.bytes, 0),
    orientationPreserved: false,
    orientationValue: null,
    copyrightPreserved: false,
    partialScrub,
    warnings,
    removedSegments,
    preservedSegments: [
      {
        type: 'MP4/mdat',
        label: 'Video/audio bitstream (mdat) & stco/co64 offsets (in-place)',
        bytes: totalMdatBytes,
      },
    ],
    before: report,
    after,
    lossless: true,
  };
}

// ---------------------------------------------------------------------------
// Cryptographic Lossless Proof Extractor (all top-level mdat payloads)
// ---------------------------------------------------------------------------
export function extractMp4MdatBytes(bytes) {
  if (!bytes || bytes.length < 16 || !isMp4Bytes(bytes)) return null;
  const parts = [];
  let pos = 0;
  while (pos < bytes.length) {
    const box = readBoxHeader(bytes, pos, bytes.length);
    if (!box.valid) return null;
    if (box.type === 'mdat') {
      parts.push(bytes.subarray(box.payloadStart, box.end));
    }
    pos = box.end;
  }
  if (parts.length === 0) return null;
  if (parts.length === 1) return parts[0];
  return concatBytes(...parts);
}

// ---------------------------------------------------------------------------
// Built-in Valid Binary Sample MP4 Generator (ffprobe/ffmpeg playable, 0 deps)
// ---------------------------------------------------------------------------
function makeIsoBox(type, payload) {
  const typeBytes = typeof type === 'string' ? textEncoder.encode(type) : type;
  return concatBytes(writeU32BE(8 + payload.length), typeBytes, payload);
}

function makeIlstTextAtom(fourccLatin1, text) {
  const fourcc = new Uint8Array(4);
  for (let i = 0; i < 4; i += 1) fourcc[i] = fourccLatin1.charCodeAt(i) & 0xff;
  const textBytes = textEncoder.encode(text);
  const dataPayload = concatBytes(writeU32BE(1), writeU32BE(0), textBytes);
  const dataBox = makeIsoBox('data', dataPayload);
  return makeIsoBox(fourcc, dataBox);
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

// Valid 16x16 H.264 Baseline avcC + 1-frame IDR NAL unit (verified 0-error in ffmpeg/ffprobe)
const SAMPLE_AVCC_PAYLOAD = hexToBytes(
  '0142c00affe100156742c00ada7b011000000300100000030140f1226a01000468ce09c8'
);
const SAMPLE_H264_IDR_FRAME = hexToBytes('0000000e6588843a118a00021831c00c7070');

export function createSampleMp4WithMetadata() {
  // 2026-11-29T14:22:05Z in QuickTime epoch (seconds since 1904-01-01)
  const qtTs = Math.floor(Date.UTC(2026, 10, 29, 14, 22, 5) / 1000) + QT_EPOCH_OFFSET_SEC;

  const ftyp = makeIsoBox(
    'ftyp',
    concatBytes(
      textEncoder.encode('isom'),
      writeU32BE(512),
      textEncoder.encode('isomiso2avc1mp41')
    )
  );

  // mvhd (version 0, 100 bytes payload)
  const mvhdPayload = new Uint8Array(100);
  const mvhdView = new DataView(mvhdPayload.buffer);
  mvhdView.setUint32(4, qtTs, false);   // creation_time
  mvhdView.setUint32(8, qtTs, false);   // modification_time
  mvhdView.setUint32(12, 1000, false);  // timescale
  mvhdView.setUint32(16, 100, false);   // duration (0.1s)
  mvhdView.setUint32(20, 0x00010000, false); // rate 1.0
  mvhdView.setUint16(24, 0x0100, false);     // volume 1.0
  mvhdView.setUint32(36, 0x00010000, false); // identity matrix
  mvhdView.setUint32(52, 0x00010000, false);
  mvhdView.setUint32(68, 0x40000000, false);
  mvhdView.setUint32(96, 2, false);          // next_track_ID
  const mvhd = makeIsoBox('mvhd', mvhdPayload);

  // tkhd (version 0, 84 bytes payload)
  const tkhdPayload = new Uint8Array(84);
  const tkhdView = new DataView(tkhdPayload.buffer);
  tkhdView.setUint32(0, 0x00000003, false);  // flags: track_enabled | track_in_movie
  tkhdView.setUint32(4, qtTs, false);        // creation_time
  tkhdView.setUint32(8, qtTs, false);        // modification_time
  tkhdView.setUint32(12, 1, false);          // track_ID
  tkhdView.setUint32(20, 100, false);        // duration
  tkhdView.setUint32(40, 0x00010000, false); // identity matrix
  tkhdView.setUint32(56, 0x00010000, false);
  tkhdView.setUint32(72, 0x40000000, false);
  tkhdView.setUint32(76, 16 << 16, false);   // width 16.0
  tkhdView.setUint32(80, 16 << 16, false);   // height 16.0
  const tkhd = makeIsoBox('tkhd', tkhdPayload);

  // mdhd (version 0, 24 bytes payload)
  const mdhdPayload = new Uint8Array(24);
  const mdhdView = new DataView(mdhdPayload.buffer);
  mdhdView.setUint32(4, qtTs, false);
  mdhdView.setUint32(8, qtTs, false);
  mdhdView.setUint32(12, 1000, false);
  mdhdView.setUint32(16, 100, false);
  mdhdView.setUint16(20, 0x55c4, false); // language 'und'
  const mdhd = makeIsoBox('mdhd', mdhdPayload);

  // hdlr (vide)
  const hdlrVide = makeIsoBox(
    'hdlr',
    concatBytes(
      new Uint8Array(8),
      textEncoder.encode('vide'),
      new Uint8Array(12),
      textEncoder.encode('VideoHandler\0')
    )
  );

  // vmhd + dinf/dref
  const vmhd = makeIsoBox('vmhd', concatBytes(writeU32BE(1), new Uint8Array(8)));
  const urlBox = makeIsoBox('url ', writeU32BE(1));
  const dref = makeIsoBox('dref', concatBytes(writeU32BE(0), writeU32BE(1), urlBox));
  const dinf = makeIsoBox('dinf', dref);

  // stsd (avc1 + avcC)
  const avcC = makeIsoBox('avcC', SAMPLE_AVCC_PAYLOAD);
  const avc1Header = new Uint8Array(78);
  const avc1View = new DataView(avc1Header.buffer);
  avc1View.setUint16(6, 1, false);          // data_reference_index
  avc1View.setUint16(24, 16, false);        // width
  avc1View.setUint16(26, 16, false);        // height
  avc1View.setUint32(28, 0x00480000, false); // horizresolution 72 dpi
  avc1View.setUint32(32, 0x00480000, false); // vertresolution 72 dpi
  avc1View.setUint16(40, 1, false);         // frame_count
  avc1View.setUint16(74, 0x0018, false);    // depth 24
  avc1View.setInt16(76, -1, false);         // pre_defined
  const avc1 = makeIsoBox('avc1', concatBytes(avc1Header, avcC));
  const stsd = makeIsoBox('stsd', concatBytes(writeU32BE(0), writeU32BE(1), avc1));

  const stts = makeIsoBox('stts', concatBytes(writeU32BE(0), writeU32BE(1), writeU32BE(1), writeU32BE(100)));
  const stsc = makeIsoBox('stsc', concatBytes(writeU32BE(0), writeU32BE(1), writeU32BE(1), writeU32BE(1), writeU32BE(1)));
  const stsz = makeIsoBox('stsz', concatBytes(writeU32BE(0), writeU32BE(0), writeU32BE(1), writeU32BE(SAMPLE_H264_IDR_FRAME.length)));

  // udta: meta (hdlr + ilst with Apple camera/author/encoder tags) + ©xyz GPS
  const hdlrMdir = makeIsoBox(
    'hdlr',
    concatBytes(new Uint8Array(8), textEncoder.encode('mdir'), textEncoder.encode('appl'), new Uint8Array(9))
  );
  const ilst = makeIsoBox(
    'ilst',
    concatBytes(
      makeIlstTextAtom('\u00a9nam', 'MetaOut Sample Street Clip'),
      makeIlstTextAtom('\u00a9ART', 'Alex Morgan'),
      makeIlstTextAtom('\u00a9mak', 'Apple'),
      makeIlstTextAtom('\u00a9mod', 'iPhone 16 Pro'),
      makeIlstTextAtom('\u00a9too', 'Apple iOS 18.2 / Lavf61.7.100'),
      makeIlstTextAtom('\u00a9cmt', 'Recorded near Ferry Building, San Francisco'),
      makeIlstTextAtom('\u00a9day', '2026-11-29T14:22:05Z')
    )
  );
  const metaBox = makeIsoBox('meta', concatBytes(writeU32BE(0), hdlrMdir, ilst));

  const gpsStr = textEncoder.encode('+37.7749-122.4194+012.500/');
  const xyzFourcc = new Uint8Array([0xa9, 0x78, 0x79, 0x7a]); // ©xyz
  const xyzBox = makeIsoBox(xyzFourcc, concatBytes(writeU16BE(gpsStr.length), writeU16BE(0x15c7), gpsStr));
  const udta = makeIsoBox('udta', concatBytes(metaBox, xyzBox));

  // Compute exact stco offset pointing directly to mdat payload
  const buildMoovWithOffset = (mdatPayloadOffset) => {
    const stco = makeIsoBox('stco', concatBytes(writeU32BE(0), writeU32BE(1), writeU32BE(mdatPayloadOffset)));
    const stbl = makeIsoBox('stbl', concatBytes(stsd, stts, stsc, stsz, stco));
    const minf = makeIsoBox('minf', concatBytes(vmhd, dinf, stbl));
    const mdia = makeIsoBox('mdia', concatBytes(mdhd, hdlrVide, minf));
    const trak = makeIsoBox('trak', concatBytes(tkhd, mdia));
    return makeIsoBox('moov', concatBytes(mvhd, trak, udta));
  };

  const probeMoov = buildMoovWithOffset(0);
  const exactMdatPayloadOffset = ftyp.length + probeMoov.length + 8;
  const moov = buildMoovWithOffset(exactMdatPayloadOffset);
  const mdat = makeIsoBox('mdat', SAMPLE_H264_IDR_FRAME);

  // Top-level C2PA JUMBF uuid box (d8fec3d6-1b0e-483c-9297-5828877ec481)
  const c2paBody = textEncoder.encode(
    'manifest\x00\x00\x00\x00\x00\x00\x00\x00jumbc2pa\x00claim_generator:OpenAI Media Service / Content Credentials ' +
    'urn:uuid:metaout-demo-video-c2pa-0001 c2pa.created c2pa.transcoded trainedAlgorithmicMedia'
  );
  const c2paUuid = makeIsoBox('uuid', concatBytes(uuidStringToBytes(MP4_C2PA_UUID), c2paBody));

  // Top-level Adobe XMP uuid box (be7acfcb-97a9-42e8-9c71-999491e3afac)
  const xmpXml =
    '<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>' +
    '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">' +
    '<rdf:Description xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:xmp="http://ns.adobe.com/xap/1.0/">' +
    '<dc:creator><rdf:Seq><rdf:li>Alex Morgan</rdf:li></rdf:Seq></dc:creator>' +
    '<xmp:CreatorTool>Adobe Premiere Pro 25.0</xmp:CreatorTool>' +
    '</rdf:Description></rdf:RDF></x:xmpmeta>' +
    '<?xpacket end="w"?>';
  const xmpUuid = makeIsoBox('uuid', concatBytes(uuidStringToBytes(MP4_XMP_UUID), textEncoder.encode(xmpXml)));

  return concatBytes(ftyp, moov, mdat, c2paUuid, xmpUuid);
}

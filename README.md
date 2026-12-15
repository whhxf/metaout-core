# metaout-core

Zero-dependency, lossless binary metadata inspector and stripper for **JPEG, PNG, WebP, PDF, and MP4/MOV** written in pure ES modules (works identically in Node.js 18+ and browsers).

Live browser demo (offline-capable, zero uploads): **[metaout.com](https://metaout.com/)**

---

## Why container-level stripping instead of `<canvas>` or server uploads

| Method | Uploads file? | Re-encodes pixels? | Keeps Display P3 / Adobe RGB ICC? | Keeps vertical JPEG upright? | Handles PDF & C2PA? |
|---|---|---|---|---|---|
| Server-side stripper | Yes | Depends | Usually | Usually | Varies |
| Browser `<canvas>` + `toBlob()` | No | **Yes** (JPEG generation loss, PNG bloat) | **No** (drops to sRGB) | Bakes pixels (lossy) | No |
| **metaout-core (binary parser)** | **No** | **No** (bit-identical SHA-256 proof) | **Yes** (default on) | **Yes** (minimal 1-tag TIFF APP1) | **Yes** |

Instead of decoding pixels, `metaout-core` walks container segments/chunks directly:

- **JPEG**: copies quantization tables, Huffman tables, and the compressed DCT scan stream from Start-of-Scan (`0xFF 0xDA`) through End-of-Image (`0xFF 0xD9`) verbatim. Drops `APP1` (EXIF/GPS/XMP), `APP11` (C2PA JUMBF), `APP13` (IPTC/Photoshop), and `COM`. Keeps `APP2 ICC_PROFILE` and `APP14 Adobe` by default.
  - **Portrait Orientation Preservation**: when `Orientation !== 1`, instead of leaving the original EXIF block or letting the photo flip 90° sideways, `stripFile()` splices a minimal big-endian TIFF `APP1` containing only tag `0x0112` (and optionally `Artist` / `Copyright` when `--keep-copyright` is passed).
- **PNG**: copies `IHDR`, `PLTE`, `IDAT`, `IEND`, and color chunks (`iCCP`, `sRGB`, `gAMA`, `cHRM`) untouched. Drops `tEXt`, `iTXt`, `zTXt`, `eXIf`, `tIME`, and `caBX` (C2PA).
- **WebP**: copies `VP8 `, `VP8L`, `ALPH`, `ANIM`, `ANMF`, and `ICCP` chunks untouched, clears the EXIF/XMP feature flags in `VP8X`, and drops `EXIF`, `XMP `, `C2PA`, and `JUMB` chunks.
- **MP4 / QuickTime MOV**: overwrites `udta`, `meta`, `©xyz` GPS, C2PA `uuid`, XMP `uuid`, and `jumb` boxes in-place with equal-length `free` boxes + zeroed payloads, and zeroes `mvhd`/`tkhd`/`mdhd` timestamps — so `stco`/`co64` chunk offsets never shift and `mdat` audio/video frames remain bit-identical. Flags DRM/encrypted streams (`encv`/`enca`/`sinf`/`pssh`) with `partialScrub: true`.

---

## ComfyUI, Stable Diffusion & C2PA stripping

AI image pipelines write generation parameters and provenance manifests into several places at once:

- **ComfyUI**: full node graph JSON in PNG `tEXt`/`iTXt` (`workflow` and `prompt` chunks) — `inspect` parses node counts, checkpoint `.safetensors`, sampler, steps, seed, and prompt excerpts; `strip` removes the chunks completely without touching `IDAT`.
- **Stable Diffusion / Automatic1111 / InvokeAI / NovelAI**: `parameters`, `sd-metadata`, and `Comment` chunks.
- **C2PA Content Credentials**: ISO/IEC 19566-5 JUMBF boxes in JPEG `APP11`, PNG `caBX`, and WebP `C2PA`/`JUMB`. During inspection, signer certificate CN/O fields honor X.509 DER string tag (`0x0C`/`0x13`/`0x16`) + length bounds so adjacent ASN.1 `SET` (`0x31`) / `SEQUENCE` (`0x30`) bytes never bleed into signer strings.

---

## Three real-world PDF traps (and honest partial-scrub warnings)

PDF files maintain a cross-reference table (`xref`) with exact byte offsets for every object. Deleting characters shifts offsets and corrupts strict readers. `metaout-core` scrubs PDFs **in-place** with equal-length ASCII spaces (`0x20`), keeping exact file size and `xref` offsets intact.

Three traps encountered against real macOS Quartz and LaTeX PDF exports:

1. **UTF-16BE + octal escape mojibake**: macOS Quartz encodes non-ASCII `/Info` values as `\376\377\000...`. `metaout-core` unescapes PDF octal sequences *before* checking the `0xFE 0xFF` BOM so Unicode metadata inspects cleanly.
2. **Custom `/Info` keys vs `/Outlines` bookmarks**: LaTeX writes `/PTEX.Fullbanner`; enterprise Office templates write `/Company`. A naive regex matching `/Title (...)` across the whole file breaks table-of-contents `/Outlines`. `metaout-core` resolves the trailer's indirect `/Info N G R` object and scrubs standard + custom keys inside `/Info` only.
3. **Embedded JPEG EXIF & compressed metadata streams**:
   - Raw `/DCTDecode` JPEGs embedded inside PDF streams often carry their own `APP1 Exif` blocks. `metaout-core` neutralizes them in-place by rewriting `0xFF 0xE1` to a neutral `0xFF 0xFE` comment of identical length filled with spaces.
   - **No fake "Clean" badge**: if a PDF uses `/Encrypt`, `/ObjStm` (compressed object streams), or a `/Filter`-compressed `/Metadata` XMP stream (e.g. `/FlateDecode`), in-place scrubbing cannot safely rewrite compressed streams. `metaout-core` sets `partialScrub: true` and lists the exact reasons in `warnings`.

---

## Cryptographic SHA-256 lossless proof

Every image strip can be verified independently with `computeLosslessProof(format, originalBytes, cleanBytes)`:

- **JPEG**: SHA-256 over the compressed scan stream (`SOS 0xFF 0xDA` .. `EOI 0xFF 0xD9`)
- **PNG**: SHA-256 over the concatenated `IDAT` chunk payloads
- **WebP**: SHA-256 over the image bitstream chunks (`VP8 `, `VP8L`, `ALPH`, `ANIM`, `ANMF`)
- **MP4 / MOV**: SHA-256 over the concatenated `mdat` media bitstream boxes

If a single pixel or compressed coefficient changed, the before/after digests would differ.

---

## CLI Usage

Requires Node.js 18+ (zero external dependencies).

```bash
# Inspect EXIF, GPS, ComfyUI workflow, C2PA signers, and PDF metadata
node bin/metaout.mjs inspect photo.jpg
node bin/metaout.mjs inspect comfyui-output.png --json

# Strip metadata losslessly and print SHA-256 bit-identical proof
node bin/metaout.mjs strip photo.jpg -o photo-clean.jpg
node bin/metaout.mjs strip comfyui-output.png
node bin/metaout.mjs strip portrait.jpg --keep-copyright
node bin/metaout.mjs strip proposal.pdf -o proposal-clean.pdf
```

Example output:

```text
Input:     /path/to/comfyui-output.png (1.42 MB)
Output:    /path/to/comfyui-output-clean.png (1.39 MB)
Format:    PNG | Stripped: 28.4 KB (6 segment(s))
Preserved: sRGB (Color Profile)

[Lossless SHA-256 Proof]
  Scope:   PNG pixel payload (IDAT chunks)
  Before:  9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
  After:   9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
  Status:  VERIFIED (bit-identical image payload)

[Post-Strip Re-Inspect]
  Remaining fields: 0 | Sensitive data: NONE
```

### CLI Options (`strip`)

- `-o, --output <path>` — write cleaned file to a specific path (default: `<stem>-clean.<ext>`)
- `--no-icc` — drop ICC / sRGB color profiles instead of preserving them
- `--strip-orientation` — drop JPEG EXIF `Orientation` tag as well (portrait photos with `Orientation != 1` may display sideways)
- `--keep-copyright` — preserve JPEG `Artist` and `Copyright` tags while stripping GPS, serials, and timestamps
- `--json` — output structured JSON including `losslessProof`

---

## Programmatic API (ESM)

```js
import fs from 'node:fs';
import { inspectFile, stripFile, computeLosslessProof } from './src/metadata-engine.js';

const input = new Uint8Array(fs.readFileSync('photo.jpg'));

const report = inspectFile(input, 'photo.jpg');
console.log(report.categories.gps, report.aiSummary, report.c2paDetails);

const res = stripFile(input, 'photo.jpg', {
  preserveColorProfile: true,
  keepOrientationOnly: 'auto',
  keepCopyrightOnly: false,
});

const proof = await computeLosslessProof(res.format, input, res.cleanBytes);
console.log(proof.verified, proof.beforeSha256 === proof.afterSha256);

fs.writeFileSync(res.cleanFileName, res.cleanBytes);
```

Batch packaging without re-compression is also exported via `./src/zip-store.js` (`buildStoredZip`, `dedupeFileNames`).

---

## Tests

```bash
node --test test/cli.test.mjs
```

---

## License

MIT © 2026 MetaOut

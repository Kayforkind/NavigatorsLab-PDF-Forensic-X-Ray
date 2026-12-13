# PDF Forensic X-Ray & Redaction Auditor (`T001`)

> **Live on NavigatorsLab:** [https://navigatorslab.com/PDF-Forensic-X-Ray](https://navigatorslab.com/PDF-Forensic-X-Ray) · **GitHub Pages:** [https://kayforkind.github.io/NavigatorsLab-PDF-Forensic-X-Ray/](https://kayforkind.github.io/NavigatorsLab-PDF-Forensic-X-Ray/) · **Catalog:** [navigatorslab.com/#catalog](https://navigatorslab.com/#catalog)

![PDF Forensic X-Ray & Redaction Auditor](./shot.png)

Air-gapped byte-level PDF forensics for fake black-rect redactions, multi-revision %%EOF leaks, CropBox clipping, hidden OCG layers, 3 Tr invisible OCR text & XMP egress (+7 merged) with SARIF 2.1.0.

---

# T001 · PDF Forensic X-Ray & Redaction Auditor (`v3.5.0`)

> **Wave 2 Elite #3** — Absorbs `+7` catalog tools: **T002** (Metadata Egress), **T003** (Hidden Layer Diff), **T007** (Crop Liar), **T008** (Text Ghost), **T014** (OCR Poison), **T016** (Redact Rewind), and **T017** (Incremental X-Ray).

A 100% standalone, zero-dependency, strict-CSP (`default-src 'none'`) byte-level PDF radiograph and revision redaction auditor. Runs completely in RAM in your browser or via Node 20+ CLI/MCP with **0 B network egress**.

## Capabilities & 7 Deterministic SARIF 2.1.0 Rules

| Rule ID | Severity | Absorbs | What It Detects |
| :--- | :--- | :--- | :--- |
| `PDF-XRAY-001` | `critical` | `T001/T008` | **Fake Black-Rect Redaction / Ghost Text** — dark filled rectangles (`0 0 0 rg` / `0 g` + `re` + `f`) drawn over live extractable `Tj`/`TJ` text (including `/FlateDecode` streams inflated natively via `DecompressionStream('deflate')`) and unapplied `/Subtype /Redact` annotations. |
| `PDF-XRAY-002` | `critical` | `T016/T017` | **Multi-Revision Incremental Append Leak** — multiple `%%EOF` trailers and `/Prev` XRef pointers that retain earlier unredacted revisions in prior byte offsets. |
| `PDF-XRAY-003` | `high` | `T007` | **`/CropBox` vs `/MediaBox` Clipping Leak** — detects when `/CropBox` hides margin regions of `/MediaBox` and flags cropped-out text spans still sitting in the PDF bytes. |
| `PDF-XRAY-004` | `high` | `T003` | **Hidden Optional Content Layers (`/OCG`)** — detects `/OCProperties`, `/Type /OCG`, `/OFF` arrays, and `/OC ... BDC` marked-content blocks. |
| `PDF-XRAY-005` | `high` | `T014` | **Invisible OCR Text Layer (`3 Tr`)** — detects text rendering mode `3 Tr` concealing OCR text or unreviewed hidden strings. |
| `PDF-XRAY-006` | `medium` | `T002` | **Metadata & XMP Egress (`/Info` + `x:xmpmeta`)** — extracts `/Author`, `/Creator`, `/Producer`, `/Title`, `/Keywords`, local filesystem paths (`C:\Users\...`, `/Users/...`), and embedded XMP blocks. |
| `PDF-XRAY-007` | `critical` | `T001` | **Revision Redaction Regression** — compares 2 `.pdf` revisions or `{ before, after }` `field=value` revisions to flag previously `[REDACTED]` fields reappearing or newly introduced PII (SSNs, emails, Luhn-verified payment cards). |

## Run Locally

```bash
npm test
npm start
# http://127.0.0.1:5100
```

Or run directly from the `500` CLI adapter (supports single `.pdf`, two `.pdf` diff, or `--sample`):

```bash
node scripts/run-tool-cli.mjs T001 --sample --sarif --no-fail
node scripts/run-tool-cli.mjs T001 ./disclosure.pdf --sarif > t001-pdf-xray.sarif.json
node scripts/run-tool-cli.mjs T001 ./rev3-baseline.pdf ./rev4-release.pdf --md
```

## Files

| File | Purpose |
| :--- | :--- |
| `index.html` | Strict-CSP Forensic Lightbox Radiography shell |
| `styles.css` | Deep Blueprint Slate + X-Ray Cyan / Crimson / Gold / Mint design system |
| `app.js` | Pure DOM + SVG diagram UI (zero `innerHTML`, zero inline styles) |
| `logic.js` | UMD v3.5.0 zero-dependency binary PDF engine, FlateDecode inflater, deterministic PDF builders, SARIF 2.1.0 & Markdown exporters |
| `sample.json` | Catalog revision comparison sample (`CASE-T001`) |
| `test.cjs` | Full test suite covering legacy contracts, real binary PDFs, FlateDecode inflation, 2-PDF diff, SARIF 2.1.0, and CSP compliance |
| `server.cjs` | Zero-dependency local HTTP server (`PORT 5100`) |


## License

MIT © NavigatorsLab

/*
 * @bespoke-standalone-v3
 * T001 PDF Forensic X-Ray & Redaction Auditor (v3.5.0)
 * Absorbs +7 catalog tools: T002 (Metadata Egress), T003 (Hidden Layer Diff),
 * T007 (Crop Liar), T008 (Text Ghost), T014 (OCR Poison),
 * T016 (Redact Rewind), T017 (Incremental X-Ray).
 *
 * 100% standalone, zero-dependency, strict-CSP dual-runtime (Browser UMD + Node 20+ CJS).
 * Supports raw binary .pdf byte inspection (including native DecompressionStream
 * FlateDecode stream inflation), two-PDF revision comparison, and legacy key=value
 * revision drift comparison.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.Tool = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const TOOL_META = {
    id: 'T001',
    slug: 'redaction-drift',
    title: 'PDF Forensic X-Ray & Redaction Auditor',
    version: '3.5.0',
    acceptedExtensions: ['.pdf', '.txt', '.json'],
    absorbs: ['T002', 'T003', 'T007', 'T008', 'T014', 'T016', 'T017'],
  };

  const LEGACY_SAMPLE = {
    before:
      'document=Atlas disclosure pack\nrevision=3\nclassification=external\nclient_name=[REDACTED]\nclient_email=[REDACTED]\naccount_number=AC-9931\nssn=[REDACTED]\nmatter_note=No privileged material',
    after:
      'document=Atlas disclosure pack\nrevision=4\nclassification=external\nclient_name=Ada Lovelace\nclient_email=[REDACTED]\naccount_number=AC-9931\nssn=123-45-6789\nmatter_note=No privileged material\nreview_note=Escalation contact: ada@example.com; card 4111 1111 1111 1111',
  };

  const RULE_CATALOG = {
    'PDF-XRAY-001': {
      id: 'PDF-XRAY-001',
      severity: 'critical',
      absorbed: 'T001/T008',
      name: 'Fake Black-Rect Redaction / Ghost Text',
      shortDescription: 'Extractable text operators (Tj/TJ) survive underneath a dark filled vector rectangle.',
      fixPatch:
        'Permanently purge text glyphs from the content stream or rasterize/flatten affected pages before release; never paint dark rectangles over live PDF text.',
    },
    'PDF-XRAY-002': {
      id: 'PDF-XRAY-002',
      severity: 'critical',
      absorbed: 'T016/T017',
      name: 'Multi-Revision Incremental Append Leak',
      shortDescription: 'Multiple %%EOF trailers or /Prev XRef pointers preserve prior unredacted PDF revisions.',
      fixPatch:
        'Rewrite and linearize the PDF into a single clean XRef table (single %%EOF, zero /Prev chains) so historical objects are purged from the byte stream.',
    },
    'PDF-XRAY-003': {
      id: 'PDF-XRAY-003',
      severity: 'high',
      absorbed: 'T007',
      name: '/CropBox vs /MediaBox Clipping Leak',
      shortDescription: '/CropBox hides margin areas of /MediaBox while underlying content remains recoverable in bytes.',
      fixPatch:
        'Remove out-of-bounds objects outside the visible page frame and normalize /MediaBox and /CropBox to identical coordinates before publishing.',
    },
    'PDF-XRAY-004': {
      id: 'PDF-XRAY-004',
      severity: 'high',
      absorbed: 'T003',
      name: 'Hidden Optional Content Layers (/OCG)',
      shortDescription: 'Optional Content Groups (/OCG / /OCProperties / /OFF) conceal toggleable layers in the PDF.',
      fixPatch:
        'Flatten visible layers only and strip /OCProperties, /OCGs, and /OC marked-content blocks so hidden annotations or drafts cannot be toggled back on.',
    },
    'PDF-XRAY-005': {
      id: 'PDF-XRAY-005',
      severity: 'high',
      absorbed: 'T014',
      name: 'Invisible OCR Text Layer (3 Tr)',
      shortDescription: 'Text rendering mode 3 Tr embeds invisible OCR or hidden text that can leak PII or inject prompt/search text.',
      fixPatch:
        'Audit or strip 3 Tr invisible text runs and re-run OCR only on the permanently redacted, flattened release copy.',
    },
    'PDF-XRAY-006': {
      id: 'PDF-XRAY-006',
      severity: 'medium',
      absorbed: 'T002',
      name: 'Metadata & XMP Egress (/Info + x:xmpmeta)',
      shortDescription: '/Info dictionary or XMP metadata exposes author identity, toolchain history, or local filesystem paths.',
      fixPatch:
        'Scrub /Info fields (/Author, /Creator, /Producer, /Title, /Keywords) and remove embedded x:xmpmeta streams prior to external distribution.',
    },
    'PDF-XRAY-007': {
      id: 'PDF-XRAY-007',
      severity: 'critical',
      absorbed: 'T001',
      name: 'Revision Redaction Regression',
      shortDescription: 'Previously redacted fields reappear in a later revision or new raw PII identifiers are introduced.',
      fixPatch:
        'Block release, restore redaction markers or permanently purge reintroduced PII, and re-verify the revision diff before distribution.',
    },
  };

  const MAX_TEXT_INPUT = 2 * 1024 * 1024;
  const MAX_PDF_BYTES = 40 * 1024 * 1024;
  const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };
  const REDACTION_MARKERS =
    /^(?:\[?redacted(?::[^\]]*)?\]?|<redacted>|withheld|removed|\*{3,}|_{3,}|-{3,}|#+)?$/i;
  const SENSITIVE_KEY =
    /(ssn|social.?security|tax|account|email|phone|client|customer|address|passport|card|salary|birth|dob|gps|location|matter|contact|name)/i;

  function fail(message) {
    throw new Error(message);
  }

  function nowMs() {
    if (typeof performance !== 'undefined' && typeof performance.now === 'function') {
      return performance.now();
    }
    return Date.now();
  }

  function text(value, max) {
    return String(value == null ? '' : value).slice(0, max || 160);
  }

  function isRedacted(value) {
    return REDACTION_MARKERS.test(String(value == null ? '' : value).trim());
  }

  function luhnValid(digits) {
    if (digits.length < 13 || digits.length > 19) return false;
    if (/^0+$/.test(digits)) return false;
    let sum = 0;
    let dbl = false;
    for (let i = digits.length - 1; i >= 0; i -= 1) {
      let n = digits.charCodeAt(i) - 48;
      if (n < 0 || n > 9) return false;
      if (dbl) {
        n *= 2;
        if (n > 9) n -= 9;
      }
      sum += n;
      dbl = !dbl;
    }
    return sum % 10 === 0;
  }

  function findPaymentCards(source) {
    const hits = [];
    const re = /(?:\b|\D)((?:\d[ -]?){13,19})(?:\b|\D)/g;
    let m;
    while ((m = re.exec(source)) !== null) {
      const raw = m[1].trim();
      const digits = raw.replace(/[^0-9]/g, '');
      if (digits.length >= 13 && digits.length <= 16 && luhnValid(digits)) {
        hits.push(raw);
      }
    }
    return hits;
  }

  function identifierTypes(value) {
    const source = String(value == null ? '' : value);
    const types = [];
    if (/\b\d{3}-\d{2}-\d{4}\b/.test(source)) types.push('SSN');
    if (/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/i.test(source)) types.push('email address');
    if (findPaymentCards(source).length > 0) types.push('payment card number');
    if (/\+\d[\d ().-]{8,}\d/.test(source) || /\(\d{3}\)\s*\d{3}-\d{4}/.test(source)) {
      types.push('phone number');
    }
    if (/-?\d{1,3}\.\d{3,}\s*,\s*-?\d{1,3}\.\d{3,}/.test(source)) types.push('GPS coordinates');
    return types;
  }

  function extractPiiTokens(source) {
    const tokens = [];
    const src = String(source || '');
    const ssnRe = /\b\d{3}-\d{2}-\d{4}\b/g;
    const emailRe = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi;
    let m;
    while ((m = ssnRe.exec(src)) !== null) tokens.push({ type: 'SSN', value: m[0] });
    while ((m = emailRe.exec(src)) !== null) tokens.push({ type: 'email address', value: m[0] });
    const cards = findPaymentCards(src);
    for (let i = 0; i < cards.length; i += 1) {
      tokens.push({ type: 'payment card number', value: cards[i] });
    }
    return tokens;
  }

  function maskSnippet(raw, maxLen) {
    const cleaned = String(raw || '').replace(/[\r\n\t]+/g, ' ').replace(/\s+/g, ' ').trim();
    const masked = cleaned
      .replace(/\b(\d{3})-(\d{2})-(\d{4})\b/g, '***-**-$3')
      .replace(/\b([A-Z0-9._%+-]{2})[A-Z0-9._%+-]*(@[A-Z0-9.-]+\.[A-Z]{2,})\b/gi, '$1***$2')
      .replace(/\b(\d{4})([ -]?\d{4}){2}([ -]?\d{4})\b/g, (full, first, _mid, last) => {
        const digits = full.replace(/[^0-9]/g, '');
        return luhnValid(digits) ? `${first}-****-****-${last.replace(/[^0-9]/g, '')}` : full;
      });
    return masked.slice(0, maxLen || 140);
  }

  /* ---------- Binary / Latin-1 Helpers ---------- */
  function latin1ToBytes(str) {
    const out = new Uint8Array(str.length);
    for (let i = 0; i < str.length; i += 1) {
      out[i] = str.charCodeAt(i) & 0xff;
    }
    return out;
  }

  function bytesToLatin1(bytes) {
    const chunkSize = 0x8000;
    const parts = [];
    for (let i = 0; i < bytes.length; i += chunkSize) {
      const slice = bytes.subarray(i, Math.min(i + chunkSize, bytes.length));
      parts.push(String.fromCharCode.apply(null, slice));
    }
    return parts.join('');
  }

  function toUint8Array(value) {
    if (value instanceof Uint8Array) return value;
    if (value instanceof ArrayBuffer) return new Uint8Array(value);
    if (ArrayBuffer.isView(value)) {
      return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    }
    if (typeof value === 'string') return latin1ToBytes(value);
    return null;
  }

  function isPdfBytes(bytes) {
    if (!bytes || bytes.length < 5) return false;
    const limit = Math.min(bytes.length - 5, 1024);
    for (let i = 0; i <= limit; i += 1) {
      if (
        bytes[i] === 0x25 && // %
        bytes[i + 1] === 0x50 && // P
        bytes[i + 2] === 0x44 && // D
        bytes[i + 3] === 0x46 && // F
        bytes[i + 4] === 0x2d // -
      ) {
        return true;
      }
    }
    return false;
  }

  function isPdfString(str) {
    if (typeof str !== 'string' || str.length < 5) return false;
    const head = str.slice(0, 1024);
    return head.indexOf('%PDF-') !== -1;
  }

  function countLineAtOffset(rawLatin1, offset) {
    let line = 1;
    const end = Math.min(Math.max(0, offset), rawLatin1.length);
    for (let i = 0; i < end; i += 1) {
      if (rawLatin1.charCodeAt(i) === 10) line += 1;
    }
    return line;
  }

  /* ---------- Deterministic Binary %PDF-1.7 Builder (Zero Dependencies) ---------- */
  function pdfStreamObj(dictExtras, payloadStr) {
    const len = payloadStr.length;
    const dict = dictExtras ? `${dictExtras} /Length ${len}` : `/Length ${len}`;
    return `<< ${dict} >>\nstream\n${payloadStr}\nendstream`;
  }

  function pad10(n) {
    return String(n).padStart(10, '0');
  }

  function assemblePdfDocument(revisions) {
    let out = '%PDF-1.7\n%\xE2\xE3\xCF\xD3\n';
    let maxObjId = 0;
    let prevXrefOffset = null;

    for (let r = 0; r < revisions.length; r += 1) {
      const rev = revisions[r];
      const offsets = new Map();
      const objs = rev.objects || [];

      for (let i = 0; i < objs.length; i += 1) {
        const obj = objs[i];
        if (obj.id > maxObjId) maxObjId = obj.id;
        offsets.set(obj.id, out.length);
        out += `${obj.id} 0 obj\n${obj.body}\nendobj\n`;
      }

      const xrefOffset = out.length;
      out += 'xref\n';

      if (r === 0) {
        out += `0 ${maxObjId + 1}\n`;
        out += '0000000000 65535 f \n';
        for (let id = 1; id <= maxObjId; id += 1) {
          const off = offsets.get(id);
          if (off != null) {
            out += `${pad10(off)} 00000 n \n`;
          } else {
            out += '0000000000 65535 f \n';
          }
        }
      } else {
        const sortedIds = [...offsets.keys()].sort((a, b) => a - b);
        let idx = 0;
        while (idx < sortedIds.length) {
          const startId = sortedIds[idx];
          let runLen = 1;
          while (idx + runLen < sortedIds.length && sortedIds[idx + runLen] === startId + runLen) {
            runLen += 1;
          }
          out += `${startId} ${runLen}\n`;
          for (let k = 0; k < runLen; k += 1) {
            out += `${pad10(offsets.get(startId + k))} 00000 n \n`;
          }
          idx += runLen;
        }
      }

      const trailerParts = [`/Size ${maxObjId + 1}`, `/Root ${rev.rootId || 1} 0 R`];
      if (rev.infoId) trailerParts.push(`/Info ${rev.infoId} 0 R`);
      if (prevXrefOffset != null) trailerParts.push(`/Prev ${prevXrefOffset}`);

      out += `trailer\n<< ${trailerParts.join(' ')} >>\n`;
      out += `startxref\n${xrefOffset}\n%%EOF\n`;
      prevXrefOffset = xrefOffset;
    }

    return latin1ToBytes(out);
  }

  function buildDemoDefectivePdfBytes() {
    const xmpXml = [
      '<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>',
      '<x:xmpmeta xmlns:x="adobe:ns:meta/">',
      '  <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">',
      '    <rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:xmp="http://ns.adobe.com/xap/1.0/">',
      '      <dc:creator><rdf:Seq><rdf:li>Elena Vance (Senior Counsel)</rdf:li></rdf:Seq></dc:creator>',
      '      <dc:title><rdf:Alt><rdf:li xml:lang="x-default">Atlas Acquisition Settlement - Internal Unredacted Draft</rdf:li></rdf:Alt></dc:title>',
      '      <xmp:CreatorTool>LegalSuite Pro 12.4 (/Users/elena.vance/Cases/Atlas/settlement_v1.indd)</xmp:CreatorTool>',
      '    </rdf:Description>',
      '  </rdf:RDF>',
      '</x:xmpmeta>',
      '<?xpacket end="w"?>',
    ].join('\n');

    // Revision 1 content stream:
    // - Cropped-out top margin note at y=766 (outside CropBox y<=738, inside MediaBox y<=792)
    // - Visible header text at y=700
    // - Extractable PII text at y=620 and y=588 covered by opaque black rectangles (0 0 0 rg ... re f)
    // - Invisible OCR text layer (3 Tr) at y=520
    // - Hidden Optional Content Group (/OC /OC2 BDC ... EMC) at y=468
    const rev1Stream = [
      'BT',
      '/F1 9 Tf',
      '1 0 0 1 72 766 Tm',
      '(ATTORNEY-CLIENT PRIVILEGED MARGIN NOTE: Escrow wire target AC-9931) Tj',
      'ET',
      'BT',
      '/F1 14 Tf',
      '1 0 0 1 72 700 Tm',
      '(Atlas Acquisition Settlement Disclosure - External Release) Tj',
      'ET',
      'BT',
      '/F1 11 Tf',
      '1 0 0 1 72 620 Tm',
      '(Client SSN: 123-45-6789  Settlement Card: 4111-1111-1111-1111) Tj',
      'ET',
      'q',
      '0 0 0 rg',
      '68 612 396 22 re',
      'f',
      'Q',
      'BT',
      '/F1 11 Tf',
      '1 0 0 1 72 588 Tm',
      '(Beneficiary Contact: Ada Lovelace <ada@atlas-legal.example>) Tj',
      'ET',
      'q',
      '0 g',
      '68 580 370 22 re',
      'f',
      'Q',
      'BT',
      '/F1 10 Tf',
      '3 Tr',
      '1 0 0 1 72 520 Tm',
      '(OCR-INVISIBLE-LAYER: Confidential floor USD 4,850,000 approved by CFO; ada@atlas-legal.example) Tj',
      '0 Tr',
      'ET',
      '/OC /OC2 BDC',
      'BT',
      '/F1 10 Tf',
      '1 0 0 1 72 468 Tm',
      '(HIDDEN-OCG-LAYER: Opposing counsel unaware of side-letter indemnity cap) Tj',
      'ET',
      'EMC',
    ].join('\n');

    // Revision 2 incremental update: adds a second cosmetic black bar and updates Info/Title,
    // leaving Revision 1's unredacted stream intact at earlier byte offsets!
    const rev2Stream = [
      'BT',
      '/F1 9 Tf',
      '1 0 0 1 72 766 Tm',
      '(ATTORNEY-CLIENT PRIVILEGED MARGIN NOTE: Escrow wire target AC-9931) Tj',
      'ET',
      'BT',
      '/F1 14 Tf',
      '1 0 0 1 72 700 Tm',
      '(Atlas Acquisition Settlement Disclosure - External Release Rev 2) Tj',
      'ET',
      'BT',
      '/F1 11 Tf',
      '1 0 0 1 72 620 Tm',
      '(Client SSN: 123-45-6789  Settlement Card: 4111-1111-1111-1111) Tj',
      'ET',
      'q',
      '0 0 0 rg',
      '68 612 396 22 re',
      'f',
      'Q',
      'BT',
      '/F1 11 Tf',
      '1 0 0 1 72 588 Tm',
      '(Beneficiary Contact: Ada Lovelace <ada@atlas-legal.example>) Tj',
      'ET',
      'q',
      '0 g',
      '68 580 370 22 re',
      'f',
      'Q',
      'BT',
      '/F1 10 Tf',
      '3 Tr',
      '1 0 0 1 72 520 Tm',
      '(OCR-INVISIBLE-LAYER: Confidential floor USD 4,850,000 approved by CFO; ada@atlas-legal.example) Tj',
      '0 Tr',
      'ET',
      '/OC /OC2 BDC',
      'BT',
      '/F1 10 Tf',
      '1 0 0 1 72 468 Tm',
      '(HIDDEN-OCG-LAYER: Opposing counsel unaware of side-letter indemnity cap) Tj',
      'ET',
      'EMC',
    ].join('\n');

    return assemblePdfDocument([
      {
        rootId: 1,
        infoId: 6,
        objects: [
          {
            id: 1,
            body:
              '<< /Type /Catalog /Pages 2 0 R /Metadata 7 0 R /OCProperties << /OCGs [8 0 R 9 0 R] /D << /Name (Default) /BaseState /ON /OFF [9 0 R] >> >> >>',
          },
          { id: 2, body: '<< /Type /Pages /Kids [3 0 R] /Count 1 >>' },
          {
            id: 3,
            body:
              '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /CropBox [36 54 576 738] /Resources << /Font << /F1 4 0 R >> /Properties << /OC1 8 0 R /OC2 9 0 R >> >> /Contents 5 0 R >>',
          },
          { id: 4, body: '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>' },
          { id: 5, body: pdfStreamObj('', rev1Stream) },
          {
            id: 6,
            body:
              '<< /Author (Elena Vance) /Creator (Microsoft Word — C:\\\\Users\\\\elena.vance\\\\Cases\\\\Atlas\\\\settlement_draft_v1.docx) /Producer (DocExport PDF Engine 4.2) /Title (Atlas Settlement Internal Draft) /Keywords (CONFIDENTIAL, SSN, SETTLEMENT, PRIVILEGED) >>',
          },
          { id: 7, body: pdfStreamObj('/Type /Metadata /Subtype /XML', xmpXml) },
          { id: 8, body: '<< /Type /OCG /Name (Public Disclosure Text) >>' },
          {
            id: 9,
            body:
              '<< /Type /OCG /Name (Internal Counsel Notes - Do Not Publish) /Usage << /View << /ViewState /OFF >> >> >>',
          },
        ],
      },
      {
        rootId: 1,
        infoId: 6,
        objects: [
          { id: 10, body: pdfStreamObj('', rev2Stream) },
          {
            id: 3,
            body:
              '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /CropBox [36 54 576 738] /Resources << /Font << /F1 4 0 R >> /Properties << /OC1 8 0 R /OC2 9 0 R >> >> /Contents 10 0 R >>',
          },
          {
            id: 6,
            body:
              '<< /Author (Elena Vance) /Creator (Microsoft Word — C:\\\\Users\\\\elena.vance\\\\Cases\\\\Atlas\\\\settlement_final_v2.docx) /Producer (DocExport PDF Engine 4.2) /Title (Atlas Settlement Public Release) /Keywords (EXTERNAL, DISCLOSURE) >>',
          },
        ],
      },
    ]);
  }

  function buildDemoCleanPdfBytes() {
    const cleanStream = [
      'BT',
      '/F1 14 Tf',
      '1 0 0 1 72 710 Tm',
      '(Atlas Acquisition Disclosure - Sanitized Public Release) Tj',
      'ET',
      'BT',
      '/F1 11 Tf',
      '1 0 0 1 72 650 Tm',
      '(Client Name: [REDACTED]) Tj',
      '0 -22 Td',
      '(Client SSN: [REDACTED]) Tj',
      '0 -22 Td',
      '(Settlement Account: [REDACTED]) Tj',
      '0 -22 Td',
      '(Status: Flattened single-revision export with metadata scrubbed.) Tj',
      'ET',
    ].join('\n');

    return assemblePdfDocument([
      {
        rootId: 1,
        objects: [
          { id: 1, body: '<< /Type /Catalog /Pages 2 0 R >>' },
          { id: 2, body: '<< /Type /Pages /Kids [3 0 R] /Count 1 >>' },
          {
            id: 3,
            body:
              '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /CropBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
          },
          { id: 4, body: '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>' },
          { id: 5, body: pdfStreamObj('', cleanStream) },
        ],
      },
    ]);
  }

  function buildDemoMetadataLayerPdfBytes() {
    const xmpXml = [
      '<x:xmpmeta xmlns:x="adobe:ns:meta/">',
      '  <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">',
      '    <rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:xmp="http://ns.adobe.com/xap/1.0/">',
      '      <dc:creator><rdf:Seq><rdf:li>Marcus Chen</rdf:li></rdf:Seq></dc:creator>',
      '      <xmp:CreatorTool>Figma Export (/Users/mchen/Documents/BoardDeck/Q4_Comp_Plan.fig)</xmp:CreatorTool>',
      '    </rdf:Description>',
      '  </rdf:RDF>',
      '</x:xmpmeta>',
    ].join('\n');

    const layerStream = [
      'BT',
      '/F1 14 Tf',
      '1 0 0 1 72 700 Tm',
      '(Q4 Executive Board Memo - External Summary) Tj',
      'ET',
      'BT',
      '/F1 10 Tf',
      '3 Tr',
      '1 0 0 1 72 620 Tm',
      '(OCR-ARTIFACT: Unreviewed scanner layer referencing CFO bonus pool 2.4M) Tj',
      '0 Tr',
      'ET',
      '/OC /OC_PRIV BDC',
      'BT',
      '/F1 10 Tf',
      '1 0 0 1 72 560 Tm',
      '(BOARD-PRIVATE-LAYER: Pending acquisition target Project Helios valuation 140M) Tj',
      'ET',
      'EMC',
    ].join('\n');

    return assemblePdfDocument([
      {
        rootId: 1,
        infoId: 6,
        objects: [
          {
            id: 1,
            body:
              '<< /Type /Catalog /Pages 2 0 R /Metadata 7 0 R /OCProperties << /OCGs [8 0 R] /D << /BaseState /ON /OFF [8 0 R] >> >> >>',
          },
          { id: 2, body: '<< /Type /Pages /Kids [3 0 R] /Count 1 >>' },
          {
            id: 3,
            body:
              '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /CropBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> /Properties << /OC_PRIV 8 0 R >> >> /Contents 5 0 R >>',
          },
          { id: 4, body: '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>' },
          { id: 5, body: pdfStreamObj('', layerStream) },
          {
            id: 6,
            body:
              '<< /Author (Marcus Chen) /Creator (Keynote 14.1 — /Users/mchen/Documents/BoardDeck/Q4_Comp_Plan.key) /Producer (Quartz PDFContext) /Title (Q4 Board Compensation Draft) >>',
          },
          { id: 7, body: pdfStreamObj('/Type /Metadata /Subtype /XML', xmpXml) },
          {
            id: 8,
            body: '<< /Type /OCG /Name (Board Eyes Only - M&A Appendix) >>',
          },
        ],
      },
    ]);
  }

  /* ---------- PDF Lexical Scanner & Decompression Engine ---------- */
  function isWs(ch) {
    return ch === 32 || ch === 9 || ch === 10 || ch === 13 || ch === 12 || ch === 0;
  }

  function isDelim(ch) {
    return (
      ch === 40 || // (
      ch === 41 || // )
      ch === 60 || // <
      ch === 62 || // >
      ch === 91 || // [
      ch === 93 || // ]
      ch === 123 || // {
      ch === 125 || // }
      ch === 47 || // /
      ch === 37 // %
    );
  }

  function decodePdfLiteralString(str, startIdx) {
    // startIdx points at '('
    let i = startIdx + 1;
    let depth = 1;
    let out = '';
    while (i < str.length && depth > 0) {
      const ch = str.charCodeAt(i);
      if (ch === 92) {
        // Backslash escape
        i += 1;
        if (i >= str.length) break;
        const esc = str.charCodeAt(i);
        if (esc === 110) out += '\n';
        else if (esc === 114) out += '\r';
        else if (esc === 116) out += '\t';
        else if (esc === 98) out += '\b';
        else if (esc === 102) out += '\f';
        else if (esc === 40 || esc === 41 || esc === 92) out += String.fromCharCode(esc);
        else if (esc === 13) {
          if (str.charCodeAt(i + 1) === 10) i += 1;
        } else if (esc === 10) {
          // Line continuation
        } else if (esc >= 48 && esc <= 55) {
          let oct = String.fromCharCode(esc);
          if (i + 1 < str.length && str.charCodeAt(i + 1) >= 48 && str.charCodeAt(i + 1) <= 55) {
            i += 1;
            oct += str[i];
            if (i + 1 < str.length && str.charCodeAt(i + 1) >= 48 && str.charCodeAt(i + 1) <= 55) {
              i += 1;
              oct += str[i];
            }
          }
          out += String.fromCharCode(parseInt(oct, 8) & 0xff);
        } else {
          out += String.fromCharCode(esc);
        }
        i += 1;
      } else if (ch === 40) {
        depth += 1;
        out += '(';
        i += 1;
      } else if (ch === 41) {
        depth -= 1;
        if (depth > 0) out += ')';
        i += 1;
      } else {
        out += str[i];
        i += 1;
      }
    }
    return { value: out, nextIndex: i };
  }

  function decodePdfHexString(str, startIdx) {
    // startIdx points at '<'
    const closeIdx = str.indexOf('>', startIdx + 1);
    const end = closeIdx === -1 ? str.length : closeIdx;
    const hex = str.slice(startIdx + 1, end).replace(/[^0-9A-Fa-f]/g, '');
    const padded = hex.length % 2 === 1 ? `${hex}0` : hex;
    const rawBytes = [];
    for (let i = 0; i < padded.length; i += 2) {
      rawBytes.push(parseInt(padded.slice(i, i + 2), 16));
    }
    let out = '';
    if (rawBytes.length >= 2 && rawBytes[0] === 0xfe && rawBytes[1] === 0xff) {
      for (let i = 2; i + 1 < rawBytes.length; i += 2) {
        out += String.fromCharCode((rawBytes[i] << 8) | rawBytes[i + 1]);
      }
    } else {
      for (let i = 0; i < rawBytes.length; i += 1) {
        out += String.fromCharCode(rawBytes[i]);
      }
    }
    return { value: out, nextIndex: closeIdx === -1 ? str.length : closeIdx + 1 };
  }

  function decodePdfStringValue(rawVal) {
    const trimmed = String(rawVal || '').trim();
    if (!trimmed) return '';
    if (trimmed.startsWith('(')) return decodePdfLiteralString(trimmed, 0).value;
    if (trimmed.startsWith('<') && !trimmed.startsWith('<<')) return decodePdfHexString(trimmed, 0).value;
    return trimmed;
  }

  function findMatchingDictEnd(str, openIdx) {
    // openIdx points at first '<' of '<<'
    let i = openIdx + 2;
    let depth = 1;
    while (i < str.length && depth > 0) {
      const ch = str.charCodeAt(i);
      if (ch === 40) {
        const res = decodePdfLiteralString(str, i);
        i = res.nextIndex;
        continue;
      }
      if (ch === 37) {
        const nl = str.indexOf('\n', i);
        i = nl === -1 ? str.length : nl + 1;
        continue;
      }
      if (ch === 60 && str.charCodeAt(i + 1) === 60) {
        depth += 1;
        i += 2;
        continue;
      }
      if (ch === 62 && str.charCodeAt(i + 1) === 62) {
        depth -= 1;
        i += 2;
        continue;
      }
      i += 1;
    }
    return i;
  }

  function extractPdfObjects(rawLatin1, rawBytes) {
    const objects = [];
    const objHeaderRe = /(?:^|[\r\n\s])(\d+)\s+(\d+)\s+obj(?=[\s<\[/(%])/g;
    let cursor = 0;

    while (cursor < rawLatin1.length) {
      objHeaderRe.lastIndex = cursor;
      const m = objHeaderRe.exec(rawLatin1);
      if (!m) break;

      const objNum = parseInt(m[1], 10);
      const genNum = parseInt(m[2], 10);
      const matchStart = m.index + (m[0].length - m[0].trimStart().length);
      const bodyStart = m.index + m[0].length;

      // Skip leading whitespace
      let pos = bodyStart;
      while (pos < rawLatin1.length && isWs(rawLatin1.charCodeAt(pos))) pos += 1;

      let dictText = '';
      let afterDict = pos;
      if (rawLatin1.charCodeAt(pos) === 60 && rawLatin1.charCodeAt(pos + 1) === 60) {
        const dictEnd = findMatchingDictEnd(rawLatin1, pos);
        dictText = rawLatin1.slice(pos, dictEnd);
        afterDict = dictEnd;
      }

      let wsPos = afterDict;
      while (wsPos < rawLatin1.length && isWs(rawLatin1.charCodeAt(wsPos))) wsPos += 1;

      let hasStream = false;
      let streamBytes = null;
      let streamOffset = -1;
      let endPos = -1;

      if (rawLatin1.startsWith('stream', wsPos)) {
        const afterWord = wsPos + 6;
        const c1 = rawLatin1.charCodeAt(afterWord);
        if (c1 === 13 || c1 === 10) {
          hasStream = true;
          let dataStart = afterWord + 1;
          if (c1 === 13 && rawLatin1.charCodeAt(afterWord + 1) === 10) {
            dataStart = afterWord + 2;
          }
          streamOffset = dataStart;

          // Check direct numeric /Length in dict
          const lenMatch = /\/Length\s+(\d+)(?!\s+\d+\s+R)/.exec(dictText);
          let dataEnd = -1;
          if (lenMatch) {
            const declaredLen = parseInt(lenMatch[1], 10);
            if (declaredLen >= 0 && dataStart + declaredLen <= rawBytes.length) {
              const probe = rawLatin1.slice(
                dataStart + declaredLen,
                Math.min(rawLatin1.length, dataStart + declaredLen + 32),
              );
              if (/^\s*endstream/.test(probe)) {
                dataEnd = dataStart + declaredLen;
              }
            }
          }
          if (dataEnd === -1) {
            const endStreamIdx = rawLatin1.indexOf('endstream', dataStart);
            if (endStreamIdx !== -1) {
              dataEnd = endStreamIdx;
              if (dataEnd > dataStart && rawBytes[dataEnd - 1] === 10) dataEnd -= 1;
              if (dataEnd > dataStart && rawBytes[dataEnd - 1] === 13) dataEnd -= 1;
            }
          }

          if (dataEnd !== -1 && dataEnd >= dataStart) {
            streamBytes = rawBytes.subarray(dataStart, dataEnd);
            const afterEndStream = rawLatin1.indexOf('endstream', dataEnd);
            const endObjIdx =
              afterEndStream !== -1 ? rawLatin1.indexOf('endobj', afterEndStream + 9) : -1;
            endPos = endObjIdx !== -1 ? endObjIdx + 6 : dataEnd + 9;
          }
        }
      }

      if (endPos === -1) {
        const endObjIdx = rawLatin1.indexOf('endobj', afterDict);
        endPos = endObjIdx !== -1 ? endObjIdx + 6 : Math.min(rawLatin1.length, bodyStart + 4096);
      }

      const bodyText = hasStream
        ? dictText
        : rawLatin1.slice(bodyStart, Math.max(bodyStart, endPos - 6)).trim();

      const filters = [];
      if (dictText) {
        const filterArr = /\/Filter\s*\[([^\]]+)\]/.exec(dictText);
        if (filterArr) {
          const names = filterArr[1].match(/\/[A-Za-z0-9#]+/g) || [];
          for (let f = 0; f < names.length; f += 1) filters.push(names[f]);
        } else {
          const singleFilter = /\/Filter\s*(\/[A-Za-z0-9#]+)/.exec(dictText);
          if (singleFilter) filters.push(singleFilter[1]);
        }
      }

      objects.push({
        id: objNum,
        gen: genNum,
        offset: matchStart,
        endOffset: endPos,
        line: countLineAtOffset(rawLatin1, matchStart),
        dict: dictText,
        body: bodyText,
        hasStream,
        streamOffset,
        streamBytes,
        filters,
        decodedStreamText: null,
        inflated: false,
      });

      cursor = Math.max(endPos, m.index + 1);
    }

    return objects;
  }

  function decodeAsciiHex(bytes) {
    const str = bytesToLatin1(bytes).replace(/[^0-9A-Fa-f]/g, '');
    const padded = str.length % 2 === 1 ? `${str}0` : str;
    const out = new Uint8Array(padded.length / 2);
    for (let i = 0; i < out.length; i += 1) {
      out[i] = parseInt(padded.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  async function inflateWithFormat(bytes, format) {
    if (typeof DecompressionStream !== 'function') return null;
    try {
      const ds = new DecompressionStream(format);
      const writer = ds.writable.getWriter();
      const reader = ds.readable.getReader();
      const writeDone = writer.write(bytes).then(() => writer.close()).catch(() => {});
      const chunks = [];
      let total = 0;
      try {
        while (true) {
          const step = await reader.read();
          if (step.done) break;
          if (step.value && step.value.length) {
            chunks.push(step.value);
            total += step.value.length;
            if (total > 16 * 1024 * 1024) break;
          }
        }
      } catch (_) {
        // Recover partial chunks if trailing bytes caused stream error
      }
      await writeDone;
      if (!total) return null;
      const out = new Uint8Array(total);
      let pos = 0;
      for (let i = 0; i < chunks.length; i += 1) {
        out.set(chunks[i], pos);
        pos += chunks[i].length;
      }
      return out;
    } catch (_) {
      return null;
    }
  }

  async function decodeStreamBytesAsync(obj) {
    if (!obj.hasStream || !obj.streamBytes) return null;
    let data = obj.streamBytes;
    const filters = obj.filters || [];
    if (!filters.length) {
      obj.decodedStreamText = bytesToLatin1(data);
      return obj.decodedStreamText;
    }
    for (let i = 0; i < filters.length; i += 1) {
      const flt = filters[i];
      if (flt === '/FlateDecode' || flt === '/Fl') {
        let inflated = await inflateWithFormat(data, 'deflate');
        if (!inflated) inflated = await inflateWithFormat(data, 'deflate-raw');
        if (!inflated) return null;
        data = inflated;
        obj.inflated = true;
      } else if (flt === '/ASCIIHexDecode' || flt === '/AHx') {
        data = decodeAsciiHex(data);
      } else {
        // Unsupported image/crypto filter (DCTDecode, CCITTFaxDecode, etc.) — skip gracefully
        return null;
      }
    }
    obj.decodedStreamText = bytesToLatin1(data);
    return obj.decodedStreamText;
  }

  function decodeStreamBytesSync(obj) {
    if (!obj.hasStream || !obj.streamBytes) return null;
    const filters = obj.filters || [];
    if (!filters.length) {
      obj.decodedStreamText = bytesToLatin1(obj.streamBytes);
      return obj.decodedStreamText;
    }
    if (filters.length === 1 && (filters[0] === '/ASCIIHexDecode' || filters[0] === '/AHx')) {
      obj.decodedStreamText = bytesToLatin1(decodeAsciiHex(obj.streamBytes));
      return obj.decodedStreamText;
    }
    return null;
  }

  function expandObjectStreams(objects) {
    const expanded = [];
    for (let i = 0; i < objects.length; i += 1) {
      const obj = objects[i];
      if (!obj.decodedStreamText || !/\/Type\s*\/ObjStm\b/.test(obj.dict)) continue;
      const firstMatch = /\/First\s+(\d+)/.exec(obj.dict);
      const nMatch = /\/N\s+(\d+)/.exec(obj.dict);
      if (!firstMatch || !nMatch) continue;
      const first = parseInt(firstMatch[1], 10);
      const count = parseInt(nMatch[1], 10);
      const header = obj.decodedStreamText.slice(0, first).trim();
      const nums = header.split(/\s+/).map((v) => parseInt(v, 10));
      const pairs = [];
      for (let k = 0; k < count && k * 2 + 1 < nums.length; k += 1) {
        pairs.push({ id: nums[k * 2], relOffset: nums[k * 2 + 1] });
      }
      for (let k = 0; k < pairs.length; k += 1) {
        const start = first + pairs[k].relOffset;
        const end = k + 1 < pairs.length ? first + pairs[k + 1].relOffset : obj.decodedStreamText.length;
        const body = obj.decodedStreamText.slice(start, end).trim();
        const dict = body.startsWith('<<') ? body.slice(0, findMatchingDictEnd(body, 0)) : '';
        expanded.push({
          id: pairs[k].id,
          gen: 0,
          offset: obj.offset,
          endOffset: obj.endOffset,
          line: obj.line,
          dict,
          body,
          hasStream: false,
          streamOffset: -1,
          streamBytes: null,
          filters: [],
          decodedStreamText: null,
          inflated: false,
          fromObjStm: obj.id,
        });
      }
    }
    return objects.concat(expanded);
  }

  /* ---------- Content Stream Graphics & Text State Analyzer ---------- */
  function multiplyMatrix(m1, m2) {
    return [
      m1[0] * m2[0] + m1[2] * m2[1],
      m1[1] * m2[0] + m1[3] * m2[1],
      m1[0] * m2[2] + m1[2] * m2[3],
      m1[1] * m2[2] + m1[3] * m2[3],
      m1[0] * m2[4] + m1[2] * m2[5] + m1[4],
      m1[1] * m2[4] + m1[3] * m2[5] + m1[5],
    ];
  }

  function applyPoint(m, x, y) {
    return {
      x: m[0] * x + m[2] * y + m[4],
      y: m[1] * x + m[3] * y + m[5],
    };
  }

  function tokenizeContentStream(src) {
    const tokens = [];
    let i = 0;
    const len = src.length;

    while (i < len) {
      const ch = src.charCodeAt(i);
      if (isWs(ch)) {
        i += 1;
        continue;
      }
      if (ch === 37) {
        // % comment
        const nl = src.indexOf('\n', i);
        i = nl === -1 ? len : nl + 1;
        continue;
      }
      if (ch === 40) {
        const res = decodePdfLiteralString(src, i);
        tokens.push({ type: 'str', value: res.value, offset: i });
        i = res.nextIndex;
        continue;
      }
      if (ch === 60) {
        if (src.charCodeAt(i + 1) === 60) {
          const end = findMatchingDictEnd(src, i);
          tokens.push({ type: 'dict', value: src.slice(i, end), offset: i });
          i = end;
        } else {
          const res = decodePdfHexString(src, i);
          tokens.push({ type: 'str', value: res.value, offset: i });
          i = res.nextIndex;
        }
        continue;
      }
      if (ch === 91) {
        tokens.push({ type: 'arr_start', value: '[', offset: i });
        i += 1;
        continue;
      }
      if (ch === 93) {
        tokens.push({ type: 'arr_end', value: ']', offset: i });
        i += 1;
        continue;
      }
      if (ch === 47) {
        let j = i + 1;
        while (j < len && !isWs(src.charCodeAt(j)) && !isDelim(src.charCodeAt(j))) j += 1;
        tokens.push({ type: 'name', value: src.slice(i, j), offset: i });
        i = j;
        continue;
      }
      let j = i;
      while (j < len && !isWs(src.charCodeAt(j)) && !isDelim(src.charCodeAt(j))) j += 1;
      const word = src.slice(i, j);
      if (/^[+-]?(?:\d+\.?\d*|\.\d+)$/.test(word)) {
        tokens.push({ type: 'num', value: parseFloat(word), offset: i });
      } else {
        tokens.push({ type: 'op', value: word, offset: i });
      }
      i = j;
    }

    // Fold flat arrays [...] into array tokens
    const folded = [];
    for (let t = 0; t < tokens.length; t += 1) {
      if (tokens[t].type === 'arr_start') {
        const items = [];
        const startOffset = tokens[t].offset;
        t += 1;
        while (t < tokens.length && tokens[t].type !== 'arr_end') {
          items.push(tokens[t]);
          t += 1;
        }
        folded.push({ type: 'array', value: items, offset: startOffset });
      } else if (tokens[t].type !== 'arr_end') {
        folded.push(tokens[t]);
      }
    }
    return folded;
  }

  function analyzeContentStream(streamText, objId, baseByteOffset) {
    const tokens = tokenizeContentStream(streamText);
    const blackRects = [];
    const textSpans = [];
    const invisibleOcrSpans = [];
    const ocgTextSpans = [];
    let has3TrOperator = false;

    const stateStack = [];
    let state = {
      ctm: [1, 0, 0, 1, 0, 0],
      fillDark: true, // PDF default non-stroking color is black (0 g)
      fontSize: 12,
      leading: 14,
      renderMode: 0,
    };

    let inText = false;
    let tm = [1, 0, 0, 1, 0, 0];
    let tlm = [1, 0, 0, 1, 0, 0];
    let pathRects = [];
    let pathPoints = [];
    const markedStack = [];
    const operands = [];

    function activeOcgTag() {
      for (let k = markedStack.length - 1; k >= 0; k -= 1) {
        if (markedStack[k].tag === '/OC') return markedStack[k].prop || '/OC';
      }
      return null;
    }

    function recordTextEmit(strVal, tokenOffset) {
      const cleaned = String(strVal || '').replace(/\u0000/g, '').trim();
      if (!cleaned) return;
      const combined = multiplyMatrix(state.ctm, tm);
      const origin = applyPoint(combined, 0, 0);
      const scaleY = Math.hypot(combined[2], combined[3]) || 1;
      const scaleX = Math.hypot(combined[0], combined[1]) || 1;
      const effHeight = Math.max(6, Math.abs(state.fontSize) * scaleY);
      const effWidth = Math.max(14, cleaned.length * Math.abs(state.fontSize) * 0.48 * scaleX);
      const ocg = activeOcgTag();
      const span = {
        text: cleaned,
        x0: origin.x,
        y0: origin.y - effHeight * 0.25,
        x1: origin.x + effWidth,
        y1: origin.y + effHeight * 0.9,
        renderMode: state.renderMode,
        ocg,
        objId,
        byteOffset: Math.max(0, (baseByteOffset || 0) + (tokenOffset || 0)),
      };
      textSpans.push(span);
      if (state.renderMode === 3) {
        invisibleOcrSpans.push(span);
      }
      if (ocg) {
        ocgTextSpans.push(span);
      }
    }

    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (tok.type !== 'op') {
        operands.push(tok);
        continue;
      }

      const op = tok.value;
      const nums = () => operands.filter((o) => o.type === 'num').map((o) => o.value);

      if (op === 'q') {
        stateStack.push({
          ctm: state.ctm.slice(),
          fillDark: state.fillDark,
          fontSize: state.fontSize,
          leading: state.leading,
          renderMode: state.renderMode,
        });
      } else if (op === 'Q') {
        if (stateStack.length) state = stateStack.pop();
      } else if (op === 'cm') {
        const n = nums();
        if (n.length >= 6) {
          state.ctm = multiplyMatrix(state.ctm, n.slice(-6));
        }
      } else if (op === 'g') {
        const n = nums();
        if (n.length >= 1) state.fillDark = n[n.length - 1] <= 0.22;
      } else if (op === 'rg') {
        const n = nums();
        if (n.length >= 3) {
          const [r, g, b] = n.slice(-3);
          state.fillDark = r <= 0.22 && g <= 0.22 && b <= 0.22;
        }
      } else if (op === 'k') {
        const n = nums();
        if (n.length >= 4) {
          const [c, m, y, k] = n.slice(-4);
          state.fillDark = k >= 0.78 || (c >= 0.7 && m >= 0.7 && y >= 0.7);
        }
      } else if (op === 'sc' || op === 'scn') {
        const n = nums();
        if (n.length === 1) state.fillDark = n[0] <= 0.22;
        else if (n.length === 3) state.fillDark = n[0] <= 0.22 && n[1] <= 0.22 && n[2] <= 0.22;
        else if (n.length >= 4) state.fillDark = n[3] >= 0.78;
      } else if (op === 're') {
        const n = nums();
        if (n.length >= 4) {
          const [rx, ry, rw, rh] = n.slice(-4);
          const p1 = applyPoint(state.ctm, rx, ry);
          const p2 = applyPoint(state.ctm, rx + rw, ry + rh);
          pathRects.push({
            x0: Math.min(p1.x, p2.x),
            y0: Math.min(p1.y, p2.y),
            x1: Math.max(p1.x, p2.x),
            y1: Math.max(p1.y, p2.y),
            objId,
            byteOffset: Math.max(0, (baseByteOffset || 0) + tok.offset),
          });
        }
      } else if (op === 'm' || op === 'l') {
        const n = nums();
        if (n.length >= 2) {
          const pt = applyPoint(state.ctm, n[n.length - 2], n[n.length - 1]);
          pathPoints.push(pt);
        }
      } else if (op === 'h') {
        if (pathPoints.length >= 3) {
          let minX = Infinity;
          let minY = Infinity;
          let maxX = -Infinity;
          let maxY = -Infinity;
          for (let p = 0; p < pathPoints.length; p += 1) {
            if (pathPoints[p].x < minX) minX = pathPoints[p].x;
            if (pathPoints[p].y < minY) minY = pathPoints[p].y;
            if (pathPoints[p].x > maxX) maxX = pathPoints[p].x;
            if (pathPoints[p].y > maxY) maxY = pathPoints[p].y;
          }
          pathRects.push({
            x0: minX,
            y0: minY,
            x1: maxX,
            y1: maxY,
            objId,
            byteOffset: Math.max(0, (baseByteOffset || 0) + tok.offset),
          });
        }
        pathPoints = [];
      } else if (op === 'f' || op === 'F' || op === 'f*' || op === 'B' || op === 'B*' || op === 'b' || op === 'b*') {
        if (state.fillDark) {
          for (let r = 0; r < pathRects.length; r += 1) {
            const rect = pathRects[r];
            const w = rect.x1 - rect.x0;
            const h = rect.y1 - rect.y0;
            // Exclude hairlines and full-page dark slide backgrounds
            if (w >= 8 && h >= 4 && !(w >= 540 && h >= 680)) {
              blackRects.push(rect);
            }
          }
        }
        pathRects = [];
        pathPoints = [];
      } else if (op === 'S' || op === 's' || op === 'n' || op === 'W' || op === 'W*') {
        if (op !== 'W' && op !== 'W*') {
          pathRects = [];
          pathPoints = [];
        }
      } else if (op === 'BT') {
        inText = true;
        tm = [1, 0, 0, 1, 0, 0];
        tlm = [1, 0, 0, 1, 0, 0];
      } else if (op === 'ET') {
        inText = false;
      } else if (op === 'Tf') {
        const n = nums();
        if (n.length >= 1) state.fontSize = Math.abs(n[n.length - 1]) || 12;
      } else if (op === 'TL') {
        const n = nums();
        if (n.length >= 1) state.leading = n[n.length - 1];
      } else if (op === 'Tr') {
        const n = nums();
        if (n.length >= 1) {
          state.renderMode = Math.round(n[n.length - 1]);
          if (state.renderMode === 3) has3TrOperator = true;
        }
      } else if (op === 'Tm' && inText) {
        const n = nums();
        if (n.length >= 6) {
          tm = n.slice(-6);
          tlm = tm.slice();
        }
      } else if ((op === 'Td' || op === 'TD') && inText) {
        const n = nums();
        if (n.length >= 2) {
          const [tx, ty] = n.slice(-2);
          if (op === 'TD') state.leading = -ty;
          tlm = multiplyMatrix(tlm, [1, 0, 0, 1, tx, ty]);
          tm = tlm.slice();
        }
      } else if (op === 'T*' && inText) {
        tlm = multiplyMatrix(tlm, [1, 0, 0, 1, 0, -state.leading]);
        tm = tlm.slice();
      } else if ((op === 'Tj' || op === "'" || op === '"') && inText) {
        if (op === "'" || op === '"') {
          tlm = multiplyMatrix(tlm, [1, 0, 0, 1, 0, -state.leading]);
          tm = tlm.slice();
        }
        const strTok = operands.filter((o) => o.type === 'str').pop();
        if (strTok) recordTextEmit(strTok.value, strTok.offset);
      } else if (op === 'TJ' && inText) {
        const arrTok = operands.filter((o) => o.type === 'array').pop();
        if (arrTok && Array.isArray(arrTok.value)) {
          let buf = '';
          for (let a = 0; a < arrTok.value.length; a += 1) {
            const item = arrTok.value[a];
            if (item.type === 'str') buf += item.value;
            else if (item.type === 'num' && item.value < -180 && !buf.endsWith(' ')) buf += ' ';
          }
          recordTextEmit(buf, arrTok.offset);
        }
      } else if (op === 'BDC' || op === 'BMC') {
        const tagTok = operands[0];
        const propTok = operands[1];
        markedStack.push({
          tag: tagTok && tagTok.type === 'name' ? tagTok.value : '',
          prop: propTok ? propTok.value : '',
        });
      } else if (op === 'EMC') {
        if (markedStack.length) markedStack.pop();
      }

      operands.length = 0;
    }

    return {
      blackRects,
      textSpans,
      invisibleOcrSpans,
      ocgTextSpans,
      has3TrOperator,
    };
  }

  function rectsIntersect(a, b, pad) {
    const p = pad == null ? 2 : pad;
    return a.x0 <= b.x1 + p && a.x1 >= b.x0 - p && a.y0 <= b.y1 + p && a.y1 >= b.y0 - p;
  }

  function parsePdfBox(dictText, key) {
    const re = new RegExp(`\\/${key}\\s*\\[([^\\]]+)\\]`);
    const m = re.exec(dictText);
    if (!m) return null;
    const vals = m[1]
      .trim()
      .split(/\s+/)
      .map((n) => parseFloat(n))
      .filter((n) => Number.isFinite(n));
    if (vals.length < 4) return null;
    return {
      x0: Math.min(vals[0], vals[2]),
      y0: Math.min(vals[1], vals[3]),
      x1: Math.max(vals[0], vals[2]),
      y1: Math.max(vals[1], vals[3]),
    };
  }

  function extractInfoFields(dictText, objId, offset) {
    const fields = [];
    const keys = ['Author', 'Creator', 'Producer', 'Title', 'Subject', 'Keywords', 'CreationDate', 'ModDate'];
    for (let i = 0; i < keys.length; i += 1) {
      const k = keys[i];
      const idx = dictText.indexOf(`/${k}`);
      if (idx === -1) continue;
      let pos = idx + k.length + 1;
      // Ensure key boundary
      const boundary = dictText.charCodeAt(pos);
      if (!isWs(boundary) && boundary !== 40 && boundary !== 60) continue;
      while (pos < dictText.length && isWs(dictText.charCodeAt(pos))) pos += 1;
      let val = '';
      if (dictText.charCodeAt(pos) === 40) {
        val = decodePdfLiteralString(dictText, pos).value;
      } else if (dictText.charCodeAt(pos) === 60 && dictText.charCodeAt(pos + 1) !== 60) {
        val = decodePdfHexString(dictText, pos).value;
      }
      val = val.trim();
      if (val) {
        fields.push({
          source: '/Info',
          field: `/${k}`,
          value: val,
          hasPathLeak: /(?:[A-Za-z]:\\Users\\|\/Users\/|\/home\/|file:\/\/\/)/i.test(val),
          objId,
          byteOffset: offset,
        });
      }
    }
    return fields;
  }

  function extractXmpFields(rawText, objId, offset) {
    const fields = [];
    const blockMatch = /<x:xmpmeta\b[\s\S]*?<\/x:xmpmeta>/i.exec(rawText);
    if (!blockMatch) return fields;
    const xml = blockMatch[0];
    const tags = [
      { label: 'xmp:CreatorTool', re: /<xmp:CreatorTool[^>]*>([^<]+)<\/xmp:CreatorTool>/i },
      { label: 'dc:creator', re: /<dc:creator[\s\S]*?<rdf:li[^>]*>([^<]+)<\/rdf:li>/i },
      { label: 'dc:title', re: /<dc:title[\s\S]*?<rdf:li[^>]*>([^<]+)<\/rdf:li>/i },
      { label: 'pdf:Producer', re: /<pdf:Producer[^>]*>([^<]+)<\/pdf:Producer>/i },
      { label: 'pdf:Keywords', re: /<pdf:Keywords[^>]*>([^<]+)<\/pdf:Keywords>/i },
    ];
    for (let i = 0; i < tags.length; i += 1) {
      const m = tags[i].re.exec(xml);
      if (m && m[1] && m[1].trim()) {
        const val = m[1].trim();
        fields.push({
          source: 'XMP',
          field: tags[i].label,
          value: val,
          hasPathLeak: /(?:[A-Za-z]:\\Users\\|\/Users\/|\/home\/|file:\/\/\/)/i.test(val),
          objId,
          byteOffset: offset,
        });
      }
    }
    if (!fields.length) {
      fields.push({
        source: 'XMP',
        field: 'x:xmpmeta',
        value: `Embedded XMP packet (${xml.length} B)`,
        hasPathLeak: /(?:[A-Za-z]:\\Users\\|\/Users\/|\/home\/|file:\/\/\/)/i.test(xml),
        objId,
        byteOffset: offset,
      });
    }
    return fields;
  }

  /* ---------- Core PDF Structural Inspection (Sync + Async Shared Pipeline) ---------- */
  function createFinding(ruleId, severityOverride, title, detail, meta, extra) {
    const rule = RULE_CATALOG[ruleId] || {};
    const severity = severityOverride || rule.severity || 'medium';
    return Object.assign(
      {
        ruleId,
        absorbed: rule.absorbed || 'T001',
        severity: SEVERITY_ORDER[severity] == null ? 'medium' : severity,
        title: text(title, 180),
        detail: text(detail, 700),
        meta: text(meta, 180),
        fixPatch: rule.fixPatch || '',
      },
      extra || {},
    );
  }

  function evaluateParsedPdf(rawBytes, rawLatin1, objects, sourceUri, compressedSkipped) {
    const uri = sourceUri || 'document.pdf';
    const findings = [];

    // PDF version
    const verMatch = /%PDF-(\d+\.\d+)/.exec(rawLatin1.slice(0, 1024));
    const pdfVersion = verMatch ? verMatch[1] : '1.7';

    // 1. Revision & %%EOF mapping (PDF-XRAY-002)
    const eofMarkers = [];
    const eofRe = /%%EOF/g;
    let eofMatch;
    while ((eofMatch = eofRe.exec(rawLatin1)) !== null) {
      eofMarkers.push({
        offset: eofMatch.index,
        endOffset: eofMatch.index + 5,
        line: countLineAtOffset(rawLatin1, eofMatch.index),
      });
    }

    const prevOffsets = [];
    const prevRe = /\/Prev\s+(\d+)/g;
    let prevMatch;
    while ((prevMatch = prevRe.exec(rawLatin1)) !== null) {
      prevOffsets.push({
        targetOffset: parseInt(prevMatch[1], 10),
        offset: prevMatch.index,
        line: countLineAtOffset(rawLatin1, prevMatch.index),
      });
    }

    const revisions = [];
    let revStart = 0;
    const revCount = Math.max(1, eofMarkers.length);
    for (let r = 0; r < revCount; r += 1) {
      const marker = eofMarkers[r];
      const revEnd = marker ? marker.endOffset : rawBytes.length;
      const objsInRev = objects.filter((o) => o.offset >= revStart && o.offset <= revEnd && !o.fromObjStm);
      revisions.push({
        index: r + 1,
        startByte: revStart,
        endByte: revEnd,
        byteLength: Math.max(1, revEnd - revStart),
        eofOffset: marker ? marker.offset : rawBytes.length,
        eofLine: marker ? marker.line : 1,
        objectCount: objsInRev.length,
        objectIds: objsInRev.map((o) => o.id),
      });
      revStart = revEnd;
    }

    // Track object IDs overwritten across incremental revisions
    const objIdCounts = new Map();
    for (let i = 0; i < objects.length; i += 1) {
      const o = objects[i];
      if (o.fromObjStm) continue;
      objIdCounts.set(o.id, (objIdCounts.get(o.id) || 0) + 1);
    }
    const overwrittenObjIds = [...objIdCounts.entries()]
      .filter((entry) => entry[1] > 1)
      .map((entry) => entry[0]);

    if (eofMarkers.length > 1 || prevOffsets.length > 0) {
      const revSummary = revisions
        .map((r) => `Rev ${r.index} (bytes ${r.startByte}-${r.endByte}, ${r.objectCount} objs)`)
        .join(' -> ');
      const prevNote = prevOffsets.length
        ? ` /Prev XRef pointer(s): ${prevOffsets.map((p) => p.targetOffset).join(', ')}.`
        : '';
      const overwriteNote = overwrittenObjIds.length
        ? ` Overwritten object ID(s) retained in earlier revision bytes: ${overwrittenObjIds.join(', ')}.`
        : '';
      findings.push(
        createFinding(
          'PDF-XRAY-002',
          'critical',
          `Multi-revision incremental append leak (${eofMarkers.length}x %%EOF)`,
          `Detected ${eofMarkers.length} %%EOF trailers in ${uri} (${revSummary}).${prevNote}${overwriteNote} Earlier unredacted revisions can be rewound directly from prior byte offsets.`,
          `T016/T017 · ${eofMarkers.length} revisions · byte ${eofMarkers[0] ? eofMarkers[0].offset : 0}`,
          {
            uri,
            startLine: eofMarkers[0] ? eofMarkers[0].line : 1,
            byteOffset: eofMarkers[0] ? eofMarkers[0].offset : 0,
            byteLength: 5,
          },
        ),
      );
    }

    // 2. Build latest object map + inspect all decoded content streams
    const objByIdLatest = new Map();
    for (let i = 0; i < objects.length; i += 1) {
      objByIdLatest.set(objects[i].id, objects[i]);
    }

    // Inherited /MediaBox / /CropBox from /Pages
    let inheritedMediaBox = null;
    let inheritedCropBox = null;
    for (let i = 0; i < objects.length; i += 1) {
      const d = objects[i].dict || '';
      if (/\/Type\s*\/Pages\b/.test(d)) {
        const mb = parsePdfBox(d, 'MediaBox');
        const cb = parsePdfBox(d, 'CropBox');
        if (mb) inheritedMediaBox = mb;
        if (cb) inheritedCropBox = cb;
      }
    }

    // Collect pages (from latest objects so overwritten page definitions aren't duplicated)
    const pages = [];
    const latestObjects = [...objByIdLatest.values()];
    for (let i = 0; i < latestObjects.length; i += 1) {
      const obj = latestObjects[i];
      if (!/\/Type\s*\/Page\b/.test(obj.dict || '')) continue;
      const mediaBox = parsePdfBox(obj.dict, 'MediaBox') || inheritedMediaBox || { x0: 0, y0: 0, x1: 612, y1: 792 };
      const cropBox = parsePdfBox(obj.dict, 'CropBox') || inheritedCropBox || null;
      const contentRefs = [];
      const arrRef = /\/Contents\s*\[([^\]]+)\]/.exec(obj.dict);
      if (arrRef) {
        const refMatches = arrRef[1].match(/(\d+)\s+\d+\s+R/g) || [];
        for (let r = 0; r < refMatches.length; r += 1) {
          contentRefs.push(parseInt(refMatches[r], 10));
        }
      } else {
        const singleRef = /\/Contents\s+(\d+)\s+\d+\s+R/.exec(obj.dict);
        if (singleRef) contentRefs.push(parseInt(singleRef[1], 10));
      }
      pages.push({
        pageNumber: pages.length + 1,
        objId: obj.id,
        offset: obj.offset,
        line: obj.line,
        mediaBox,
        cropBox,
        contentRefs,
      });
    }

    // Analyze content streams (prefer page-linked streams, also scan any standalone content streams)
    const analyzedStreamKeys = new Set();
    const allBlackRects = [];
    const allTextSpans = [];
    const allGhostHits = [];
    const allInvisibleOcr = [];
    const allOcgTextSpans = [];
    let any3Tr = false;

    function runStreamInspection(obj, pageNum) {
      if (!obj || !obj.decodedStreamText) return;
      const key = `${obj.id}@${obj.offset}`;
      if (analyzedStreamKeys.has(key)) return;
      // Skip XML metadata streams from graphics operator parsing
      if (/\/Type\s*\/Metadata\b|\/Subtype\s*\/XML\b|\/Type\s*\/ObjStm\b/.test(obj.dict || '')) return;
      analyzedStreamKeys.add(key);

      const streamRes = analyzeContentStream(obj.decodedStreamText, obj.id, obj.streamOffset >= 0 ? obj.streamOffset : obj.offset);
      if (streamRes.has3TrOperator) any3Tr = true;

      for (let i = 0; i < streamRes.blackRects.length; i += 1) {
        const br = Object.assign({ page: pageNum || 1 }, streamRes.blackRects[i]);
        allBlackRects.push(br);
      }
      for (let i = 0; i < streamRes.textSpans.length; i += 1) {
        const ts = Object.assign({ page: pageNum || 1 }, streamRes.textSpans[i]);
        allTextSpans.push(ts);
      }
      for (let i = 0; i < streamRes.invisibleOcrSpans.length; i += 1) {
        allInvisibleOcr.push(Object.assign({ page: pageNum || 1 }, streamRes.invisibleOcrSpans[i]));
      }
      for (let i = 0; i < streamRes.ocgTextSpans.length; i += 1) {
        allOcgTextSpans.push(Object.assign({ page: pageNum || 1 }, streamRes.ocgTextSpans[i]));
      }

      // Check black-rect / text intersections within this stream
      for (let b = 0; b < streamRes.blackRects.length; b += 1) {
        const rect = streamRes.blackRects[b];
        for (let t = 0; t < streamRes.textSpans.length; t += 1) {
          const span = streamRes.textSpans[t];
          if (isRedacted(span.text)) continue;
          if (rectsIntersect(rect, span, 3)) {
            allGhostHits.push({
              page: pageNum || 1,
              objId: obj.id,
              text: span.text,
              maskedText: maskSnippet(span.text, 120),
              piiTypes: identifierTypes(span.text),
              rect,
              span,
              byteOffset: span.byteOffset,
            });
          }
        }
      }
    }

    for (let p = 0; p < pages.length; p += 1) {
      const page = pages[p];
      if (page.contentRefs.length) {
        for (let c = 0; c < page.contentRefs.length; c += 1) {
          const targetObj = objByIdLatest.get(page.contentRefs[c]);
          if (targetObj) runStreamInspection(targetObj, page.pageNumber);
        }
      }
    }
    // Also inspect any remaining decoded streams (e.g., Form XObjects or unreferenced streams from older revisions)
    for (let i = 0; i < objects.length; i += 1) {
      const obj = objects[i];
      if (!obj.decodedStreamText) continue;
      if (/\/Type\s*\/Metadata\b|\/Subtype\s*\/XML\b|\/Type\s*\/ObjStm\b/.test(obj.dict || '')) continue;
      const key = `${obj.id}@${obj.offset}`;
      if (!analyzedStreamKeys.has(key)) {
        // Only inspect if it looks like a content stream (BT/ET/Tj/TJ/re/Tr)
        if (/\b(?:BT|Tj|TJ|Tr|re)\b/.test(obj.decodedStreamText)) {
          runStreamInspection(obj, 1);
        }
      }
    }

    // Also check unapplied /Subtype /Redact annotations
    const unappliedRedactAnnots = objects.filter((o) => /\/Subtype\s*\/Redact\b/.test(o.dict || ''));
    for (let i = 0; i < unappliedRedactAnnots.length; i += 1) {
      const a = unappliedRedactAnnots[i];
      findings.push(
        createFinding(
          'PDF-XRAY-001',
          'critical',
          `Unapplied PDF redaction annotation (obj ${a.id} 0 R)`,
          `Found /Subtype /Redact annotation in object ${a.id} 0 obj that was marked for redaction but never applied/burned into the content stream.`,
          `T001/T008 · obj ${a.id} · byte ${a.offset}`,
          { uri, startLine: a.line, byteOffset: a.offset, byteLength: Math.min(64, a.dict.length) },
        ),
      );
    }

    // Deduplicate black rects by (page, rounded coords) so multi-revision duplicate streams render cleanly
    const uniqueBlackRects = [];
    const seenRectKeys = new Set();
    for (let i = 0; i < allBlackRects.length; i += 1) {
      const br = allBlackRects[i];
      const rk = `${br.page}|${Math.round(br.x0)}|${Math.round(br.y0)}|${Math.round(br.x1)}|${Math.round(br.y1)}`;
      if (seenRectKeys.has(rk)) continue;
      seenRectKeys.add(rk);
      uniqueBlackRects.push(br);
    }

    // Deduplicate ghost hits by (page, text) so multi-revision duplicate streams don't spam identical cards
    const seenGhostKeys = new Set();
    const uniqueGhostHits = [];
    for (let i = 0; i < allGhostHits.length; i += 1) {
      const g = allGhostHits[i];
      const gk = `${g.page}|${g.text}`;
      if (seenGhostKeys.has(gk)) continue;
      seenGhostKeys.add(gk);
      uniqueGhostHits.push(g);
    }

    for (let i = 0; i < uniqueGhostHits.length; i += 1) {
      const g = uniqueGhostHits[i];
      const piiNote = g.piiTypes.length ? ` Exposed PII: ${g.piiTypes.join(', ')}.` : '';
      const coords = `[${Math.round(g.rect.x0)}, ${Math.round(g.rect.y0)}, ${Math.round(g.rect.x1)}, ${Math.round(g.rect.y1)}]`;
      findings.push(
        createFinding(
          'PDF-XRAY-001',
          'critical',
          `Fake black-rect redaction over live text (Page ${g.page}, obj ${g.objId})`,
          `Dark filled rectangle ${coords} covers extractable Tj/TJ text still present in the stream: "${g.maskedText}".${piiNote}`,
          `T001/T008 · page ${g.page} · obj ${g.objId} · byte ${g.byteOffset}`,
          {
            uri,
            startLine: countLineAtOffset(rawLatin1, g.byteOffset),
            byteOffset: g.byteOffset,
            byteLength: Math.max(1, g.text.length),
          },
        ),
      );
    }

    // 3. /CropBox vs /MediaBox Clipping Leak (PDF-XRAY-003)
    const boxes = [];
    const croppedOutTextSpans = [];
    for (let p = 0; p < pages.length; p += 1) {
      const page = pages[p];
      const mb = page.mediaBox;
      const cb = page.cropBox || mb;
      const mbW = Math.max(1, mb.x1 - mb.x0);
      const mbH = Math.max(1, mb.y1 - mb.y0);
      const cbW = Math.max(0, Math.min(mb.x1, cb.x1) - Math.max(mb.x0, cb.x0));
      const cbH = Math.max(0, Math.min(mb.y1, cb.y1) - Math.max(mb.y0, cb.y0));
      const hiddenAreaPct = Math.max(0, Math.round((1 - (cbW * cbH) / (mbW * mbH)) * 1000) / 10);
      const isClipped =
        page.cropBox != null &&
        (cb.x0 > mb.x0 + 0.5 || cb.y0 > mb.y0 + 0.5 || cb.x1 < mb.x1 - 0.5 || cb.y1 < mb.y1 - 0.5);

      const outsideSpans = [];
      const seenOutside = new Set();
      if (isClipped) {
        for (let t = 0; t < allTextSpans.length; t += 1) {
          const sp = allTextSpans[t];
          if (sp.page !== page.pageNumber) continue;
          const outOfCrop = sp.x1 < cb.x0 || sp.x0 > cb.x1 || sp.y1 < cb.y0 || sp.y0 > cb.y1;
          if (outOfCrop && !seenOutside.has(sp.text)) {
            seenOutside.add(sp.text);
            outsideSpans.push(sp);
            croppedOutTextSpans.push(sp);
          }
        }
      }

      boxes.push({
        page: page.pageNumber,
        mediaBox: mb,
        cropBox: cb,
        hasExplicitCropBox: page.cropBox != null,
        isClipped,
        hiddenAreaPct,
        margins: {
          left: Math.max(0, Math.round(cb.x0 - mb.x0)),
          bottom: Math.max(0, Math.round(cb.y0 - mb.y0)),
          right: Math.max(0, Math.round(mb.x1 - cb.x1)),
          top: Math.max(0, Math.round(mb.y1 - cb.y1)),
        },
        outsideTextCount: outsideSpans.length,
      });

      if (isClipped) {
        const marginTextNote = outsideSpans.length
          ? ` Found ${outsideSpans.length} hidden text span(s) sitting in the clipped margin: "${maskSnippet(outsideSpans[0].text, 100)}".`
          : ' Margin region content remains intact in PDF bytes even though visually hidden.';
        findings.push(
          createFinding(
            'PDF-XRAY-003',
            'high',
            `/CropBox hides ${hiddenAreaPct}% of /MediaBox on Page ${page.pageNumber}`,
            `/MediaBox [${mb.x0} ${mb.y0} ${mb.x1} ${mb.y1}] vs /CropBox [${cb.x0} ${cb.y0} ${cb.x1} ${cb.y1}] conceals margins (L:${Math.round(cb.x0 - mb.x0)} B:${Math.round(cb.y0 - mb.y0)} R:${Math.round(mb.x1 - cb.x1)} T:${Math.round(mb.y1 - cb.y1)} pt).${marginTextNote}`,
            `T007 · page ${page.pageNumber} · obj ${page.objId} · byte ${page.offset}`,
            {
              uri,
              startLine: page.line,
              byteOffset: page.offset,
              byteLength: 32,
            },
          ),
        );
      }
    }

    // 4. Hidden Optional Content Layers (/OCG / /OCProperties / /OFF) (PDF-XRAY-004)
    const ocgLayers = [];
    const offRefs = new Set();
    let hasOcProperties = false;
    let ocPropOffset = 0;
    let ocPropLine = 1;

    for (let i = 0; i < objects.length; i += 1) {
      const obj = objects[i];
      const d = obj.dict || '';
      if (/\/OCProperties\b/.test(d)) {
        hasOcProperties = true;
        ocPropOffset = obj.offset;
        ocPropLine = obj.line;
        const offMatch = /\/OFF\s*\[([^\]]+)\]/.exec(d);
        if (offMatch) {
          const refs = offMatch[1].match(/(\d+)\s+\d+\s+R/g) || [];
          for (let r = 0; r < refs.length; r += 1) offRefs.add(parseInt(refs[r], 10));
        }
      }
    }

    const seenOcgIds = new Set();
    for (let i = 0; i < objects.length; i += 1) {
      const obj = objects[i];
      const d = obj.dict || '';
      if (!/\/Type\s*\/OCG\b/.test(d) || seenOcgIds.has(obj.id)) continue;
      seenOcgIds.add(obj.id);
      let name = `OCG-${obj.id}`;
      const nameIdx = d.indexOf('/Name');
      if (nameIdx !== -1) {
        let pos = nameIdx + 5;
        while (pos < d.length && isWs(d.charCodeAt(pos))) pos += 1;
        if (d.charCodeAt(pos) === 40) name = decodePdfLiteralString(d, pos).value;
        else if (d.charCodeAt(pos) === 60 && d.charCodeAt(pos + 1) !== 60) name = decodePdfHexString(d, pos).value;
      }
      const isOff = offRefs.has(obj.id) || /\/ViewState\s*\/OFF\b/.test(d);
      ocgLayers.push({
        objId: obj.id,
        name,
        defaultState: isOff ? 'OFF' : 'ON',
        offset: obj.offset,
        line: obj.line,
      });
    }

    if (hasOcProperties || ocgLayers.length > 0 || allOcgTextSpans.length > 0) {
      const offLayers = ocgLayers.filter((l) => l.defaultState === 'OFF');
      const layerNames = ocgLayers.map((l) => `"${l.name}" [${l.defaultState}]`).join(', ');
      const sampleHidden = allOcgTextSpans.length
        ? ` Marked /OC layer text detected: "${maskSnippet(allOcgTextSpans[0].text, 100)}".`
        : '';
      findings.push(
        createFinding(
          'PDF-XRAY-004',
          'high',
          `Hidden Optional Content layers detected (${ocgLayers.length || 1} OCG, ${offLayers.length} default OFF)`,
          `Document declares PDF /OCProperties / /OCG layers${layerNames ? `: ${layerNames}` : ''}.${sampleHidden} Recipients can toggle hidden layers visible in any PDF viewer.`,
          `T003 · ${ocgLayers.length} layer(s) · byte ${ocPropOffset || (ocgLayers[0] ? ocgLayers[0].offset : 0)}`,
          {
            uri,
            startLine: ocPropLine || (ocgLayers[0] ? ocgLayers[0].line : 1),
            byteOffset: ocPropOffset || (ocgLayers[0] ? ocgLayers[0].offset : 0),
            byteLength: 16,
          },
        ),
      );
    }

    // 5. Invisible OCR Text Layer (3 Tr) (PDF-XRAY-005)
    const uniqueInvisibleOcr = [];
    const seenOcrKeys = new Set();
    for (let i = 0; i < allInvisibleOcr.length; i += 1) {
      const sp = allInvisibleOcr[i];
      if (seenOcrKeys.has(sp.text)) continue;
      seenOcrKeys.add(sp.text);
      uniqueInvisibleOcr.push({
        page: sp.page,
        objId: sp.objId,
        text: sp.text,
        maskedText: maskSnippet(sp.text, 130),
        piiTypes: identifierTypes(sp.text),
        byteOffset: sp.byteOffset,
      });
    }

    if (uniqueInvisibleOcr.length > 0 || any3Tr) {
      const first = uniqueInvisibleOcr[0];
      const piiNote =
        first && first.piiTypes.length ? ` Contains sensitive identifier(s): ${first.piiTypes.join(', ')}.` : '';
      findings.push(
        createFinding(
          'PDF-XRAY-005',
          'high',
          `Invisible OCR text rendering layer (3 Tr) — ${uniqueInvisibleOcr.length || 1} span(s)`,
          first
            ? `PDF text rendering mode "3 Tr" hides extractable text on Page ${first.page} (obj ${first.objId}): "${first.maskedText}".${piiNote}`
            : 'PDF content stream enables invisible text rendering mode "3 Tr" (neither fill nor stroke).',
          `T014 · 3 Tr · ${first ? `obj ${first.objId} · byte ${first.byteOffset}` : 'stream operator'}`,
          {
            uri,
            startLine: first ? countLineAtOffset(rawLatin1, first.byteOffset) : 1,
            byteOffset: first ? first.byteOffset : 0,
            byteLength: 4,
          },
        ),
      );
    }

    // 6. Metadata & XMP Egress (/Info + x:xmpmeta) (PDF-XRAY-006)
    const metadataEntries = [];
    const seenMetaKey = new Set();
    const infoIds = new Set();
    const infoRefRe = /\/Info\s+(\d+)\s+\d+\s+R/g;
    let infoRefMatch;
    while ((infoRefMatch = infoRefRe.exec(rawLatin1)) !== null) {
      infoIds.add(parseInt(infoRefMatch[1], 10));
    }

    for (let i = 0; i < objects.length; i += 1) {
      const obj = objects[i];
      const d = obj.dict || '';
      const isInfoObj =
        infoIds.has(obj.id) ||
        (/\/(?:Author|Creator|Producer|Keywords)\s*[<(]/.test(d) && !/\/Type\s*\/Page\b/.test(d));
      if (isInfoObj && d) {
        const extracted = extractInfoFields(d, obj.id, obj.offset);
        for (let k = 0; k < extracted.length; k += 1) {
          const item = extracted[k];
          const mk = `${item.source}|${item.field}|${item.value}`;
          if (!seenMetaKey.has(mk)) {
            seenMetaKey.add(mk);
            metadataEntries.push(item);
          }
        }
      }
      const xmpSource = obj.decodedStreamText || obj.body || '';
      if (xmpSource.indexOf('x:xmpmeta') !== -1) {
        const xmpItems = extractXmpFields(xmpSource, obj.id, obj.offset);
        for (let k = 0; k < xmpItems.length; k += 1) {
          const item = xmpItems[k];
          const mk = `${item.source}|${item.field}|${item.value}`;
          if (!seenMetaKey.has(mk)) {
            seenMetaKey.add(mk);
            metadataEntries.push(item);
          }
        }
      }
    }
    // Fallback raw scan for uncompressed XMP outside parsed streams
    if (!metadataEntries.some((m) => m.source === 'XMP') && rawLatin1.indexOf('x:xmpmeta') !== -1) {
      const rawXmpIdx = rawLatin1.indexOf('<x:xmpmeta');
      const rawXmp = extractXmpFields(rawLatin1, 0, Math.max(0, rawXmpIdx));
      for (let k = 0; k < rawXmp.length; k += 1) {
        metadataEntries.push(rawXmp[k]);
      }
    }

    if (metadataEntries.length > 0) {
      const pathLeaks = metadataEntries.filter((m) => m.hasPathLeak);
      const preview = metadataEntries
        .slice(0, 5)
        .map((m) => `${m.field}=${JSON.stringify(text(m.value, 60))}`)
        .join('; ');
      const pathNote = pathLeaks.length
        ? ` Local filesystem path exposure detected in ${pathLeaks.map((p) => p.field).join(', ')}.`
        : '';
      findings.push(
        createFinding(
          'PDF-XRAY-006',
          'medium',
          `Metadata & XMP egress (${metadataEntries.length} field${metadataEntries.length === 1 ? '' : 's'} exposed)`,
          `Exposed /Info and XMP metadata fields: ${preview}.${pathNote}`,
          `T002 · ${metadataEntries.length} metadata field(s) · byte ${metadataEntries[0].byteOffset}`,
          {
            uri,
            startLine: countLineAtOffset(rawLatin1, metadataEntries[0].byteOffset),
            byteOffset: metadataEntries[0].byteOffset,
            byteLength: 16,
          },
        ),
      );
    }

    const totalStreams = objects.filter((o) => o.hasStream).length;
    const inflatedStreams = objects.filter((o) => o.inflated).length;
    const gate = caseGate({ findings });

    const summaryCore = findings.length
      ? `${TOOL_META.title}: ${findings.length} forensic defect${findings.length === 1 ? '' : 's'} across ${objects.length} PDF objects and ${revisions.length} revision${revisions.length === 1 ? '' : 's'} in ${uri}. Release gate FAIL.`
      : `${TOOL_META.title}: clean single-revision PDF (${objects.length} objects, ${totalStreams} stream${totalStreams === 1 ? '' : 's'}) with zero fake redactions, hidden layers, or metadata egress. Release gate PASS.`;

    const metrics = [
      { label: 'PDF objects', value: String(objects.length) },
      { label: 'Revisions (%%EOF)', value: String(revisions.length), tone: revisions.length > 1 ? 'bad' : 'good' },
      { label: 'Ghost text hits', value: String(uniqueGhostHits.length), tone: uniqueGhostHits.length ? 'bad' : 'good' },
      { label: 'Hidden layers / 3 Tr', value: String(ocgLayers.length + uniqueInvisibleOcr.length), tone: ocgLayers.length + uniqueInvisibleOcr.length ? 'warn' : 'good' },
      { label: 'Metadata fields', value: String(metadataEntries.length), tone: metadataEntries.length ? 'warn' : 'good' },
      { label: 'Case gate', value: gate, tone: gate === 'Blocked' ? 'bad' : gate === 'Ready' ? 'good' : 'warn' },
    ];

    const sortedFindings = findings
      .slice()
      .sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity])
      .slice(0, 80);

    const extractedTextLines = [];
    const seenLines = new Set();
    for (let i = 0; i < allTextSpans.length; i += 1) {
      const t = allTextSpans[i].text;
      if (!seenLines.has(t)) {
        seenLines.add(t);
        extractedTextLines.push(t);
      }
    }

    const uniqueOcgTexts = [];
    const seenOcgTextKeys = new Set();
    for (let i = 0; i < allOcgTextSpans.length; i += 1) {
      const ot = allOcgTextSpans[i];
      const ok = `${ot.page}|${ot.ocg}|${ot.text}`;
      if (seenOcgTextKeys.has(ok)) continue;
      seenOcgTextKeys.add(ok);
      uniqueOcgTexts.push(ot);
    }

    return {
      analysisMode: 'pdf-xray',
      sourceUri: uri,
      summary: (`Case ${SPEC.case.id} · ${gate}: ${summaryCore}`).slice(0, 1200),
      metrics,
      findings: sortedFindings,
      artifact: '',
      tags: ['Document security', 'PDF Forensic X-Ray', 'Redaction drift'],
      counts: {
        objects: objects.length,
        streams: totalStreams,
        inflatedStreams,
        compressedSkipped,
        revisions: revisions.length,
        ghostTextHits: uniqueGhostHits.length,
        clippedPages: boxes.filter((b) => b.isClipped).length,
        ocgLayers: ocgLayers.length,
        invisibleOcrSpans: uniqueInvisibleOcr.length,
        metadataFields: metadataEntries.length,
      },
      xray: {
        uri,
        pdfVersion,
        byteLength: rawBytes.length,
        objectCount: objects.length,
        streamCount: totalStreams,
        inflatedStreamCount: inflatedStreams,
        compressedSkipped,
        revisions,
        prevOffsets,
        overwrittenObjIds,
        boxes: boxes.length
          ? boxes
          : [
              {
                page: 1,
                mediaBox: { x0: 0, y0: 0, x1: 612, y1: 792 },
                cropBox: { x0: 0, y0: 0, x1: 612, y1: 792 },
                hasExplicitCropBox: false,
                isClipped: false,
                hiddenAreaPct: 0,
                margins: { left: 0, bottom: 0, right: 0, top: 0 },
                outsideTextCount: 0,
              },
            ],
        blackRects: uniqueBlackRects.slice(0, 80),
        ghostTexts: uniqueGhostHits,
        croppedOutTexts: croppedOutTextSpans.slice(0, 40).map((s) => ({
          page: s.page,
          objId: s.objId,
          maskedText: maskSnippet(s.text, 120),
          byteOffset: s.byteOffset,
        })),
        ocgLayers,
        ocgTexts: uniqueOcgTexts.slice(0, 40).map((s) => ({
          page: s.page,
          objId: s.objId,
          ocg: s.ocg,
          maskedText: maskSnippet(s.text, 120),
          byteOffset: s.byteOffset,
        })),
        invisibleOcrSpans: uniqueInvisibleOcr,
        metadata: metadataEntries,
        extractedTextLines,
      },
      case: Object.assign({}, SPEC.case, { gate }),
    };
  }

  function inspectPdfBytes(bytesInput, sourceUri) {
    const rawBytes = toUint8Array(bytesInput);
    if (!rawBytes || !rawBytes.length) fail('PDF input is empty.');
    if (rawBytes.length > MAX_PDF_BYTES) fail('PDF exceeds 40 MB local browser inspection limit.');
    if (!isPdfBytes(rawBytes)) fail('Input does not contain a valid %PDF- file header.');

    const rawLatin1 = bytesToLatin1(rawBytes);
    const objects = extractPdfObjects(rawLatin1, rawBytes);
    let compressedSkipped = 0;
    for (let i = 0; i < objects.length; i += 1) {
      const obj = objects[i];
      if (obj.hasStream) {
        const decoded = decodeStreamBytesSync(obj);
        if (decoded === null && obj.filters.some((f) => f === '/FlateDecode' || f === '/Fl')) {
          compressedSkipped += 1;
        }
      }
    }
    const expanded = expandObjectStreams(objects);
    return evaluateParsedPdf(rawBytes, rawLatin1, expanded, sourceUri || 'document.pdf', compressedSkipped);
  }

  async function inspectPdfBytesAsync(bytesInput, sourceUri) {
    const rawBytes = toUint8Array(bytesInput);
    if (!rawBytes || !rawBytes.length) fail('PDF input is empty.');
    if (rawBytes.length > MAX_PDF_BYTES) fail('PDF exceeds 40 MB local browser inspection limit.');
    if (!isPdfBytes(rawBytes)) fail('Input does not contain a valid %PDF- file header.');

    const rawLatin1 = bytesToLatin1(rawBytes);
    const objects = extractPdfObjects(rawLatin1, rawBytes);
    let compressedSkipped = 0;
    for (let i = 0; i < objects.length; i += 1) {
      const obj = objects[i];
      if (obj.hasStream) {
        const decoded = await decodeStreamBytesAsync(obj);
        if (decoded === null && obj.filters.some((f) => f === '/FlateDecode' || f === '/Fl')) {
          compressedSkipped += 1;
        }
      }
    }
    const expanded = expandObjectStreams(objects);
    return evaluateParsedPdf(rawBytes, rawLatin1, expanded, sourceUri || 'document.pdf', compressedSkipped);
  }

  /* ---------- Two-PDF Binary Revision Comparison (PDF-XRAY-007 + Full X-Ray) ---------- */
  function compareTwoPdfResults(beforeRes, afterRes) {
    const beforeLines = beforeRes.xray.extractedTextLines || [];
    const afterLines = afterRes.xray.extractedTextLines || [];
    const beforeText = beforeLines.join('\n');
    const afterText = afterLines.join('\n');

    const regressionFindings = [];
    const diffRows = [];

    // 1. Check label: [REDACTED] patterns in baseline PDF reappearing with real values in release PDF
    const redactedLabels = new Map();
    const labelRe = /^([A-Za-z][A-Za-z0-9 _.-]{1,40})\s*[:=]\s*(.+)$/;
    for (let i = 0; i < beforeLines.length; i += 1) {
      const m = labelRe.exec(beforeLines[i].trim());
      if (m && isRedacted(m[2])) {
        redactedLabels.set(m[1].trim().toLowerCase(), { label: m[1].trim(), marker: m[2].trim() });
      }
    }

    const afterLabels = new Map();
    for (let i = 0; i < afterLines.length; i += 1) {
      const m = labelRe.exec(afterLines[i].trim());
      if (m) afterLabels.set(m[1].trim().toLowerCase(), { label: m[1].trim(), value: m[2].trim() });
    }

    for (const [k, prior] of redactedLabels) {
      const curr = afterLabels.get(k);
      if (curr && !isRedacted(curr.value)) {
        const pii = identifierTypes(curr.value);
        regressionFindings.push(
          createFinding(
            'PDF-XRAY-007',
            'critical',
            `PDF revision redaction regressed in "${prior.label}"`,
            `Baseline PDF (${beforeRes.sourceUri}) hid "${prior.label}" (${prior.marker}), but release PDF (${afterRes.sourceUri}) exposes "${maskSnippet(curr.value, 90)}"${pii.length ? ` (${pii.join(', ')})` : ''}.`,
            `T001 · ${beforeRes.sourceUri} -> ${afterRes.sourceUri}`,
            { uri: afterRes.sourceUri, startLine: 1, byteOffset: 0, byteLength: 1 },
          ),
        );
        diffRows.push({
          field: prior.label,
          before: prior.marker,
          after: maskSnippet(curr.value, 80),
          status: 'regressed',
          piiTypes: pii,
        });
      } else if (curr) {
        diffRows.push({
          field: prior.label,
          before: prior.marker,
          after: curr.value,
          status: 'safe-redacted',
          piiTypes: [],
        });
      }
    }

    // 2. Check newly introduced raw PII tokens in release PDF that were absent from baseline PDF
    const beforePiiSet = new Set(extractPiiTokens(beforeText).map((t) => t.value.toLowerCase()));
    const afterPii = extractPiiTokens(afterText);
    const newlyIntroduced = [];
    const seenNew = new Set();
    for (let i = 0; i < afterPii.length; i += 1) {
      const tok = afterPii[i];
      const norm = tok.value.toLowerCase();
      if (!beforePiiSet.has(norm) && !seenNew.has(norm)) {
        seenNew.add(norm);
        newlyIntroduced.push(tok);
      }
    }

    if (newlyIntroduced.length > 0) {
      const types = [...new Set(newlyIntroduced.map((t) => t.type))];
      regressionFindings.push(
        createFinding(
          'PDF-XRAY-007',
          'critical',
          `Release PDF introduced ${newlyIntroduced.length} new raw PII token${newlyIntroduced.length === 1 ? '' : 's'}`,
          `Compared ${beforeRes.sourceUri} against ${afterRes.sourceUri}: release PDF exposes new ${types.join(', ')} (${newlyIntroduced.slice(0, 3).map((t) => maskSnippet(t.value, 40)).join(', ')}).`,
          `T001 · PDF revision diff · ${afterRes.sourceUri}`,
          { uri: afterRes.sourceUri, startLine: 1, byteOffset: 0, byteLength: 1 },
        ),
      );
      for (let i = 0; i < newlyIntroduced.length; i += 1) {
        diffRows.push({
          field: newlyIntroduced[i].type,
          before: '(absent / redacted)',
          after: maskSnippet(newlyIntroduced[i].value, 60),
          status: 'new-pii',
          piiTypes: [newlyIntroduced[i].type],
        });
      }
    }

    const combinedFindings = regressionFindings
      .concat(afterRes.findings)
      .sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity])
      .slice(0, 80);

    const gate = caseGate({ findings: combinedFindings });
    const summaryCore = combinedFindings.length
      ? `${TOOL_META.title} (2-PDF Diff): ${regressionFindings.length} revision regression(s) and ${afterRes.findings.length} structural PDF defect(s) between ${beforeRes.sourceUri} and ${afterRes.sourceUri}. Release gate FAIL.`
      : `${TOOL_META.title} (2-PDF Diff): zero redaction regressions or structural leaks between ${beforeRes.sourceUri} and ${afterRes.sourceUri}. Release gate PASS.`;

    const metrics = [
      { label: 'PDFs compared', value: '2' },
      { label: 'Regressions', value: String(regressionFindings.length), tone: regressionFindings.length ? 'bad' : 'good' },
      { label: 'Structural defects', value: String(afterRes.findings.length), tone: afterRes.findings.length ? 'bad' : 'good' },
      { label: 'Revisions (%%EOF)', value: String(afterRes.xray.revisions.length), tone: afterRes.xray.revisions.length > 1 ? 'bad' : 'good' },
      { label: 'Ghost text hits', value: String(afterRes.xray.ghostTexts.length), tone: afterRes.xray.ghostTexts.length ? 'bad' : 'good' },
      { label: 'Case gate', value: gate, tone: gate === 'Blocked' ? 'bad' : gate === 'Ready' ? 'good' : 'warn' },
    ];

    return Object.assign({}, afterRes, {
      analysisMode: 'pdf-compare',
      summary: (`Case ${SPEC.case.id} · ${gate}: ${summaryCore}`).slice(0, 1200),
      metrics,
      findings: combinedFindings,
      counts: Object.assign({}, afterRes.counts, {
        regressions: regressionFindings.length,
        newIdentifiers: newlyIntroduced.length,
      }),
      comparison: {
        kind: 'pdf',
        beforeUri: beforeRes.sourceUri,
        afterUri: afterRes.sourceUri,
        beforeBytes: beforeRes.xray.byteLength,
        afterBytes: afterRes.xray.byteLength,
        beforeObjects: beforeRes.xray.objectCount,
        afterObjects: afterRes.xray.objectCount,
        rows: diffRows,
      },
      case: Object.assign({}, SPEC.case, { gate }),
    });
  }

  /* ---------- Legacy Key=Value Revision Compare Engine (Preserves 100% verify.mjs & test.cjs Contracts) ---------- */
  function parseRevision(raw, label) {
    if (typeof raw !== 'string') fail(`${label} must be text.`);
    if (!raw.trim()) fail(`${label} is empty.`);
    if (raw.length > MAX_TEXT_INPUT) fail(`${label} is larger than 2 MB.`);
    const pairs = new Map();
    const lines = raw.split(/\r?\n/);
    for (let index = 0; index < lines.length; index += 1) {
      const line = lines[index].trim();
      if (!line || line.startsWith('#')) continue;
      const split = line.indexOf('=');
      if (split < 1) continue;
      const key = line.slice(0, split).trim();
      const value = line.slice(split + 1).trim();
      if (!/^[A-Za-z][A-Za-z0-9_.-]*$/.test(key)) continue;
      pairs.set(key.toLowerCase(), {
        key,
        value,
        line: index + 1,
      });
    }
    if (!pairs.size) fail(`${label} needs at least one field=value line.`);
    return { pairs, lines: lines.length };
  }

  function runTextRevisionCompare(input, options) {
    const uri = (options && options.sourceUri) || 'revision-compare.txt';
    const before = parseRevision(input.before, 'Sanitized baseline');
    const after = parseRevision(input.after, 'Release revision');
    const findings = [];
    const regressions = [];
    const newIdentifiers = [];
    const diffRows = [];
    const union = new Set([...before.pairs.keys(), ...after.pairs.keys()]);
    let redactions = 0;
    let changedFields = 0;

    for (const [key, prior] of before.pairs) {
      if (isRedacted(prior.value)) redactions += 1;
      const current = after.pairs.get(key);
      if (!current) {
        changedFields += 1;
        diffRows.push({ field: prior.key, before: prior.value, after: '(removed)', status: 'removed', piiTypes: [] });
        continue;
      }
      if (prior.value !== current.value) changedFields += 1;
      if (!isRedacted(prior.value) || isRedacted(current.value)) {
        diffRows.push({
          field: prior.key,
          before: prior.value,
          after: current.value,
          status: isRedacted(prior.value) ? 'safe-redacted' : prior.value === current.value ? 'unchanged' : 'changed',
          piiTypes: [],
        });
        continue;
      }

      const types = identifierTypes(current.value);
      const severity = types.length || SENSITIVE_KEY.test(key) ? 'critical' : 'high';
      regressions.push(key);
      diffRows.push({
        field: prior.key,
        before: prior.value,
        after: current.value,
        status: 'regressed',
        piiTypes: types,
      });
      findings.push(
        createFinding(
          'PDF-XRAY-007',
          severity,
          `Redaction regressed in ${prior.key}`,
          `The baseline hid this field (${text(prior.value, 40)}), but the release contains ${JSON.stringify(
            text(current.value, 120),
          )}${types.length ? ` — ${types.join(', ')}` : ''}.`,
          `baseline line ${prior.line} · release line ${current.line}`,
          { uri, startLine: current.line },
        ),
      );
    }

    for (const [key, current] of after.pairs) {
      if (!before.pairs.has(key)) changedFields += 1;
      if (before.pairs.has(key) || isRedacted(current.value)) continue;
      const types = identifierTypes(current.value);
      if (!types.length) {
        diffRows.push({ field: current.key, before: '(absent)', after: current.value, status: 'added', piiTypes: [] });
        continue;
      }
      newIdentifiers.push(...types);
      diffRows.push({ field: current.key, before: '(absent)', after: current.value, status: 'new-pii', piiTypes: types });
      findings.push(
        createFinding(
          'PDF-XRAY-007',
          'critical',
          `New raw identifier in ${current.key}`,
          `This field was not present in the sanitized baseline and now exposes ${types.join(', ')}: ${JSON.stringify(
            text(current.value, 140),
          )}.`,
          `release line ${current.line}`,
          { uri, startLine: current.line },
        ),
      );
    }

    const gate = findings.length ? 'FAIL' : 'PASS';
    const summaryCore = findings.length
      ? `${SPEC.name}: ${regressions.length} redaction regression${
          regressions.length === 1 ? '' : 's'
        } and ${newIdentifiers.length} new raw identifier type${
          newIdentifiers.length === 1 ? '' : 's'
        } across ${union.size} revision field${union.size === 1 ? '' : 's'}. Release gate ${gate}.`
      : `${SPEC.name}: no redaction drift or new raw identifiers across ${union.size} revision field${
          union.size === 1 ? '' : 's'
        }. Release gate PASS.`;

    const sortedFindings = findings
      .slice()
      .sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity])
      .slice(0, 80);

    const caseGateVal = caseGate({ findings: sortedFindings });
    const metrics = [
      { label: 'Fields compared', value: String(union.size) },
      { label: 'Regressions', value: String(regressions.length), tone: regressions.length ? 'bad' : 'good' },
      { label: 'New identifiers', value: String(newIdentifiers.length), tone: newIdentifiers.length ? 'warn' : 'good' },
      { label: 'Release gate', value: gate, tone: findings.length ? 'bad' : 'good' },
      { label: 'Changed fields', value: String(changedFields) },
      { label: 'Case gate', value: caseGateVal, tone: caseGateVal === 'Blocked' ? 'bad' : caseGateVal === 'Ready' ? 'good' : 'warn' },
    ];

    return {
      analysisMode: 'compare',
      sourceUri: uri,
      summary: (`Case ${SPEC.case.id} · ${caseGateVal}: ${summaryCore}`).slice(0, 1200),
      metrics,
      findings: sortedFindings,
      artifact: '',
      tags: ['Document security', 'Redaction drift'],
      counts: {
        baselineFields: before.pairs.size,
        releaseFields: after.pairs.size,
        redactedBaselineFields: redactions,
        regressions: regressions.length,
        newIdentifiers: newIdentifiers.length,
      },
      comparison: {
        kind: 'text',
        beforeUri: 'Sanitized baseline',
        afterUri: 'Release revision',
        rows: diffRows,
      },
      case: Object.assign({}, SPEC.case, { gate: caseGateVal }),
    };
  }

  /* ---------- External Format Parser ---------- */
  function parseExternalFormat(raw, filename) {
    const name = String(filename || '');
    const lower = name.toLowerCase();

    if (raw instanceof Uint8Array || raw instanceof ArrayBuffer || ArrayBuffer.isView(raw)) {
      const bytes = toUint8Array(raw);
      if (isPdfBytes(bytes) || lower.endsWith('.pdf')) {
        return { kind: 'pdf-binary', bytes, filename: name || 'document.pdf' };
      }
      const decoded = new TextDecoder('utf-8').decode(bytes);
      return parseExternalFormat(decoded, name);
    }

    if (typeof raw === 'string') {
      if (isPdfString(raw)) {
        return { kind: 'pdf-binary', bytes: latin1ToBytes(raw), filename: name || 'document.pdf' };
      }
      const trimmed = raw.trim();
      if (trimmed.startsWith('{')) {
        try {
          const parsed = JSON.parse(trimmed);
          if (parsed && parsed.appId && parsed.input && typeof parsed.input === 'object') {
            return { kind: 'sample-json', payload: parsed.input, filename: name || 'sample.json' };
          }
          if (parsed && typeof parsed.before === 'string' && typeof parsed.after === 'string') {
            return { kind: 'compare-json', payload: parsed, filename: name || 'revision-compare.json' };
          }
        } catch (_) {
          // Fall through to text
        }
      }
      return { kind: 'revision-text', text: raw, filename: name || 'revision.txt' };
    }

    if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
      if (raw.before != null && raw.after != null) {
        return { kind: 'compare-object', payload: raw, filename: name || 'revision-compare.txt' };
      }
    }

    return { kind: 'unknown', payload: raw, filename: name };
  }

  /* ---------- Case Gate, SPEC, & Synchronous run() Entrypoint ---------- */
  function caseGate(result) {
    const findings = Array.isArray(result.findings) ? result.findings : [];
    if (findings.some((item) => item.severity === 'critical')) return 'Blocked';
    if (findings.some((item) => item.severity === 'high')) return 'Review required';
    if (findings.some((item) => item.severity === 'medium')) return 'Review';
    return 'Ready';
  }

  const SPEC = {
    id: 'T001',
    slug: 'redaction-drift',
    name: 'Redaction Drift',
    displayTitle: 'PDF Forensic X-Ray & Redaction Auditor',
    category: 'doc-security',
    categoryLabel: 'Document security',
    accent: '#38bdf8',
    tier: 'elite',
    score: 95,
    auditMeta: {
      wave: 2,
      scoreBreakdown: {
        problemWedge: 19,
        domainEngine: 20,
        actionableOutput: 19,
        validationSecurity: 19,
        isolatedE2EProof: 18,
      },
    },
    stars: '4.9',
    weeks: 2,
    risk: 1,
    absorbs: ['T002', 'T003', 'T007', 'T008', 'T014', 'T016', 'T017'],
    problem: 'A clean redaction regresses in a later revision or hides live text, prior %%EOF history, CropBox margins, OCG layers, 3 Tr OCR text, or XMP metadata inside the PDF bytes',
    solution: 'Performs byte-level PDF structural X-Ray (including FlateDecode inflation) and revision diffing to flag every fake redaction, incremental leak, and reintroduced identifier',
    gap: 'Linters check one flattened text view instead of raw PDF object streams, incremental trailers, and revision chains',
    mode: 'compare',
    modeLabel: 'PDF Forensic X-Ray & Redaction Drift',
    schemaLabel: 'Binary .pdf or revision pair',
    compareLabels: ['Sanitized baseline', 'Release revision'],
    workflow: [
      'Drop 1 raw .pdf for full structural X-Ray, drop 2 .pdf files for revision diff, or compare baseline/release field=value revisions.',
      'Inflate /FlateDecode streams locally and scan black-rect overlays, %%EOF trailers, /CropBox margins, /OCG layers, 3 Tr OCR spans, and /Info + XMP metadata.',
      'Inspect the Byte-Offset Revision Map, /MediaBox vs /CropBox diagram, and Ghost Text ledger.',
      'Export OASIS SARIF 2.1.0, PR Markdown, or a JSON receipt with zero network egress.',
    ],
    inputHint:
      'Drop binary .pdf files directly into the Lightbox, or compare one key=value pair per line. [REDACTED], ***, <redacted>, WITHHELD, --- and empty values count as redactions.',
    artifactSections: ['PDF Structural X-Ray', 'Ghost Text & Metadata', 'Release Decision'],
    version: TOOL_META.version,
    sample: LEGACY_SAMPLE,
    presets: [
      {
        id: 'defective-pdf',
        label: 'Real Binary Defective .pdf (Fake Redaction + 2x %%EOF + CropBox + OCG + 3 Tr)',
        shortLabel: 'Defective .pdf (All 6 Faults)',
        kind: 'pdf-binary',
        builder: 'defective',
        filename: 'defective-redaction-sample.pdf',
      },
      {
        id: 'clean-pdf',
        label: 'Clean Flattened .pdf (Ready)',
        shortLabel: 'Clean Flattened .pdf',
        kind: 'pdf-binary',
        builder: 'clean',
        filename: 'clean-flattened-release.pdf',
      },
      {
        id: 'revision-compare',
        label: 'Revision Redaction Regression (Before vs After)',
        shortLabel: 'Revision Regression Diff',
        kind: 'compare',
        filename: 'atlas-disclosure-diff.txt',
        input: LEGACY_SAMPLE,
      },
      {
        id: 'metadata-layer-pdf',
        label: 'Metadata & Hidden Layer .pdf',
        shortLabel: 'Metadata & Hidden Layer .pdf',
        kind: 'pdf-binary',
        builder: 'metadata-ocg',
        filename: 'board-memo-hidden-layers.pdf',
      },
    ],
    case: {
      id: 'CASE-T001',
      name: 'Redaction Drift',
      failure: 'A clean redaction regresses in a later revision and leaks again',
      objective: 'Re-checks each document revision and flags reintroduced hidden text',
      gap: 'Linters check one file, not a revision chain',
      acceptance: [
        'Evidence exists for the stated objective: Re-checks each document revision and flags reintroduced hidden text',
        'The open gap has an owner and a closure decision: Linters check one file, not a revision chain',
        'The exported result is reviewed and signed off by a human owner.',
      ],
    },
    riskNote:
      '100% air-gapped local forensic inspection. Byte-level checks catch vector overlays, incremental trailers, CropBox leaks, OCG layers, 3 Tr text, and metadata locally; review exported SARIF before legal sign-off.',
  };

  function run(input, options) {
    const opts = options && typeof options === 'object' ? options : {};
    if (input == null) {
      fail('Provide both the sanitized baseline and the release revision, or a binary %PDF document.');
    }

    if (input instanceof Uint8Array || input instanceof ArrayBuffer || ArrayBuffer.isView(input)) {
      return inspectPdfBytes(toUint8Array(input), opts.sourceUri || 'document.pdf');
    }

    if (typeof input === 'string') {
      if (!input.trim()) {
        fail('Input is empty. Provide both the sanitized baseline and release revision, or a %PDF document.');
      }
      if (isPdfString(input)) {
        return inspectPdfBytes(latin1ToBytes(input), opts.sourceUri || 'document.pdf');
      }
      const parsed = parseExternalFormat(input, opts.sourceUri);
      if (parsed.kind === 'sample-json' || parsed.kind === 'compare-json') {
        return runTextRevisionCompare(parsed.payload, opts);
      }
      fail('Provide both the sanitized baseline and the release revision, or a valid %PDF document.');
    }

    if (typeof input === 'object' && !Array.isArray(input)) {
      const beforeIsPdf =
        input.before instanceof Uint8Array ||
        input.before instanceof ArrayBuffer ||
        ArrayBuffer.isView(input.before) ||
        isPdfString(input.before);
      const afterIsPdf =
        input.after instanceof Uint8Array ||
        input.after instanceof ArrayBuffer ||
        ArrayBuffer.isView(input.after) ||
        isPdfString(input.after);

      if (beforeIsPdf && afterIsPdf) {
        const bRes = inspectPdfBytes(toUint8Array(input.before), opts.beforeUri || 'baseline.pdf');
        const aRes = inspectPdfBytes(toUint8Array(input.after), opts.afterUri || 'release.pdf');
        return compareTwoPdfResults(bRes, aRes);
      }
      return runTextRevisionCompare(input, opts);
    }

    fail('Provide both the sanitized baseline and the release revision.');
  }

  /* ---------- SARIF 2.1.0 & PR Markdown Exporters ---------- */
  function findingsToDiagnostics(findings, defaultUri) {
    return (findings || []).map((f, idx) => {
      const rawSev = String(f.severity || 'medium').toLowerCase();
      const severity =
        rawSev === 'critical' || rawSev === 'high' || rawSev === 'error'
          ? 'error'
          : rawSev === 'low' || rawSev === 'info' || rawSev === 'note'
            ? 'note'
            : 'warning';
      const diag = {
        ruleId: f.ruleId || `PDF-XRAY-${String(idx + 1).padStart(3, '0')}`,
        title: f.title || 'PDF Forensic X-Ray finding',
        severity,
        rawSeverity: rawSev,
        uri: f.uri || defaultUri || 'document.pdf',
        startLine: Number.isInteger(f.startLine) && f.startLine > 0 ? f.startLine : 1,
        message: f.detail || f.message || f.title || 'Forensic redaction issue detected.',
        fixPatch: f.fixPatch || null,
      };
      if (Number.isInteger(f.byteOffset) && f.byteOffset >= 0) {
        diag.byteOffset = f.byteOffset;
        diag.byteLength = Number.isInteger(f.byteLength) && f.byteLength > 0 ? f.byteLength : 1;
      }
      return diag;
    });
  }

  function resolveDiagnostics(result, sourceUri) {
    const uri = sourceUri || (result && result.sourceUri) || 'document.pdf';
    if (result && Array.isArray(result.diagnostics) && result.summary && typeof result.summary === 'object') {
      return {
        diagnostics: result.diagnostics,
        status: result.summary.status || (result.diagnostics.length ? 'fail' : 'pass'),
        summaryText: result.summary.text || '',
        uri,
      };
    }
    const diags = findingsToDiagnostics((result && result.findings) || [], uri);
    const hasErr = diags.some((d) => d.severity === 'error');
    const gate = String((result && result.case && result.case.gate) || '').toLowerCase();
    return {
      diagnostics: diags,
      status: hasErr || gate === 'blocked' || gate === 'review required' ? 'fail' : 'pass',
      summaryText: (result && typeof result.summary === 'string' && result.summary) || '',
      uri,
    };
  }

  function toSarif(result, sourceUri) {
    const resolved = resolveDiagnostics(result, sourceUri);
    const rulesMap = new Map();

    for (let i = 0; i < resolved.diagnostics.length; i += 1) {
      const d = resolved.diagnostics[i];
      if (!rulesMap.has(d.ruleId)) {
        const meta = RULE_CATALOG[d.ruleId];
        rulesMap.set(d.ruleId, {
          id: d.ruleId,
          name: (meta && meta.name) || d.title || d.ruleId,
          shortDescription: { text: (meta && meta.shortDescription) || d.title || d.ruleId },
          help: { text: d.fixPatch ? `Remediation: ${d.fixPatch}` : d.message },
          properties: {
            tags: ['security', 'pdf-forensics', 'redaction', (meta && meta.absorbed) || 'T001'],
          },
        });
      }
    }

    return {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: `@navigatorslab/${TOOL_META.id.toLowerCase()}-${TOOL_META.slug}`,
              version: TOOL_META.version,
              informationUri: 'https://navigatorslab.com/#catalog',
              rules: [...rulesMap.values()],
            },
          },
          results: resolved.diagnostics.map((d) => {
            const region = { startLine: Math.max(1, d.startLine || 1) };
            if (d.byteOffset !== undefined) {
              region.byteOffset = d.byteOffset;
              region.byteLength = d.byteLength || 1;
            }
            return {
              ruleId: d.ruleId,
              level: d.severity === 'error' ? 'error' : d.severity === 'warning' ? 'warning' : 'note',
              message: { text: d.message },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: d.uri || resolved.uri },
                    region,
                  },
                },
              ],
            };
          }),
        },
      ],
    };
  }

  function escapeMdCell(val) {
    return String(val == null ? '' : val)
      .replace(/\r?\n/g, ' ')
      .replace(/\|/g, '\\|')
      .trim();
  }

  function toMarkdown(result, sourceUri) {
    const resolved = resolveDiagnostics(result, sourceUri);
    const statusLabel = resolved.status.toUpperCase();
    const lines = [`### ${TOOL_META.id} · ${TOOL_META.title} (${statusLabel})`];
    if (resolved.summaryText) {
      lines.push('');
      lines.push(`> ${resolved.summaryText}`);
    }
    lines.push('');
    lines.push('| Severity | Rule | Location | Finding |');
    lines.push('| :--- | :--- | :--- | :--- |');
    if (!resolved.diagnostics.length) {
      lines.push(
        `| \`PASS\` | \`-\` | \`${escapeMdCell(resolved.uri)}\` | Zero redaction breaches, hidden layers, or metadata egress detected. |`,
      );
    } else {
      const slice = resolved.diagnostics.slice(0, 40);
      for (let i = 0; i < slice.length; i += 1) {
        const d = slice[i];
        const loc =
          d.byteOffset !== undefined
            ? `${d.uri || resolved.uri}:L${Math.max(1, d.startLine || 1)}@${d.byteOffset}B`
            : `${d.uri || resolved.uri}:${Math.max(1, d.startLine || 1)}`;
        lines.push(
          `| \`${String(d.rawSeverity || d.severity || 'note').toUpperCase()}\` | \`${escapeMdCell(d.ruleId)}\` | \`${escapeMdCell(loc)}\` | ${escapeMdCell(d.message)} |`,
        );
      }
    }
    return lines.join('\n');
  }

  /* ---------- Async Dual-Runtime Artifact Analyzer (Supports 1 or 2 PDFs + FlateDecode + sample.json) ---------- */
  async function readArtifactBytes(item) {
    if (item instanceof Uint8Array || item instanceof ArrayBuffer || ArrayBuffer.isView(item)) {
      return toUint8Array(item);
    }
    if (item && item.bytes != null) return toUint8Array(item.bytes);
    if (item && item.blob != null && typeof item.blob.arrayBuffer === 'function') {
      return new Uint8Array(await item.blob.arrayBuffer());
    }
    if (item && typeof item.text === 'string') return latin1ToBytes(item.text);
    return null;
  }

  function wrapAnalysisEnvelope(legacyResult, sourceUri, durationMs) {
    const diagnostics = findingsToDiagnostics(legacyResult.findings, sourceUri);
    const errorCount = diagnostics.filter((d) => d.severity === 'error').length;
    const warningCount = diagnostics.filter((d) => d.severity === 'warning').length;
    const noteCount = diagnostics.length - errorCount - warningCount;
    const gate = String((legacyResult.case && legacyResult.case.gate) || '').toLowerCase();
    const status = errorCount > 0 || gate === 'blocked' ? 'fail' : 'pass';

    return {
      summary: {
        status,
        errorCount,
        warningCount,
        noteCount,
        durationMs,
        text: legacyResult.summary,
      },
      diagnostics,
      visualModel: {
        metrics: legacyResult.metrics,
        case: legacyResult.case,
        analysisMode: legacyResult.analysisMode,
        xray: legacyResult.xray || null,
        comparison: legacyResult.comparison || null,
      },
      legacyResult,
    };
  }

  async function analyzeArtifact(files, options) {
    const t0 = nowMs();
    const opts = options && typeof options === 'object' ? options : {};
    const list = Array.isArray(files) ? files : files ? [files] : [];
    if (!list.length) fail('Provide at least one .pdf, .json, or revision .txt artifact.');

    // Normalize items
    const resolvedItems = [];
    for (let i = 0; i < list.length; i += 1) {
      const item = list[i];
      if (item instanceof Uint8Array || item instanceof ArrayBuffer || ArrayBuffer.isView(item)) {
        const bytes = toUint8Array(item);
        resolvedItems.push({
          name: opts.sourceUri || (list.length > 1 ? `revision-${i + 1}.pdf` : 'document.pdf'),
          bytes,
          isPdf: isPdfBytes(bytes),
        });
      } else {
        const name = String((item && item.name) || (list.length > 1 ? `artifact-${i + 1}` : 'artifact'));
        const bytes = await readArtifactBytes(item);
        if (!bytes) fail(`Artifact "${name}" missing bytes, blob, or text.`);
        const isPdf = isPdfBytes(bytes) || name.toLowerCase().endsWith('.pdf');
        resolvedItems.push({ name, bytes, isPdf, rawText: item && typeof item.text === 'string' ? item.text : null });
      }
    }

    let legacyResult;
    let primaryUri = opts.sourceUri || resolvedItems[resolvedItems.length - 1].name;

    if (resolvedItems.length >= 2 && resolvedItems[0].isPdf && resolvedItems[1].isPdf) {
      const beforeRes = await inspectPdfBytesAsync(resolvedItems[0].bytes, resolvedItems[0].name);
      const afterRes = await inspectPdfBytesAsync(resolvedItems[1].bytes, resolvedItems[1].name);
      legacyResult = compareTwoPdfResults(beforeRes, afterRes);
      primaryUri = resolvedItems[1].name;
    } else if (resolvedItems.length === 1 && resolvedItems[0].isPdf) {
      legacyResult = await inspectPdfBytesAsync(resolvedItems[0].bytes, opts.sourceUri || resolvedItems[0].name);
      primaryUri = opts.sourceUri || resolvedItems[0].name;
    } else if (resolvedItems.length >= 2) {
      const beforeText = resolvedItems[0].rawText || new TextDecoder('utf-8').decode(resolvedItems[0].bytes);
      const afterText = resolvedItems[1].rawText || new TextDecoder('utf-8').decode(resolvedItems[1].bytes);
      legacyResult = runTextRevisionCompare(
        { before: beforeText, after: afterText },
        { sourceUri: resolvedItems[1].name },
      );
      primaryUri = resolvedItems[1].name;
    } else {
      const rawText = resolvedItems[0].rawText || new TextDecoder('utf-8').decode(resolvedItems[0].bytes);
      const parsed = parseExternalFormat(rawText, resolvedItems[0].name);
      if (parsed.kind === 'pdf-binary') {
        legacyResult = await inspectPdfBytesAsync(parsed.bytes, resolvedItems[0].name);
      } else if (parsed.kind === 'sample-json' || parsed.kind === 'compare-json') {
        legacyResult = runTextRevisionCompare(parsed.payload, { sourceUri: resolvedItems[0].name });
      } else {
        fail('Provide a valid .pdf binary file, two revision files, or a sample.json revision pair.');
      }
      primaryUri = resolvedItems[0].name;
    }

    const durationMs = Math.max(0, Math.round(nowMs() - t0));
    return wrapAnalysisEnvelope(legacyResult, primaryUri, durationMs);
  }

  return {
    TOOL_META,
    SPEC,
    RULE_CATALOG,
    run,
    parseExternalFormat,
    inspectPdfBytes,
    inspectPdfBytesAsync,
    buildDemoDefectivePdfBytes,
    buildDemoCleanPdfBytes,
    buildDemoMetadataLayerPdfBytes,
    analyzeArtifact,
    toSarif,
    toMarkdown,
    version: TOOL_META.version,
  };
});

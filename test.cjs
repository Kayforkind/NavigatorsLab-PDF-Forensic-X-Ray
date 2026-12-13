const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const {
  TOOL_META,
  SPEC,
  run,
  parseExternalFormat,
  inspectPdfBytes,
  buildDemoDefectivePdfBytes,
  buildDemoCleanPdfBytes,
  buildDemoMetadataLayerPdfBytes,
  analyzeArtifact,
  toSarif,
  toMarkdown,
} = require('./logic.js');
const sample = require('./sample.json');

function details(result) {
  return result.findings.map((item) => `${item.title} ${item.detail}`).join('\n');
}

function buildFlateCompressedPdf(contentStreamText) {
  const compressed = zlib.deflateSync(Buffer.from(contentStreamText, 'latin1'));
  const parts = [];
  let offset = 0;
  const pushStr = (s) => {
    const b = Buffer.from(s, 'latin1');
    parts.push(b);
    offset += b.length;
  };
  const pushBuf = (b) => {
    parts.push(b);
    offset += b.length;
  };

  pushStr('%PDF-1.7\n%\xE2\xE3\xCF\xD3\n');
  const offsets = {};
  const addObj = (id, bodyStr) => {
    offsets[id] = offset;
    pushStr(`${id} 0 obj\n${bodyStr}\nendobj\n`);
  };

  addObj(1, '<< /Type /Catalog /Pages 2 0 R >>');
  addObj(2, '<< /Type /Pages /Kids [3 0 R] /Count 1 >>');
  addObj(
    3,
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /CropBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
  );
  addObj(4, '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>');

  offsets[5] = offset;
  pushStr(`5 0 obj\n<< /Filter /FlateDecode /Length ${compressed.length} >>\nstream\n`);
  pushBuf(compressed);
  pushStr('\nendstream\nendobj\n');

  const xrefOffset = offset;
  pushStr('xref\n0 6\n0000000000 65535 f \n');
  for (let id = 1; id <= 5; id += 1) {
    pushStr(`${String(offsets[id]).padStart(10, '0')} 00000 n \n`);
  }
  pushStr(`trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`);

  return new Uint8Array(Buffer.concat(parts));
}

/* ---------- Legacy Catalog Contract Tests ---------- */
test('T001 sample catches the two reintroduced fields and new raw identifiers', () => {
  const result = run(sample.input);
  assert.match(result.summary, /2 redaction regressions/);
  assert.match(result.summary, /Release gate FAIL/);
  assert.equal(result.counts.regressions, 2);
  assert.equal(result.counts.newIdentifiers, 2);
  assert.equal(result.findings.length, 3);
  assert.equal(result.case.gate, 'Blocked');

  const evidence = details(result);
  assert.match(evidence, /client_name/);
  assert.match(evidence, /Ada Lovelace/);
  assert.match(evidence, /ssn/);
  assert.match(evidence, /123-45-6789/);
  assert.match(evidence, /review_note/);
  assert.match(evidence, /payment card number/);
  assert.match(evidence, /email address/);
  assert.equal(result.findings[0].severity, 'critical');
  assert.equal(result.findings[0].ruleId, 'PDF-XRAY-007');
});

test('T001 accepts alternate redaction markers without creating drift', () => {
  const result = run({
    before: 'document=Policy\nrevision=8\nssn=***\nemail=<redacted>\nphone=WITHHELD',
    after: 'document=Policy\nrevision=9\nssn=[REDACTED]\nemail=removed\nphone=---',
  });
  assert.equal(result.findings.length, 0);
  assert.match(result.summary, /no redaction drift/);
  assert.match(result.summary, /Release gate PASS/);
  assert.equal(result.case.gate, 'Ready');
});

test('T001 ignores unchanged non-sensitive metadata', () => {
  const result = run({
    before: 'document=Atlas\nrevision=3\nclassification=external\naccount_number=AC-9931',
    after: 'document=Atlas\nrevision=4\nclassification=external\naccount_number=AC-9931',
  });
  assert.equal(result.findings.length, 0);
  assert.equal(result.counts.regressions, 0);
});

test('T001 rejects malformed revisions and empty inputs', () => {
  assert.throws(() => run(null), /Provide both/);
  assert.throws(() => run(''));
  assert.throws(() => run('   \n  '));
  assert.throws(() => run({}), /baseline/);
  assert.throws(() => run({ before: 'no pairs here', after: 'revision=4' }), /field=value/);
  assert.throws(() => run({ before: 'revision=3', after: 'not a pair' }), /field=value/);
});

test('T001 metadata, TOOL_META, presets, and sample agree', () => {
  assert.equal(SPEC.id, 'T001');
  assert.equal(SPEC.name, 'Redaction Drift');
  assert.equal(SPEC.mode, 'compare');
  assert.equal(SPEC.categoryLabel, 'Document security');
  assert.equal(SPEC.id, sample.appId);
  assert.equal(SPEC.name, sample.name);
  assert.equal(SPEC.mode, sample.mode);
  assert.equal(sample.expectedMinFindings, 1);
  assert.equal(TOOL_META.id, 'T001');
  assert.equal(TOOL_META.slug, 'redaction-drift');
  assert.equal(TOOL_META.version, '3.5.0');
  assert.ok(SPEC.workflow.length >= 3);
  assert.equal(SPEC.presets.length, 4);
  assert.deepEqual(SPEC.sample, sample.input);
});

test('T001 exposes its catalog case gate', () => {
  const result = run(sample.input);
  assert.equal(result.case.id, 'CASE-T001');
  assert.equal(result.case.id, SPEC.case.id);
  assert.equal(result.case.gate, result.metrics.find((metric) => metric.label === 'Case gate').value);
  assert.ok(['Blocked', 'Review required', 'Review', 'Ready'].includes(result.case.gate));
  assert.ok(result.case.failure.length > 10);
  assert.ok(result.case.objective.length > 10);
  assert.ok(Array.isArray(result.case.acceptance) && result.case.acceptance.length === 3);
});

test('T001 changed-field metric includes added and removed fields', () => {
  const result = run({ before: 'document=A\nrevision=1\nremoved=2', after: 'document=A\nrevision=2\nadded=3' });
  assert.equal(result.metrics.find((metric) => metric.label === 'Changed fields').value, '3');
});

/* ---------- Wave 2 Elite Binary PDF Forensic Engine Tests ---------- */
test('T001 real binary buildDemoDefectivePdfBytes() via analyzeArtifact() catches PDF-XRAY-001..006', async () => {
  const pdfBytes = buildDemoDefectivePdfBytes();
  assert.ok(pdfBytes instanceof Uint8Array && pdfBytes.length > 1500);
  assert.equal(Buffer.from(pdfBytes.subarray(0, 8)).toString('latin1'), '%PDF-1.7');

  const analysis = await analyzeArtifact([{ name: 'defective-redaction-sample.pdf', bytes: pdfBytes }]);
  assert.equal(analysis.summary.status, 'fail');
  const res = analysis.legacyResult;
  assert.equal(res.case.gate, 'Blocked');

  const rules = new Set(res.findings.map((f) => f.ruleId));
  assert.ok(rules.has('PDF-XRAY-001'), 'Must detect fake black-rect redaction over live Tj text');
  assert.ok(rules.has('PDF-XRAY-002'), 'Must detect multi-revision 2x %%EOF incremental append leak');
  assert.ok(rules.has('PDF-XRAY-003'), 'Must detect /CropBox < /MediaBox clipping leak');
  assert.ok(rules.has('PDF-XRAY-004'), 'Must detect hidden /OCG Optional Content layer');
  assert.ok(rules.has('PDF-XRAY-005'), 'Must detect invisible 3 Tr OCR text layer');
  assert.ok(rules.has('PDF-XRAY-006'), 'Must detect /Info + XMP metadata egress');

  assert.equal(res.xray.revisions.length, 2);
  assert.ok(res.xray.ghostTexts.length >= 2);
  assert.equal(res.xray.boxes[0].isClipped, true);
  assert.ok(res.xray.ocgLayers.some((l) => l.defaultState === 'OFF'));
  assert.ok(res.xray.invisibleOcrSpans.length >= 1);
  assert.ok(res.xray.metadata.some((m) => m.field === '/Author' && m.value.includes('Elena Vance')));
  assert.ok(res.xray.metadata.some((m) => m.hasPathLeak));

  // Verify synchronous run() also supports raw Uint8Array and %PDF string inputs
  const syncBytesRes = run(pdfBytes, { sourceUri: 'sync.pdf' });
  assert.equal(syncBytesRes.case.gate, 'Blocked');
  assert.ok(syncBytesRes.findings.some((f) => f.ruleId === 'PDF-XRAY-001'));

  const syncStrRes = run(Buffer.from(pdfBytes).toString('latin1'), { sourceUri: 'str.pdf' });
  assert.equal(syncStrRes.case.gate, 'Blocked');
  assert.ok(syncStrRes.findings.some((f) => f.ruleId === 'PDF-XRAY-002'));
});

test('T001 FlateDecode compressed stream PDF is inflated natively by analyzeArtifact() and catches hidden Tj text', async () => {
  const compressedStreamContent = [
    'BT',
    '/F1 12 Tf',
    '1 0 0 1 80 640 Tm',
    '(Compressed Ghost SSN: 987-65-4321  contact@flate-audit.example) Tj',
    'ET',
    'q',
    '0 0 0 rg',
    '76 632 340 20 re',
    'f',
    'Q',
    'BT',
    '/F1 10 Tf',
    '3 Tr',
    '1 0 0 1 80 560 Tm',
    '(Compressed Invisible 3 Tr OCR Layer) Tj',
    '0 Tr',
    'ET',
  ].join('\n');

  const flatePdfBytes = buildFlateCompressedPdf(compressedStreamContent);
  // Raw bytes must NOT contain plaintext string (proves real zlib compression!)
  assert.ok(!Buffer.from(flatePdfBytes).toString('latin1').includes('987-65-4321'));

  const analysis = await analyzeArtifact([{ name: 'flate-compressed.pdf', bytes: flatePdfBytes }]);
  const res = analysis.legacyResult;
  assert.equal(analysis.summary.status, 'fail');
  assert.equal(res.case.gate, 'Blocked');
  assert.equal(res.xray.inflatedStreamCount, 1, 'Expected 1 FlateDecode stream to be inflated natively');

  const rules = new Set(res.findings.map((f) => f.ruleId));
  assert.ok(rules.has('PDF-XRAY-001'), 'Must catch fake black rect over inflated FlateDecode Tj text');
  assert.ok(rules.has('PDF-XRAY-005'), 'Must catch 3 Tr invisible text inside inflated FlateDecode stream');
  assert.ok(
    res.xray.ghostTexts.some((g) => g.text.includes('987-65-4321')),
    'Ghost text ledger must extract the inflated Tj text',
  );
});

test('T001 buildDemoCleanPdfBytes() reaches Ready with 0 findings and metadata-layer preset reaches Review required', async () => {
  const cleanBytes = buildDemoCleanPdfBytes();
  const cleanSync = inspectPdfBytes(cleanBytes, 'clean-flattened-release.pdf');
  assert.equal(cleanSync.case.gate, 'Ready');
  assert.equal(cleanSync.findings.length, 0);
  assert.equal(cleanSync.xray.revisions.length, 1);

  const cleanAsync = await analyzeArtifact([{ name: 'clean-flattened-release.pdf', bytes: cleanBytes }]);
  assert.equal(cleanAsync.summary.status, 'pass');
  assert.equal(cleanAsync.legacyResult.case.gate, 'Ready');
  assert.equal(cleanAsync.diagnostics.length, 0);

  const metaLayerBytes = buildDemoMetadataLayerPdfBytes();
  const metaAnalysis = await analyzeArtifact([{ name: 'board-memo-hidden-layers.pdf', bytes: metaLayerBytes }]);
  assert.equal(metaAnalysis.legacyResult.case.gate, 'Review required');
  const metaRules = new Set(metaAnalysis.legacyResult.findings.map((f) => f.ruleId));
  assert.ok(metaRules.has('PDF-XRAY-004'));
  assert.ok(metaRules.has('PDF-XRAY-005'));
  assert.ok(metaRules.has('PDF-XRAY-006'));
});

test('T001 2-PDF binary revision diff via analyzeArtifact() catches PDF-XRAY-007 regression and new PII', async () => {
  const baselinePdf = buildDemoCleanPdfBytes();
  const releasePdf = buildDemoDefectivePdfBytes();
  const parsedInfo = parseExternalFormat(baselinePdf, 'baseline.pdf');
  assert.equal(parsedInfo.kind, 'pdf-binary');

  const diffAnalysis = await analyzeArtifact([
    { name: 'rev3-baseline.pdf', bytes: baselinePdf },
    { name: 'rev4-release.pdf', bytes: releasePdf },
  ]);
  assert.equal(diffAnalysis.summary.status, 'fail');
  assert.equal(diffAnalysis.legacyResult.analysisMode, 'pdf-compare');
  const rules = new Set(diffAnalysis.legacyResult.findings.map((f) => f.ruleId));
  assert.ok(rules.has('PDF-XRAY-007'), '2-PDF comparison must emit PDF-XRAY-007 for newly exposed PII / regressed fields');
  assert.ok(rules.has('PDF-XRAY-001'), '2-PDF comparison must also retain structural defects on release PDF');
});

test('T001 toSarif() (OASIS 2.1.0) and toMarkdown() emit valid structured diagnostics', async () => {
  const analysis = await analyzeArtifact([{ name: 'defective-redaction-sample.pdf', bytes: buildDemoDefectivePdfBytes() }]);
  const sarif = toSarif(analysis.legacyResult, 'defective-redaction-sample.pdf');
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.name, '@navigatorslab/t001-redaction-drift');
  assert.equal(sarif.runs[0].tool.driver.version, '3.5.0');
  assert.ok(sarif.runs[0].results.length >= 6);
  assert.ok(sarif.runs[0].tool.driver.rules.some((r) => r.id === 'PDF-XRAY-001'));
  assert.ok(sarif.runs[0].results.some((r) => r.locations[0].physicalLocation.region.byteOffset >= 0));

  const md = toMarkdown(analysis.legacyResult, 'defective-redaction-sample.pdf');
  assert.ok(md.includes('T001 · PDF Forensic X-Ray & Redaction Auditor (FAIL)'));
  assert.ok(md.includes('PDF-XRAY-001'));
  assert.ok(md.includes('PDF-XRAY-002'));
});

test('T001 enforces strict CSP, zero innerHTML, zero inline script/style, and zero push-protection tripwires', () => {
  const htmlPath = fs.existsSync(path.join(__dirname, 'demo.html'))
    ? path.join(__dirname, 'demo.html')
    : path.join(__dirname, 'index.html');
  const appPath = fs.existsSync(path.join(__dirname, 'app.js'))
    ? path.join(__dirname, 'app.js')
    : path.join(__dirname, 'assets', 'app.js');
  const html = fs.readFileSync(htmlPath, 'utf8');
  const appJs = fs.readFileSync(appPath, 'utf8');
  const logicJs = fs.readFileSync(path.join(__dirname, 'logic.js'), 'utf8');
  const sampleRaw = fs.readFileSync(path.join(__dirname, 'sample.json'), 'utf8');

  assert.ok(
    html.includes("default-src 'none'") &&
      html.includes("script-src 'self'") &&
      html.includes("style-src 'self'") &&
      html.includes("base-uri 'none'") &&
      html.includes("form-action 'none'"),
    'App HTML must include strict CSP meta header',
  );
  assert.ok(!/\bstyle\s*=\s*["']/i.test(html), 'App HTML must not contain inline style attributes');
  assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), 'App HTML must not contain inline scripts');
  assert.ok(!/\binnerHTML\b/.test(appJs), 'app.js must never use innerHTML');

  // Ensure no literal GitHub Push Protection token prefixes exist in fixtures/code
  const livePrefix = 'sk_' + 'live_';
  const slackPrefix = 'xo' + 'xb-';
  for (const blob of [html, appJs, logicJs, sampleRaw]) {
    assert.ok(!blob.includes(livePrefix), 'Must not embed literal live Stripe key prefix');
    assert.ok(!blob.includes(slackPrefix), 'Must not embed literal Slack bot token prefix');
  }
});

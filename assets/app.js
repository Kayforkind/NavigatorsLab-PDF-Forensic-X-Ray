/* T001 PDF Forensic X-Ray & Redaction Auditor — Strict-CSP Pure DOM UI (zero unsafe HTML sinks, zero inline styles, zero network calls) */
(function () {
  'use strict';

  const Tool = window.Tool;
  const spec = Tool.SPEC;
  const SVG_NS = 'http://www.w3.org/2000/svg';

  const deck = document.getElementById('input-deck');
  const presetBar = document.getElementById('preset-bar');
  const modePdfBtn = document.getElementById('mode-pdf-btn');
  const modeTextBtn = document.getElementById('mode-text-btn');
  const pdfModePanel = document.getElementById('pdf-mode-panel');
  const textModePanel = document.getElementById('text-mode-panel');
  const dropzone = document.getElementById('pdf-dropzone');
  const filePicker = document.getElementById('file-picker');
  const browseBtn = document.getElementById('browse-btn');
  const stagedTray = document.getElementById('staged-tray');
  const beforeInput = document.getElementById('before-input');
  const afterInput = document.getElementById('after-input');
  const beforeLinesEl = document.getElementById('before-lines');
  const afterLinesEl = document.getElementById('after-lines');
  const runBtn = document.getElementById('run-btn');
  const statusEl = document.getElementById('status');
  const resultStage = document.getElementById('result-stage');
  const downloadDefectiveBtn = document.getElementById('download-defective-pdf');
  const loadSampleBtn = document.getElementById('load-sample');
  const clearBtn = document.getElementById('clear-btn');

  let currentMode = 'pdf'; // 'pdf' | 'text'
  let activePresetId = spec.presets[0].id;
  let stagedFiles = []; // Array<{ name, bytes, size }>
  let appendNextSelection = false;
  let lastResult = null;
  let lastSourceUri = 'defective-redaction-sample.pdf';

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function svgEl(tag, attrs, text) {
    const node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      const keys = Object.keys(attrs);
      for (let i = 0; i < keys.length; i += 1) {
        node.setAttribute(keys[i], String(attrs[keys[i]]));
      }
    }
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function emitTelemetry(ev, sz, sev, dur) {
    try {
      window.dispatchEvent(
        new CustomEvent('nl:telemetry', {
          detail: {
            v: 1,
            tool: 'T001',
            ev,
            sz: sz || 'na',
            sev: sev || 'na',
            dur: dur || 'na',
          },
        }),
      );
    } catch (_) {
      // Ignore if CustomEvent is unavailable
    }
  }

  function sizeBucket(bytes) {
    if (bytes < 100 * 1024) return 'xs';
    if (bytes < 1024 * 1024) return 'sm';
    if (bytes < 10 * 1024 * 1024) return 'md';
    return 'lg';
  }

  function durBucket(ms) {
    if (ms < 50) return 'fast';
    if (ms <= 250) return 'ok';
    return 'slow';
  }

  function formatBytes(n) {
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }

  function setStatus(msg, tone) {
    statusEl.textContent = msg;
    statusEl.dataset.tone = tone || 'neutral';
  }

  function downloadBlob(filename, content, mime) {
    const blob = content instanceof Blob ? content : new Blob([content], { type: mime || 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function fallbackCopy(text) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.className = 'sr-copy-buffer';
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand('copy');
    } catch (_) {}
    ta.remove();
  }

  function copyText(text, btn, doneLabel) {
    const original = btn.textContent;
    const finish = () => {
      btn.textContent = doneLabel || 'Copied ✓';
      setTimeout(() => {
        btn.textContent = original;
      }, 1500);
    };
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      navigator.clipboard.writeText(text).then(finish, () => {
        fallbackCopy(text);
        finish();
      });
    } else {
      fallbackCopy(text);
      finish();
    }
  }

  function updateLineCounters() {
    const bCount = beforeInput.value ? beforeInput.value.split(/\r?\n/).length : 0;
    const aCount = afterInput.value ? afterInput.value.split(/\r?\n/).length : 0;
    beforeLinesEl.textContent = `${bCount} line${bCount === 1 ? '' : 's'}`;
    afterLinesEl.textContent = `${aCount} line${aCount === 1 ? '' : 's'}`;
  }

  function setMode(mode) {
    currentMode = mode === 'text' ? 'text' : 'pdf';
    const isPdf = currentMode === 'pdf';
    modePdfBtn.classList.toggle('is-active', isPdf);
    modePdfBtn.setAttribute('aria-selected', String(isPdf));
    modeTextBtn.classList.toggle('is-active', !isPdf);
    modeTextBtn.setAttribute('aria-selected', String(!isPdf));
    pdfModePanel.hidden = !isPdf;
    textModePanel.hidden = isPdf;
  }

  function updatePresetButtons() {
    const btns = presetBar.querySelectorAll('.preset-btn');
    for (let i = 0; i < btns.length; i += 1) {
      btns[i].classList.toggle('is-active', btns[i].dataset.presetId === activePresetId);
    }
  }

  function renderPresetBar() {
    presetBar.replaceChildren();
    for (let i = 0; i < spec.presets.length; i += 1) {
      const preset = spec.presets[i];
      const btn = el('button', 'preset-btn', preset.shortLabel || preset.label);
      btn.type = 'button';
      btn.title = preset.label;
      btn.dataset.presetId = preset.id;
      btn.addEventListener('click', () => {
        activatePreset(preset.id);
      });
      presetBar.appendChild(btn);
    }
    updatePresetButtons();
  }

  function renderStagedTray() {
    stagedTray.replaceChildren();
    if (!stagedFiles.length) {
      stagedTray.appendChild(
        el('div', 'staged-empty', 'No .pdf artifact staged yet. Drop 1 or 2 PDF files above or click any preset.'),
      );
      return;
    }

    for (let i = 0; i < stagedFiles.length; i += 1) {
      const item = stagedFiles[i];
      const card = el('div', 'staged-file-card');
      const info = el('div', 'staged-file-info');
      const roleLabel =
        stagedFiles.length === 1
          ? 'X-RAY TARGET'
          : i === 0
            ? 'BASELINE PDF (REV N)'
            : 'RELEASE PDF (REV N+1)';
      info.append(
        el('span', 'staged-role', roleLabel),
        el('span', 'staged-name', item.name),
        el('span', 'staged-meta', formatBytes(item.bytes.length)),
      );

      const controls = el('div', 'deck-actions');
      if (stagedFiles.length === 1) {
        const addSecondBtn = el('button', 'btn btn-quiet', '+ Compare 2nd .pdf');
        addSecondBtn.type = 'button';
        addSecondBtn.addEventListener('click', () => {
          appendNextSelection = true;
          filePicker.click();
        });
        controls.appendChild(addSecondBtn);
      } else if (i === 0) {
        const swapBtn = el('button', 'btn btn-quiet', 'Swap Order ⇄');
        swapBtn.type = 'button';
        swapBtn.addEventListener('click', () => {
          stagedFiles = [stagedFiles[1], stagedFiles[0]];
          renderStagedTray();
          runAnalysis('real_drop');
        });
        controls.appendChild(swapBtn);
      }

      const removeBtn = el('button', 'btn btn-quiet', 'Remove');
      removeBtn.type = 'button';
      removeBtn.addEventListener('click', () => {
        stagedFiles.splice(i, 1);
        activePresetId = '';
        updatePresetButtons();
        renderStagedTray();
        if (stagedFiles.length) {
          runAnalysis('real_drop');
        } else {
          resultStage.replaceChildren();
          setStatus('Staged PDF removed. Drop a file or pick a preset.', 'neutral');
        }
      });
      controls.appendChild(removeBtn);

      card.append(info, controls);
      stagedTray.appendChild(card);
    }
  }

  function buildPresetBytes(builderKey) {
    if (builderKey === 'clean') return Tool.buildDemoCleanPdfBytes();
    if (builderKey === 'metadata-ocg') return Tool.buildDemoMetadataLayerPdfBytes();
    return Tool.buildDemoDefectivePdfBytes();
  }

  async function activatePreset(presetId) {
    const preset = spec.presets.find((p) => p.id === presetId) || spec.presets[0];
    activePresetId = preset.id;
    updatePresetButtons();

    if (preset.kind === 'compare') {
      setMode('text');
      beforeInput.value = preset.input.before;
      afterInput.value = preset.input.after;
      lastSourceUri = preset.filename || 'atlas-disclosure-diff.txt';
      updateLineCounters();
      await runAnalysis('sample_run');
      return;
    }

    setMode('pdf');
    const bytes = buildPresetBytes(preset.builder);
    stagedFiles = [{ name: preset.filename, bytes, size: bytes.length }];
    lastSourceUri = preset.filename;
    renderStagedTray();
    await runAnalysis('sample_run');
  }

  async function handleIncomingFiles(fileList) {
    const files = Array.from(fileList || []);
    if (!files.length) return;

    const loaded = [];
    for (let i = 0; i < Math.min(files.length, 2); i += 1) {
      const f = files[i];
      const buf = await f.arrayBuffer();
      loaded.push({ name: f.name, bytes: new Uint8Array(buf), size: f.size });
    }

    const firstLower = loaded[0].name.toLowerCase();
    const isFirstPdf =
      firstLower.endsWith('.pdf') ||
      (loaded[0].bytes.length >= 5 &&
        loaded[0].bytes[0] === 0x25 &&
        loaded[0].bytes[1] === 0x50 &&
        loaded[0].bytes[2] === 0x44 &&
        loaded[0].bytes[3] === 0x46);

    if (isFirstPdf) {
      setMode('pdf');
      if (appendNextSelection && stagedFiles.length === 1 && loaded.length === 1) {
        stagedFiles = [stagedFiles[0], loaded[0]];
      } else {
        stagedFiles = loaded.slice(0, 2);
      }
      appendNextSelection = false;
      activePresetId = '';
      updatePresetButtons();
      lastSourceUri = stagedFiles[stagedFiles.length - 1].name;
      renderStagedTray();
      await runAnalysis('real_drop');
      return;
    }

    appendNextSelection = false;
    // Handle JSON or text revision files
    const decoder = new TextDecoder('utf-8');
    if (loaded.length >= 2) {
      setMode('text');
      beforeInput.value = decoder.decode(loaded[0].bytes);
      afterInput.value = decoder.decode(loaded[1].bytes);
      lastSourceUri = loaded[1].name;
      activePresetId = '';
      updatePresetButtons();
      updateLineCounters();
      await runAnalysis('real_drop');
      return;
    }

    const textStr = decoder.decode(loaded[0].bytes);
    const parsed = Tool.parseExternalFormat(textStr, loaded[0].name);
    if (parsed.kind === 'sample-json' || parsed.kind === 'compare-json') {
      setMode('text');
      beforeInput.value = parsed.payload.before;
      afterInput.value = parsed.payload.after;
      lastSourceUri = loaded[0].name;
      activePresetId = '';
      updatePresetButtons();
      updateLineCounters();
      await runAnalysis('real_drop');
      return;
    }

    setStatus(`Unsupported file "${loaded[0].name}". Drop 1-2 .pdf files, a sample.json, or 2 revision .txt files.`, 'bad');
  }

  /* ---------- Pure SVG Visual Diagrams ---------- */
  function buildRevisionMapSvg(xray) {
    const total = Math.max(1, xray.byteLength || 1);
    const width = 560;
    const height = 74;
    const barX = 12;
    const barY = 24;
    const barW = width - 24;
    const barH = 26;

    const svg = svgEl('svg', {
      class: 'rev-bar-svg',
      viewBox: `0 0 ${width} ${height}`,
      role: 'img',
      'aria-label': `PDF byte-offset revision map across ${xray.revisions.length} revision(s), ${total} bytes total`,
    });

    svg.appendChild(
      svgEl('rect', {
        x: barX,
        y: barY,
        width: barW,
        height: barH,
        rx: 6,
        fill: '#080c14',
        stroke: '#2b4469',
        'stroke-width': 1.2,
      }),
    );

    const revs = xray.revisions || [];
    const isMulti = revs.length > 1;
    let curX = barX;

    for (let i = 0; i < revs.length; i += 1) {
      const r = revs[i];
      const frac = Math.max(0.08, r.byteLength / total);
      const segW = i === revs.length - 1 ? Math.max(24, barX + barW - curX) : Math.min(barX + barW - curX - 24, Math.round(barW * frac));
      const isLeakedPrev = isMulti && i < revs.length - 1;
      const fill = isLeakedPrev ? 'rgba(244, 63, 94, 0.28)' : isMulti ? 'rgba(250, 204, 21, 0.22)' : 'rgba(52, 211, 153, 0.22)';
      const stroke = isLeakedPrev ? '#f43f5e' : isMulti ? '#facc15' : '#34d399';

      svg.appendChild(
        svgEl('rect', {
          x: curX,
          y: barY,
          width: segW,
          height: barH,
          rx: i === 0 || i === revs.length - 1 ? 5 : 0,
          fill,
          stroke,
          'stroke-width': 1.4,
        }),
      );

      if (segW >= 62) {
        svg.appendChild(
          svgEl(
            'text',
            {
              x: curX + segW / 2,
              y: barY + 16.5,
              'text-anchor': 'middle',
              fill: '#e6eefb',
              'font-family': 'monospace',
              'font-size': 10.5,
              'font-weight': 700,
            },
            `Rev ${r.index} (${formatBytes(r.byteLength)})`,
          ),
        );
      }

      // %%EOF tick marker
      const eofX = Math.min(barX + barW, curX + segW);
      svg.appendChild(
        svgEl('line', {
          x1: eofX,
          y1: barY - 6,
          x2: eofX,
          y2: barY + barH + 8,
          stroke: isMulti ? '#f43f5e' : '#34d399',
          'stroke-width': 1.8,
        }),
      );
      svg.appendChild(
        svgEl(
          'text',
          {
            x: Math.min(width - 36, Math.max(36, eofX - 4)),
            y: 14,
            'text-anchor': 'end',
            fill: isMulti ? '#fda4af' : '#a7f3d0',
            'font-family': 'monospace',
            'font-size': 9.5,
            'font-weight': 700,
          },
          `%%EOF #${r.index}`,
        ),
      );

      curX += segW;
    }

    svg.appendChild(
      svgEl(
        'text',
        {
          x: barX,
          y: height - 4,
          fill: '#687c9b',
          'font-family': 'monospace',
          'font-size': 9.5,
        },
        '0 B (%PDF Header)',
      ),
    );
    svg.appendChild(
      svgEl(
        'text',
        {
          x: barX + barW,
          y: height - 4,
          'text-anchor': 'end',
          fill: '#687c9b',
          'font-family': 'monospace',
          'font-size': 9.5,
        },
        `${total.toLocaleString()} B (File End)`,
      ),
    );

    return svg;
  }

  function buildMediaCropDiagramSvg(xray) {
    const box = (xray.boxes && xray.boxes[0]) || {
      page: 1,
      mediaBox: { x0: 0, y0: 0, x1: 612, y1: 792 },
      cropBox: { x0: 0, y0: 0, x1: 612, y1: 792 },
      isClipped: false,
      hiddenAreaPct: 0,
    };
    const mb = box.mediaBox;
    const cb = box.cropBox || mb;
    const mbW = Math.max(1, mb.x1 - mb.x0);
    const mbH = Math.max(1, mb.y1 - mb.y0);

    const viewW = 300;
    const viewH = 340;
    const pad = 26;
    const scale = Math.min((viewW - pad * 2) / mbW, (viewH - pad * 2) / mbH);
    const drawW = mbW * scale;
    const drawH = mbH * scale;
    const ox = (viewW - drawW) / 2;
    const oy = (viewH - drawH) / 2;

    function toSvgX(pdfX) {
      return ox + (pdfX - mb.x0) * scale;
    }
    function toSvgY(pdfY) {
      // PDF Y=0 is bottom, SVG Y=0 is top
      return oy + (mb.y1 - pdfY) * scale;
    }

    const svg = svgEl('svg', {
      class: 'box-svg',
      viewBox: `0 0 ${viewW} ${viewH}`,
      role: 'img',
      'aria-label': `Page ${box.page} MediaBox vs CropBox diagram and redaction overlay map`,
    });

    // Dark blueprint canvas
    svg.appendChild(
      svgEl('rect', {
        x: 2,
        y: 2,
        width: viewW - 4,
        height: viewH - 4,
        rx: 10,
        fill: '#080c14',
        stroke: '#1e2d45',
        'stroke-width': 1.2,
      }),
    );

    // MediaBox outer rectangle (shaded gold/crimson if clipped margins exist!)
    svg.appendChild(
      svgEl('rect', {
        x: ox,
        y: oy,
        width: drawW,
        height: drawH,
        fill: box.isClipped ? 'rgba(250, 204, 21, 0.14)' : 'rgba(56, 189, 248, 0.08)',
        stroke: '#38bdf8',
        'stroke-width': 1.8,
      }),
    );

    // CropBox inner rectangle
    const cx = toSvgX(cb.x0);
    const cy = toSvgY(cb.y1);
    const cw = Math.max(4, (cb.x1 - cb.x0) * scale);
    const ch = Math.max(4, (cb.y1 - cb.y0) * scale);

    svg.appendChild(
      svgEl('rect', {
        x: cx,
        y: cy,
        width: cw,
        height: ch,
        fill: '#0d1525',
        stroke: box.isClipped ? '#facc15' : '#34d399',
        'stroke-width': 1.6,
        'stroke-dasharray': box.isClipped ? '5 3' : 'none',
      }),
    );

    // Labels for MediaBox and CropBox
    svg.appendChild(
      svgEl(
        'text',
        {
          x: ox + 4,
          y: oy - 7,
          fill: '#38bdf8',
          'font-family': 'monospace',
          'font-size': 9.5,
          'font-weight': 700,
        },
        `/MediaBox [${Math.round(mb.x0)} ${Math.round(mb.y0)} ${Math.round(mb.x1)} ${Math.round(mb.y1)}]`,
      ),
    );
    svg.appendChild(
      svgEl(
        'text',
        {
          x: cx + 4,
          y: cy + 12,
          fill: box.isClipped ? '#facc15' : '#34d399',
          'font-family': 'monospace',
          'font-size': 9,
          'font-weight': 700,
        },
        box.isClipped ? `/CropBox (${box.hiddenAreaPct}% clipped)` : '/CropBox (Aligned · 0% clipped)',
      ),
    );

    // Plot cropped-out margin indicator if outside text detected
    if (box.isClipped && box.outsideTextCount > 0) {
      svg.appendChild(
        svgEl('rect', {
          x: ox + 12,
          y: oy + 4,
          width: Math.max(40, drawW - 24),
          height: Math.max(7, cy - oy - 8),
          rx: 2,
          fill: 'rgba(244, 63, 94, 0.3)',
          stroke: '#f43f5e',
          'stroke-width': 1,
        }),
      );
      svg.appendChild(
        svgEl(
          'text',
          {
            x: ox + drawW / 2,
            y: oy + Math.max(11, (cy - oy) / 2 + 3),
            'text-anchor': 'middle',
            fill: '#fecdd3',
            'font-family': 'monospace',
            'font-size': 8.5,
            'font-weight': 700,
          },
          `CLIPPED MARGIN TEXT (${box.outsideTextCount})`,
        ),
      );
    }

    // Plot detected black redaction rectangles & ghost text hits on page 1
    const rects = (xray.blackRects || []).filter((r) => (r.page || 1) === box.page);
    for (let i = 0; i < rects.length; i += 1) {
      const r = rects[i];
      const rx = toSvgX(r.x0);
      const ry = toSvgY(r.y1);
      const rw = Math.max(12, (r.x1 - r.x0) * scale);
      const rh = Math.max(6, (r.y1 - r.y0) * scale);
      svg.appendChild(
        svgEl('rect', {
          x: rx,
          y: ry,
          width: rw,
          height: rh,
          rx: 1.5,
          fill: '#020408',
          stroke: '#f43f5e',
          'stroke-width': 1.4,
        }),
      );
      svg.appendChild(
        svgEl('line', {
          x1: rx + 3,
          y1: ry + rh / 2,
          x2: rx + Math.max(6, rw - 6),
          y2: ry + rh / 2,
          stroke: '#f43f5e',
          'stroke-width': 1.6,
          'stroke-dasharray': '4 2',
        }),
      );
    }

    // Subtle scanline badge at bottom
    svg.appendChild(
      svgEl(
        'text',
        {
          x: viewW / 2,
          y: viewH - 9,
          'text-anchor': 'middle',
          fill: '#687c9b',
          'font-family': 'monospace',
          'font-size': 9,
        },
        `Page ${box.page} Blueprint · ${rects.length} dark rect overlay(s) plotted`,
      ),
    );

    return svg;
  }

  /* ---------- Result Rendering ---------- */
  function buildSafeReceipt(result) {
    return {
      format: 't001-pdf-forensic-xray-receipt',
      version: Tool.version,
      generatedAt: new Date().toISOString(),
      tool: Tool.TOOL_META,
      sourceUri: result.sourceUri || lastSourceUri,
      analysisMode: result.analysisMode,
      gate: result.case && result.case.gate,
      summary: result.summary,
      metrics: result.metrics,
      counts: result.counts,
      findings: result.findings,
      case: result.case,
    };
  }

  function renderResults(result) {
    resultStage.replaceChildren();
    const gate = (result.case && result.case.gate) || 'Ready';
    const gateClass = gate === 'Blocked' ? 'gate-blocked' : gate === 'Ready' ? 'gate-ready' : 'gate-review';
    const pillTone = gate === 'Blocked' ? 'is-bad' : gate === 'Ready' ? 'is-good' : 'is-warn';

    // 1. Verdict Banner + Export Controls
    const banner = el('section', `verdict-banner ${gateClass}`);
    const top = el('div', 'verdict-top');
    const head = el('div', 'verdict-head');
    const badges = el('div', 'verdict-badges');
    badges.append(
      el('span', `gate-pill ${pillTone}`, `CASE GATE: ${gate}`),
      el('span', 'meta-pill', result.analysisMode === 'pdf-compare' ? '2-PDF Revision Diff' : result.analysisMode === 'pdf-xray' ? 'Binary PDF X-Ray' : 'Text Revision Diff'),
      el('span', 'meta-pill', result.sourceUri || lastSourceUri),
    );
    head.append(badges, el('p', 'verdict-summary', result.summary));

    const actions = el('div', 'action-bar');
    const sarifBtn = el('button', 'btn btn-export-sarif', 'Export SARIF 2.1.0 ↓');
    sarifBtn.type = 'button';
    sarifBtn.addEventListener('click', () => {
      const sarif = Tool.toSarif(result, result.sourceUri || lastSourceUri);
      downloadBlob('t001-pdf-xray.sarif.json', JSON.stringify(sarif, null, 2), 'application/sarif+json');
      setStatus('Exported OASIS SARIF 2.1.0 as t001-pdf-xray.sarif.json.', 'good');
      emitTelemetry('export_sarif', 'xs', result.findings.length ? 'findings' : 'clean', 'fast');
    });

    const mdBtn = el('button', 'btn btn-quiet', 'Copy PR Markdown');
    mdBtn.type = 'button';
    mdBtn.addEventListener('click', () => {
      const md = Tool.toMarkdown(result, result.sourceUri || lastSourceUri);
      copyText(md, mdBtn, 'Markdown Copied ✓');
      setStatus('Copied PR Markdown audit table to clipboard.', 'good');
      emitTelemetry('copy_md', 'xs', result.findings.length ? 'findings' : 'clean', 'fast');
    });

    const jsonBtn = el('button', 'btn btn-quiet', 'Export JSON Receipt ↓');
    jsonBtn.type = 'button';
    jsonBtn.addEventListener('click', () => {
      downloadBlob('t001-pdf-xray-receipt.json', JSON.stringify(buildSafeReceipt(result), null, 2), 'application/json');
      setStatus('Downloaded JSON forensic receipt.', 'good');
      emitTelemetry('export_json', 'xs', result.findings.length ? 'findings' : 'clean', 'fast');
    });

    actions.append(sarifBtn, mdBtn, jsonBtn);
    top.append(head, actions);

    const metricsGrid = el('div', 'metrics-grid');
    for (let i = 0; i < (result.metrics || []).length; i += 1) {
      const m = result.metrics[i];
      const card = el('div', 'metric-card');
      card.append(el('span', 'metric-label', m.label), el('strong', `metric-value ${m.tone || ''}`, m.value));
      metricsGrid.appendChild(card);
    }

    banner.append(top, metricsGrid);
    resultStage.appendChild(banner);

    // 2. Clean Cross-Link Banner to NavigatorsLab PDF Studio
    const studioBanner = el('aside', 'studio-banner');
    const studioText = el('p', null, 'Need to permanently purge vector redactions, flatten layers, and rewrite a single clean %%EOF stream?');
    const studioLink = el('a', 'studio-link', 'Open NavigatorsLab PDF Studio →');
    studioLink.href = 'https://navigatorslab.com/pdf-studio/redact-pdf-locally';
    studioLink.target = '_blank';
    studioLink.rel = 'noopener noreferrer';
    studioBanner.append(studioText, studioLink);
    resultStage.appendChild(studioBanner);

    // 3. Visual PDF Structural X-Ray Panel (shown for binary PDF X-Ray & 2-PDF Compare)
    if (result.xray) {
      const xray = result.xray;
      const xraySection = el('section', 'panel-block');
      const xHead = el('div', 'panel-head');
      const xTitleWrap = el('div');
      xTitleWrap.append(
        el('p', 'eyebrow', 'Radiographic Structure Inspection'),
        el('h3', null, 'Visual PDF Structural X-Ray Panel'),
      );
      xHead.append(
        xTitleWrap,
        el('span', 'meta-pill', `%PDF-${xray.pdfVersion} · ${formatBytes(xray.byteLength)} · ${xray.objectCount} objs`),
      );

      const xGrid = el('div', 'xray-grid');

      // Left card: Byte-Offset Revision Map
      const revCard = el('div', 'xray-card');
      const revHead = el('div', 'xray-card-head');
      revHead.append(
        el('h4', null, 'Byte-Offset Revision Map (%%EOF & Streams)'),
        el(
          'span',
          `tag-chip ${xray.revisions.length > 1 ? 'tag-crit' : 'tag-good'}`,
          xray.revisions.length > 1 ? `${xray.revisions.length}× %%EOF APPENDED` : 'SINGLE REVISION',
        ),
      );

      const tele = el('div', 'telemetry-strip');
      const chipData = [
        ['Objects', String(xray.objectCount)],
        ['Streams', String(xray.streamCount)],
        ['FlateDecode Inflated', String(xray.inflatedStreamCount)],
        ['%%EOF Markers', String(xray.revisions.length)],
        ['Overwritten IDs', xray.overwrittenObjIds.length ? xray.overwrittenObjIds.join(', ') : '0'],
      ];
      for (let i = 0; i < chipData.length; i += 1) {
        const chip = el('span', 'tele-chip');
        chip.append(document.createTextNode(`${chipData[i][0]}: `), el('strong', null, chipData[i][1]));
        tele.appendChild(chip);
      }

      const revList = el('div', 'rev-list');
      for (let i = 0; i < xray.revisions.length; i += 1) {
        const r = xray.revisions[i];
        const isLeaked = xray.revisions.length > 1 && i < xray.revisions.length - 1;
        const row = el('div', `rev-row${isLeaked ? ' is-leaked' : ''}`);
        const left = el('div', 'rev-row-left');
        left.append(
          el('span', 'rev-badge', `Rev ${r.index}`),
          el('span', null, `bytes ${r.startByte.toLocaleString()}..${r.endByte.toLocaleString()}`),
          el('span', null, `${r.objectCount} obj(s)`),
        );
        const rightText = isLeaked
          ? `RECOVERABLE PRIOR REVISION · %%EOF @ ${r.eofOffset}B`
          : `ACTIVE TRAILER · %%EOF @ ${r.eofOffset}B`;
        row.append(left, el('span', null, rightText));
        revList.appendChild(row);
      }

      revCard.append(revHead, tele, buildRevisionMapSvg(xray), revList);

      // Right card: /MediaBox vs /CropBox Visual Nested Box Diagram
      const boxCard = el('div', 'xray-card');
      const firstBox = xray.boxes[0];
      const boxHead = el('div', 'xray-card-head');
      boxHead.append(
        el('h4', null, '/MediaBox vs /CropBox Nested Diagram'),
        el(
          'span',
          `tag-chip ${firstBox && firstBox.isClipped ? 'tag-high' : 'tag-good'}`,
          firstBox && firstBox.isClipped ? `${firstBox.hiddenAreaPct}% MARGIN CLIPPED` : 'BOXES ALIGNED',
        ),
      );

      const diagramWrap = el('div', 'box-diagram-wrap');
      diagramWrap.appendChild(buildMediaCropDiagramSvg(xray));

      const legend = el('div', 'box-legend');
      const legendItems = [
        ['sw-media', '/MediaBox (Full Bytes)'],
        ['sw-crop', '/CropBox (Visible Frame)'],
        ['sw-ghost', 'Fake Black Rect / Ghost Text'],
      ];
      for (let i = 0; i < legendItems.length; i += 1) {
        const item = el('span', 'legend-item');
        item.append(el('span', `legend-swatch ${legendItems[i][0]}`), document.createTextNode(legendItems[i][1]));
        legend.appendChild(item);
      }

      const mb = firstBox.mediaBox;
      const cb = firstBox.cropBox;
      const coordNote = el(
        'p',
        'box-coords-note',
        `MediaBox [${mb.x0}, ${mb.y0}, ${mb.x1}, ${mb.y1}] · CropBox [${cb.x0}, ${cb.y0}, ${cb.x1}, ${cb.y1}] · Clipped Margins L:${firstBox.margins.left} B:${firstBox.margins.bottom} R:${firstBox.margins.right} T:${firstBox.margins.top} pt`,
      );

      diagramWrap.append(legend, coordNote);
      boxCard.append(boxHead, diagramWrap);

      xGrid.append(revCard, boxCard);
      xraySection.append(xHead, xGrid);
      resultStage.appendChild(xraySection);

      // 4. Extracted Ghost Text, Hidden Layers & Metadata Table
      const evidenceRows = [];
      for (let i = 0; i < xray.ghostTexts.length; i += 1) {
        const g = xray.ghostTexts[i];
        evidenceRows.push({
          category: 'Ghost Text (Black Rect)',
          ruleId: 'PDF-XRAY-001',
          tone: 'tag-crit',
          location: `Page ${g.page} · obj ${g.objId} @ ${g.byteOffset}B`,
          value: g.maskedText,
          notes: g.piiTypes.length ? `PII: ${g.piiTypes.join(', ')}` : 'Covered by opaque dark rect',
        });
      }
      for (let i = 0; i < xray.croppedOutTexts.length; i += 1) {
        const c = xray.croppedOutTexts[i];
        evidenceRows.push({
          category: 'Cropped Margin Text',
          ruleId: 'PDF-XRAY-003',
          tone: 'tag-high',
          location: `Page ${c.page} · obj ${c.objId} @ ${c.byteOffset}B`,
          value: c.maskedText,
          notes: 'Outside /CropBox, still inside /MediaBox bytes',
        });
      }
      for (let i = 0; i < xray.invisibleOcrSpans.length; i += 1) {
        const o = xray.invisibleOcrSpans[i];
        evidenceRows.push({
          category: 'Invisible OCR (3 Tr)',
          ruleId: 'PDF-XRAY-005',
          tone: 'tag-high',
          location: `Page ${o.page} · obj ${o.objId} @ ${o.byteOffset}B`,
          value: o.maskedText,
          notes: o.piiTypes.length ? `PII: ${o.piiTypes.join(', ')}` : 'Render mode 3 Tr (invisible)',
        });
      }
      for (let i = 0; i < xray.ocgLayers.length; i += 1) {
        const l = xray.ocgLayers[i];
        evidenceRows.push({
          category: `/OCG Layer (${l.defaultState})`,
          ruleId: 'PDF-XRAY-004',
          tone: l.defaultState === 'OFF' ? 'tag-high' : 'tag-med',
          location: `obj ${l.objId} @ ${l.offset}B`,
          value: l.name,
          notes: l.defaultState === 'OFF' ? 'Hidden by default (/OFF); toggleable in viewers' : 'Optional Content Group declared',
        });
      }
      for (let i = 0; i < xray.ocgTexts.length; i += 1) {
        const ot = xray.ocgTexts[i];
        evidenceRows.push({
          category: `Layer Text (${ot.ocg})`,
          ruleId: 'PDF-XRAY-004',
          tone: 'tag-high',
          location: `Page ${ot.page} · obj ${ot.objId} @ ${ot.byteOffset}B`,
          value: ot.maskedText,
          notes: 'Text wrapped inside /OC marked-content block',
        });
      }
      for (let i = 0; i < xray.metadata.length; i += 1) {
        const m = xray.metadata[i];
        evidenceRows.push({
          category: `${m.source} ${m.field}`,
          ruleId: 'PDF-XRAY-006',
          tone: m.hasPathLeak ? 'tag-high' : 'tag-med',
          location: m.objId ? `obj ${m.objId} @ ${m.byteOffset}B` : `byte ${m.byteOffset}`,
          value: m.value,
          notes: m.hasPathLeak ? 'Local filesystem path exposed' : 'Metadata dictionary / XMP field',
        });
      }

      const tablePanel = el('section', 'panel-block');
      const tHead = el('div', 'panel-head');
      const tTitleWrap = el('div');
      tTitleWrap.append(
        el('p', 'eyebrow', 'Byte-Level Extraction Ledger'),
        el('h3', null, 'Extracted Ghost Text, Hidden Layers & Metadata Table'),
      );
      tHead.append(tTitleWrap, el('span', 'meta-pill', `${evidenceRows.length} extracted item${evidenceRows.length === 1 ? '' : 's'}`));

      if (!evidenceRows.length) {
        const cleanBox = el('div', 'empty-clean');
        cleanBox.append(
          el('h4', null, 'Zero Ghost Text, Hidden Layers, or Metadata Egress'),
          el('p', null, 'No extractable text was found underneath black rectangles, inside 3 Tr layers, in hidden /OCG groups, outside /CropBox, or in /Info / XMP metadata.'),
        );
        tablePanel.append(tHead, cleanBox);
      } else {
        const scroll = el('div', 'table-scroll');
        const tbl = el('table', 'forensic-table');
        const thead = el('thead');
        const htr = el('tr');
        ['Artifact Class', 'Rule', 'Location', 'Extracted Value (Masked Preview)', 'Forensic Note'].forEach((col) => {
          htr.appendChild(el('th', null, col));
        });
        thead.appendChild(htr);

        const tbody = el('tbody');
        for (let i = 0; i < evidenceRows.length; i += 1) {
          const r = evidenceRows[i];
          const tr = el('tr');
          const c1 = el('td');
          c1.appendChild(el('span', `tag-chip ${r.tone}`, r.category));
          const c2 = el('td', 'cell-mono', r.ruleId);
          const c3 = el('td', 'cell-mono', r.location);
          const c4 = el('td', 'cell-mono', r.value);
          const c5 = el('td', 'cell-text', r.notes);
          tr.append(c1, c2, c3, c4, c5);
          tbody.appendChild(tr);
        }
        tbl.append(thead, tbody);
        scroll.appendChild(tbl);
        tablePanel.append(tHead, scroll);
      }
      resultStage.appendChild(tablePanel);
    }

    // 4b. Revision Diff Table (shown when comparing 2 PDFs or Before vs After text revisions)
    if (result.comparison && result.comparison.rows && result.comparison.rows.length) {
      const compPanel = el('section', 'panel-block');
      const cHead = el('div', 'panel-head');
      const cTitleWrap = el('div');
      cTitleWrap.append(
        el('p', 'eyebrow', 'Revision Chain Diff (T001)'),
        el('h3', null, `Redaction Drift Matrix (${result.comparison.beforeUri} → ${result.comparison.afterUri})`),
      );
      cHead.append(cTitleWrap, el('span', 'meta-pill', `${result.comparison.rows.length} field(s)`));

      const scroll = el('div', 'table-scroll');
      const tbl = el('table', 'forensic-table');
      const thead = el('thead');
      const htr = el('tr');
      ['Field', 'Status', 'Sanitized Baseline', 'Release Revision'].forEach((col) => {
        htr.appendChild(el('th', null, col));
      });
      thead.appendChild(htr);

      const tbody = el('tbody');
      for (let i = 0; i < result.comparison.rows.length; i += 1) {
        const r = result.comparison.rows[i];
        const tr = el('tr');
        const chipTone =
          r.status === 'regressed' || r.status === 'new-pii'
            ? 'tag-crit'
            : r.status === 'safe-redacted'
              ? 'tag-good'
              : 'tag-med';
        const statusLabel =
          r.status === 'regressed'
            ? 'REGRESSED'
            : r.status === 'new-pii'
              ? 'NEW RAW PII'
              : r.status === 'safe-redacted'
                ? 'SAFE REDACTED'
                : r.status.toUpperCase();

        const cStatus = el('td');
        cStatus.appendChild(el('span', `tag-chip ${chipTone}`, statusLabel));
        tr.append(
          el('td', 'cell-mono', r.field),
          cStatus,
          el('td', 'cell-mono', r.before),
          el('td', 'cell-mono', r.after),
        );
        tbody.appendChild(tr);
      }
      tbl.append(thead, tbody);
      scroll.appendChild(tbl);
      compPanel.append(cHead, scroll);
      resultStage.appendChild(compPanel);
    }

    // 5. Findings Ledger
    const findPanel = el('section', 'panel-block');
    const fHead = el('div', 'panel-head');
    const fTitleWrap = el('div');
    fTitleWrap.append(
      el('p', 'eyebrow', 'Deterministic SARIF 2.1.0 Diagnostics'),
      el('h3', null, `Findings Ledger (${result.findings.length})`),
    );
    fHead.append(fTitleWrap, el('span', 'meta-pill', `Gate: ${gate}`));

    const list = el('div', 'findings-list');
    if (!result.findings.length) {
      const none = el('div', 'empty-clean');
      none.append(
        el('h4', null, 'Release Gate Ready — Zero Forensic Exceptions'),
        el('p', null, 'This artifact passed all 7 deterministic PDF forensic and redaction-drift rules with zero critical, high, or medium defects.'),
      );
      list.appendChild(none);
    } else {
      for (let i = 0; i < result.findings.length; i += 1) {
        const f = result.findings[i];
        const card = el('article', `finding-card sev-${f.severity}`);
        const fTop = el('div', 'finding-top');
        fTop.append(
          el('span', `sev-tag is-${f.severity}`, f.severity.toUpperCase()),
          el('span', 'rule-tag', f.ruleId || 'PDF-XRAY'),
          el('span', 'loc-tag', f.meta || `${f.uri || lastSourceUri}:${f.startLine || 1}`),
        );
        card.append(fTop, el('h4', 'finding-title', f.title), el('p', 'finding-detail', f.detail));
        if (f.fixPatch) {
          card.appendChild(el('div', 'fix-patch', `Remediation: ${f.fixPatch}`));
        }
        list.appendChild(card);
      }
    }
    findPanel.append(fHead, list);
    resultStage.appendChild(findPanel);

    // 6. CI & Coding Agents Snippet Drawer
    const ciPanel = el('section', 'panel-block');
    const ciHead = el('div', 'panel-head');
    const ciTitleWrap = el('div');
    ciTitleWrap.append(
      el('p', 'eyebrow', 'Dual-Runtime Automation'),
      el('h3', null, 'CI & Coding Agents Snippet Drawer (CLI · MCP · GitHub Action)'),
    );
    ciHead.append(ciTitleWrap, el('span', 'meta-pill', 'Zero-Dep Node 20+'));

    const snippets = [
      {
        title: 'Local CLI — Single PDF X-Ray to SARIF 2.1.0',
        code: 'node scripts/run-tool-cli.mjs T001 ./disclosure.pdf --sarif > t001-pdf-xray.sarif.json',
      },
      {
        title: 'Local CLI — Two-PDF Revision Redaction Gate',
        code: 'node scripts/run-tool-cli.mjs T001 ./rev3-sanitized.pdf ./rev4-release.pdf --md',
      },
      {
        title: 'Local MCP Server (Coding Agent Integration)',
        code: '{\n  "mcpServers": {\n    "navigatorslab-500": {\n      "command": "node",\n      "args": ["./scripts/mcp-server.mjs"]\n    }\n  }\n}',
      },
      {
        title: 'GitHub Action PDF Release Gate + Code Scanning',
        code: '- run: node scripts/run-tool-cli.mjs T001 ./docs/release.pdf --sarif > t001-pdf-xray.sarif.json\n- uses: github/codeql-action/upload-sarif@v3\n  with:\n    sarif_file: t001-pdf-xray.sarif.json',
      },
    ];

    const sGrid = el('div', 'snippet-grid');
    for (let i = 0; i < snippets.length; i += 1) {
      const s = snippets[i];
      const card = el('div', 'snippet-card');
      const snHead = el('div', 'snippet-head');
      const cBtn = el('button', 'btn btn-quiet', 'Copy');
      cBtn.type = 'button';
      cBtn.addEventListener('click', () => {
        copyText(s.code, cBtn, 'Copied ✓');
        emitTelemetry('copy_ci', 'na', 'na', 'fast');
      });
      snHead.append(el('strong', null, s.title), cBtn);
      card.append(snHead, el('pre', null, s.code));
      sGrid.appendChild(card);
    }

    ciPanel.append(ciHead, sGrid);
    resultStage.appendChild(ciPanel);
  }

  /* ---------- Execution Engine ---------- */
  async function runAnalysis(eventType) {
    const t0 = performance.now();
    runBtn.disabled = true;
    try {
      let result;
      let totalBytes = 0;

      if (currentMode === 'pdf') {
        if (!stagedFiles.length) {
          throw new Error('Stage 1 or 2 .pdf files first, or click one of the demo presets.');
        }
        for (let i = 0; i < stagedFiles.length; i += 1) totalBytes += stagedFiles[i].bytes.length;
        const analysis = await Tool.analyzeArtifact(
          stagedFiles.map((f) => ({ name: f.name, bytes: f.bytes })),
        );
        result = analysis.legacyResult;
      } else {
        const beforeVal = beforeInput.value;
        const afterVal = afterInput.value;
        totalBytes = beforeVal.length + afterVal.length;
        result = Tool.run({ before: beforeVal, after: afterVal }, { sourceUri: lastSourceUri || 'revision-compare.txt' });
      }

      const elapsed = performance.now() - t0;
      lastResult = result;
      renderResults(result);
      const gate = (result.case && result.case.gate) || 'Ready';
      const tone = gate === 'Blocked' ? 'bad' : gate === 'Ready' ? 'good' : 'warn';
      setStatus(
        `${gate} · ${result.findings.length} finding${result.findings.length === 1 ? '' : 's'} in ${Math.max(1, Math.round(elapsed))}ms · ${formatBytes(totalBytes)} inspected locally · 0 B egress`,
        tone,
      );
      emitTelemetry(
        eventType || 'sample_run',
        sizeBucket(totalBytes),
        result.findings.length ? 'findings' : 'clean',
        durBucket(elapsed),
      );
    } catch (err) {
      const elapsed = performance.now() - t0;
      resultStage.replaceChildren();
      const errPanel = el('section', 'panel-block');
      errPanel.append(
        el('p', 'eyebrow', 'Inspection Blocked'),
        el('h3', null, 'Input requires attention'),
        el('p', 'finding-detail', (err && err.message) || String(err)),
      );
      resultStage.appendChild(errPanel);
      setStatus(`Error: ${(err && err.message) || String(err)}`, 'bad');
      emitTelemetry(eventType || 'sample_run', 'xs', 'parse_err', durBucket(elapsed));
    } finally {
      runBtn.disabled = false;
    }
  }

  /* ---------- Event Wiring ---------- */
  modePdfBtn.addEventListener('click', () => {
    setMode('pdf');
    if (stagedFiles.length) runAnalysis('mode_switch');
  });

  modeTextBtn.addEventListener('click', () => {
    setMode('text');
    if (!beforeInput.value && !afterInput.value) {
      beforeInput.value = spec.sample.before;
      afterInput.value = spec.sample.after;
      updateLineCounters();
    }
    runAnalysis('mode_switch');
  });

  browseBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    appendNextSelection = false;
    filePicker.click();
  });

  dropzone.addEventListener('click', () => {
    appendNextSelection = false;
    filePicker.click();
  });

  dropzone.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      appendNextSelection = false;
      filePicker.click();
    }
  });

  filePicker.addEventListener('change', () => {
    if (filePicker.files && filePicker.files.length) {
      handleIncomingFiles(filePicker.files);
      filePicker.value = '';
    }
  });

  ['dragenter', 'dragover'].forEach((evt) => {
    deck.addEventListener(evt, (e) => {
      e.preventDefault();
      deck.classList.add('is-dragover');
      dropzone.classList.add('is-dragover');
    });
  });

  ['dragleave', 'drop'].forEach((evt) => {
    deck.addEventListener(evt, (e) => {
      e.preventDefault();
      if (evt === 'drop') {
        deck.classList.remove('is-dragover');
        dropzone.classList.remove('is-dragover');
        if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) {
          handleIncomingFiles(e.dataTransfer.files);
        }
      } else if (!deck.contains(e.relatedTarget)) {
        deck.classList.remove('is-dragover');
        dropzone.classList.remove('is-dragover');
      }
    });
  });

  downloadDefectiveBtn.addEventListener('click', () => {
    const pdfBytes = Tool.buildDemoDefectivePdfBytes();
    downloadBlob('defective-redaction-sample.pdf', pdfBytes, 'application/pdf');
    setStatus(
      `Downloaded real binary defective-redaction-sample.pdf (${formatBytes(pdfBytes.length)}) — open it in a PDF viewer or drag it right back into the Lightbox.`,
      'good',
    );
    emitTelemetry('download_fixture', sizeBucket(pdfBytes.length), 'findings', 'fast');
  });

  loadSampleBtn.addEventListener('click', () => {
    activatePreset(currentMode === 'text' ? 'revision-compare' : 'defective-pdf');
  });

  clearBtn.addEventListener('click', () => {
    activePresetId = '';
    updatePresetButtons();
    if (currentMode === 'pdf') {
      stagedFiles = [];
      renderStagedTray();
    } else {
      beforeInput.value = '';
      afterInput.value = '';
      updateLineCounters();
    }
    lastResult = null;
    resultStage.replaceChildren();
    setStatus('Cleared. Drop a .pdf file, enter revision fields, or click a preset.', 'neutral');
  });

  runBtn.addEventListener('click', () => {
    runAnalysis('manual_run');
  });

  [beforeInput, afterInput].forEach((ta) => {
    ta.addEventListener('input', updateLineCounters);
    ta.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
        e.preventDefault();
        runAnalysis('manual_run');
      }
    });
  });

  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter' && currentMode === 'pdf') {
      e.preventDefault();
      runAnalysis('manual_run');
    }
  });

  // Boot with real binary defective PDF X-Ray active and pre-seed text compare editors
  beforeInput.value = spec.sample.before;
  afterInput.value = spec.sample.after;
  updateLineCounters();
  renderPresetBar();
  activatePreset('defective-pdf');
})();

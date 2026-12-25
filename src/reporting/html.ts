import { createHash } from 'node:crypto';
import type { Finding, Severity } from '../core/types.js';
import type { ReportModel } from './model.js';
import { escapeHtml as e } from './sanitize.js';

const SEV_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

/**
 * Self-contained HTML report. All project-derived text is HTML-escaped; the
 * page ships a Content-Security-Policy that allows only its own inline script
 * (pinned by hash) and no network access.
 */
export function renderHtml(model: ReportModel): string {
  const { result, summary, findings } = model;
  const cov = result.coverage.summary;
  const script = FILTER_SCRIPT;
  const scriptHash = createHash('sha256').update(script).digest('base64');
  const csp = `default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-${scriptHash}'; img-src data:; base-uri 'none'; form-action 'none'`;

  const notAnalyzed = result.coverage.files.filter((f) => f.status !== 'analyzed' && f.status !== 'excluded');
  const excluded = result.coverage.files.filter((f) => f.status === 'excluded');
  const skippedRules = result.coverage.rules.filter((r) => r.status === 'skipped');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="${csp}">
<meta name="referrer" content="no-referrer">
<title>taintscan report — ${e(result.meta.projectName)}</title>
<style>${STYLES}</style>
</head>
<body>
<header>
  <h1>taintscan Security Report</h1>
  <p class="meta">${e(result.meta.projectName)} · v${e(result.meta.version)} · ${e(result.meta.mode)} scan · ${e(result.meta.startedAt)} · ${(result.meta.durationMs / 1000).toFixed(1)}s</p>
  <p class="status ${!summary.passed ? 'fail' : summary.analysisComplete ? 'pass' : 'warn'}">${!summary.passed ? `✖ Failed: ${e(summary.failureReasons.join('; '))}` : summary.analysisComplete ? '✔ Passed' : '⚠ Passed with incomplete analysis'}</p>
  ${summary.analysisComplete ? '' : `<p class="status warn">Not analyzed: ${e(summary.incompleteReasons.join('; '))}. Findings may exist in what was not analyzed.</p>`}
</header>
<main>
<section class="cards">
  ${SEV_ORDER.map((s) => `<div class="card sev-${s}"><span class="n">${summary.bySeverity[s]}</span><span>${s}</span></div>`).join('\n  ')}
  <div class="card"><span class="n">${cov.coveragePercent === null ? 'n/a' : `${cov.coveragePercent}%`}</span><span>coverage</span></div>
</section>

<section>
  <h2>Findings <small>(${summary.shown} shown${summary.hiddenBelowThreshold ? `, ${summary.hiddenBelowThreshold} below threshold` : ''}${summary.suppressed ? `, ${summary.suppressed} suppressed` : ''})</small></h2>
  <div class="filters">
    <input id="q" type="search" placeholder="Search findings (rule, file, text)…" aria-label="Search findings">
    ${SEV_ORDER.map((s) => `<label><input type="checkbox" class="sev" value="${s}" checked> ${s}</label>`).join(' ')}
  </div>
  <div id="findings">
  ${findings.length ? findings.map(renderFinding).join('\n') : '<p class="empty">No findings at or above the reporting threshold.</p>'}
  </div>
</section>

<section>
  <h2>Coverage</h2>
  <table class="kv">
    <tr><th>Files discovered</th><td>${cov.filesDiscovered}</td></tr>
    <tr><th>Analyzed</th><td>${cov.filesAnalyzed}</td></tr>
    <tr><th>Partially analyzed</th><td>${cov.filesPartiallyAnalyzed}</td></tr>
    <tr><th>Unsupported</th><td>${cov.filesUnsupported}</td></tr>
    <tr><th>Excluded</th><td>${cov.filesExcluded} files, ${cov.directoriesExcluded} directories</td></tr>
    <tr><th>Parse failed / analysis failed / timed out</th><td>${cov.filesParseFailed} / ${cov.filesAnalysisFailed} / ${cov.filesTimedOut}</td></tr>
    <tr><th>Rules executed / skipped</th><td>${cov.rulesExecuted} / ${cov.rulesSkipped}</td></tr>
    <tr><th>Coverage</th><td>${cov.coveragePercent === null ? 'n/a' : `${cov.coveragePercent}%`} <small>= ${e(cov.formula)}</small></td></tr>
  </table>
  ${details(
    'Files not fully analyzed',
    notAnalyzed.map(
      (f) =>
        `<tr><td><code>${e(f.path)}</code></td><td>${e(f.status)}</td><td>${e(f.reason ?? '')}</td></tr>`,
    ),
    ['File', 'Status', 'Reason'],
  )}
  ${details(
    'Skipped rules',
    skippedRules.map((r) => `<tr><td><code>${e(r.ruleId)}</code></td><td>${e(r.reason ?? '')}</td></tr>`),
    ['Rule', 'Reason'],
  )}
  ${details(
    'Analyzer failures',
    result.coverage.failures.map(
      (f) =>
        `<tr><td>${e(f.analyzer)}</td><td><code>${e(f.file ?? '')}</code></td><td>${e(f.message)}</td></tr>`,
    ),
    ['Analyzer', 'File', 'Message'],
  )}
  ${details(
    'Excluded directories',
    result.coverage.excludedDirectories.map(
      (d) => `<tr><td><code>${e(d.relPath)}</code></td><td>${e(d.reason)}</td></tr>`,
    ),
    ['Directory', 'Reason'],
  )}
  ${details(
    'Excluded files',
    excluded.map((f) => `<tr><td><code>${e(f.path)}</code></td><td>${e(f.reason ?? '')}</td></tr>`),
    ['File', 'Reason'],
  )}
</section>

<section>
  <h2>Scan details</h2>
  <table class="kv">
    <tr><th>Analyzers</th><td>${result.meta.analyzers.map((a) => `${e(a.title)}: ${e(a.status)}${a.reason ? ` (${e(a.reason)})` : ''}`).join('<br>')}</td></tr>
    <tr><th>Frameworks</th><td>${e(result.project.frameworks.join(', ') || 'none detected')}</td></tr>
    <tr><th>Network lookups</th><td>${result.meta.online ? 'enabled (package names/versions sent to OSV)' : 'disabled (offline scan)'}</td></tr>
    <tr><th>Engine</th><td>${e(result.meta.engine)} on Node ${e(result.meta.node)} (${e(result.meta.platform)})</td></tr>
  </table>
  <p class="disclaimer">taintscan reports issues its analyzers can detect. A clean report is not proof that the application is secure.</p>
</section>
</main>
<script>${script}</script>
</body>
</html>
`;
}

function renderFinding(f: Finding): string {
  const search =
    `${f.ruleId} ${f.title} ${f.location.file} ${f.evidence.message} ${f.cwe.join(' ')}`.toLowerCase();
  const trace = f.trace?.length
    ? `<ol class="trace">${f.trace.map((s) => `<li><span class="k">${e(s.kind)}</span> <code>${e(s.file)}:${s.line}</code> ${e(s.description)}${s.snippet ? `<br><code class="snip">${e(s.snippet)}</code>` : ''}</li>`).join('')}</ol>`
    : '';
  return `<article class="finding sev-${f.severity}" data-sev="${f.severity}" data-search="${e(search)}">
  <h3><span class="badge sev-${f.severity}">${f.severity}</span> ${e(f.title)} <small>${e(f.ruleId)} · confidence ${f.confidence}</small></h3>
  <p class="loc"><code>${e(f.location.file)}:${f.location.line}:${f.location.column}</code></p>
  <p>${e(f.evidence.message)}</p>
  ${f.evidence.snippet ? `<pre>${e(f.evidence.snippet)}</pre>` : ''}
  ${trace}
  <details><summary>Details &amp; remediation</summary>
    <p>${e(f.description)}</p>
    <p><strong>Fix:</strong> ${e(f.remediation)}</p>
    <p>${[...f.cwe, ...f.owasp].map((x) => `<span class="tag">${e(x)}</span>`).join(' ')}</p>
    <ul>${f.references.map((r) => `<li>${e(r)}</li>`).join('')}</ul>
    <p class="fp">Fingerprint: <code>${e(f.fingerprint)}</code> · Source: ${e(f.origin)}</p>
  </details>
</article>`;
}

function details(title: string, rows: string[], headers: string[]): string {
  if (!rows.length) return '';
  return `<details><summary>${e(title)} (${rows.length})</summary><table><thead><tr>${headers.map((h) => `<th>${e(h)}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></details>`;
}

const FILTER_SCRIPT = `(function(){var q=document.getElementById('q');var boxes=[].slice.call(document.querySelectorAll('input.sev'));var items=[].slice.call(document.querySelectorAll('.finding'));function apply(){var t=(q.value||'').toLowerCase();var on={};boxes.forEach(function(b){on[b.value]=b.checked;});items.forEach(function(it){var ok=on[it.getAttribute('data-sev')]&&(!t||it.getAttribute('data-search').indexOf(t)!==-1);it.style.display=ok?'':'none';});}q.addEventListener('input',apply);boxes.forEach(function(b){b.addEventListener('change',apply);});})();`;

const STYLES = `
:root{--bg:#fff;--fg:#1a1d21;--muted:#5d6670;--card:#f5f6f8;--border:#e1e4e8;--crit:#8e24aa;--high:#d32f2f;--med:#ef6c00;--low:#1565c0;--info:#607d8b;--ok:#2e7d32;--warn:#b26a00}
@media (prefers-color-scheme:dark){:root{--bg:#15181c;--fg:#e6e8eb;--muted:#9aa4ae;--card:#1f2328;--border:#30363d;--warn:#f0a030}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
header,main{max-width:1100px;margin:0 auto;padding:16px}h1{margin:0 0 4px;font-size:22px}h2{font-size:18px;border-bottom:1px solid var(--border);padding-bottom:6px}
.meta,small,.fp{color:var(--muted)}.status{font-weight:600}.pass{color:var(--ok)}.fail{color:var(--high)}.warn{color:var(--warn)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:10px}.card{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:10px;display:flex;flex-direction:column;align-items:center}.card .n{font-size:24px;font-weight:700}
.filters{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin:10px 0}#q{flex:1;min-width:200px;padding:8px;border:1px solid var(--border);border-radius:6px;background:var(--card);color:var(--fg)}
.finding{border:1px solid var(--border);border-left:4px solid var(--info);border-radius:6px;padding:10px 14px;margin:10px 0;background:var(--card)}
.finding h3{margin:0 0 4px;font-size:15px}.badge{display:inline-block;color:#fff;border-radius:4px;padding:0 6px;font-size:11px;text-transform:uppercase;vertical-align:middle}
.sev-critical{border-left-color:var(--crit)}.badge.sev-critical,.card.sev-critical .n{color:var(--crit)}.badge.sev-critical{background:var(--crit);color:#fff}
.sev-high{border-left-color:var(--high)}.badge.sev-high{background:var(--high);color:#fff}.card.sev-high .n{color:var(--high)}
.sev-medium{border-left-color:var(--med)}.badge.sev-medium{background:var(--med);color:#fff}.card.sev-medium .n{color:var(--med)}
.sev-low{border-left-color:var(--low)}.badge.sev-low{background:var(--low);color:#fff}.card.sev-low .n{color:var(--low)}
.badge.sev-info{background:var(--info);color:#fff}
pre,code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}pre{background:var(--bg);border:1px solid var(--border);padding:8px;border-radius:4px;overflow-x:auto;white-space:pre-wrap;word-break:break-all}
.trace{margin:6px 0;padding-left:22px}.trace .k{display:inline-block;min-width:80px;color:var(--muted);font-size:12px}.snip{color:var(--muted)}
.tag{display:inline-block;border:1px solid var(--border);border-radius:10px;padding:0 8px;font-size:12px;margin:2px}
table{border-collapse:collapse;width:100%;margin:8px 0}th,td{text-align:left;padding:4px 8px;border-bottom:1px solid var(--border);vertical-align:top}.kv th{width:280px;color:var(--muted);font-weight:500}
details{margin:8px 0}summary{cursor:pointer;font-weight:600}.disclaimer{color:var(--muted);font-style:italic}.empty{color:var(--ok)}
`;

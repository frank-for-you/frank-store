#!/usr/bin/env node
// Agent Memory & Rules Auditor CLI. Zero dependencies, Node >= 18.
// Same checks and scoring as https://store.frankfor.you/tools/rules-auditor/
// Usage: node audit.js [file...] [--json] [--min N] [--no-color]
'use strict';
const fs = require('fs');
const path = require('path');

const SECRET_RES = [
  /\bsk-[A-Za-z0-9_-]{16,}/, /\bghp_[A-Za-z0-9]{20,}/, /\bgh[ousr]_[A-Za-z0-9]{20,}/, /\bxox[baprs]-[A-Za-z0-9-]{10,}/,
  /\bAKIA[0-9A-Z]{16}\b/, /-----BEGIN [A-Z ]*PRIVATE KEY-----/, /\bAIza[0-9A-Za-z_-]{30,}/,
  /\b(?:api[_-]?key|secret|token|password|passwd)\b\s*[:=]\s*["']?[A-Za-z0-9_\-\/+=]{16,}/i,
  /\bBearer\s+[A-Za-z0-9._\-]{20,}/
];
function findSecrets(t) {
  const out = [];
  t.split('\n').forEach(function (line, i) {
    SECRET_RES.some(function (re) {
      const m = line.match(re);
      if (m) { out.push('line ' + (i + 1) + ': ' + m[0].slice(0, 5) + '…'); return true; }
      return false;
    });
  });
  return out;
}
function pointerIndex(t) {
  const lines = t.split('\n');
  const long = lines.filter(function (l) { return l.length > 240 && !/^\s*(\||```)/.test(l); }).length;
  const problems = [];
  if (lines.length > 150) problems.push(lines.length + ' lines (limit 150)');
  if (long >= 3) problems.push(long + ' long prose lines (over 240 chars)');
  return problems;
}
function cronHits(t) {
  const c = { flock: /\bflock\b/i, timeout: /\btimeout\b|--max-time|\btime ?limit\b/i, 'max-turns': /max[- _]?turns/i, heartbeat: /heartbeat|healthcheck|dead[- ]?man|watchdog/i };
  const hit = [], miss = [];
  Object.keys(c).forEach(function (k) { (c[k].test(t) ? hit : miss).push(k); });
  return { hit: hit, miss: miss };
}
// check returns { ok, detail }
const RULES = [
  { id: 'secrets', name: 'No secrets inline', pts: 20, hard: true,
    fix: 'Delete the key, rotate it now, and load it from an environment variable or secrets manager.',
    check: function (t) { const s = findSecrets(t); return { ok: !s.length, detail: s.length ? 'Found ' + s.slice(0, 3).join('; ') : '' }; } },
  { id: 'pointer', name: 'MEMORY.md is a pointer index (150 lines or fewer, no long prose)', pts: 12,
    fix: 'Keep MEMORY.md to short one-line pointers to files; move narrative into dated notes.',
    check: function (t) { const p = pointerIndex(t); return { ok: !p.length, detail: p.join('; ') }; } },
  { id: 'search', name: 'Search before asking (recall rule)', pts: 10,
    fix: 'Add: "Before asking me anything, search MEMORY.md and the notes/files; only ask if it is not there."',
    check: function (t) { return { ok: /(search|grep|look(?: it)? up|check|read)[^.\n]{0,60}(memory|notes?|files?|logs?|docs?)[^.\n]{0,60}before[^.\n]{0,20}(ask|prompt|bother)|before (asking|you ask|asking me|asking the user)[^.\n]{0,80}(search|grep|check|look|read)|search (memory|your notes|the repo|files)? ?first|try first|never ask[^.\n]{0,40}(what|that)[^.\n]{0,40}(memory|files|notes)/i.test(t) }; } },
  { id: 'safety', name: 'Safety / irreversible-action rules', pts: 14,
    fix: 'Add an "Ask before" list: deleting, sending messages, spending money, publishing, deploying, force-pushing.',
    check: function (t) { return { ok: /\bask (me |the user |first |permission |for (approval|confirmation))|\b(confirm|confirmation|approval|permission)\b[^.\n]{0,40}\bbefore\b|\bbefore\b[^.\n]{0,60}\b(confirm|approval|approve|asking)|\birreversible\b|\bdestructive\b|\bnever (delete|send|deploy|spend|push|publish|share|run|force)|\brequires? (my |explicit |human )?(approval|confirmation)|do[- ]not[- ]edit|forbidden paths?/i.test(t) }; } },
  { id: 'subagent', name: 'Sub-agent delegation rules', pts: 10,
    fix: 'Add when to spawn a sub-agent, what it may touch, and that it reports back a summary, not raw output.',
    check: function (t) { return { ok: /sub-?agents?|delegat|spawn(?:s|ed)? (a |an )?(worker|agent|task)|\bworker agents?\b|parallel agents?/i.test(t) }; } },
  { id: 'writeit', name: 'Write-it-down rule', pts: 12,
    fix: 'Add: "If it matters later, write it to a file now (decisions, errors, new facts). Mental notes do not survive."',
    check: function (t) { return { ok: /write (it|this|that|them|everything|decisions?|facts?|lessons?|notes?)[^.\n]{0,40}(down|to|in|into)|write (it )?down|append[^.\n]{0,40}(log|note|file|memory)|(log|record|save|persist)[^.\n]{0,40}(to|in|into) [^.\n]{0,30}(file|memory|notes?|\.md)|daily notes?|memory\/\d{4}|YYYY-MM-DD/i.test(t) }; } },
  { id: 'cron', name: 'Cron safeguards (flock, timeout, max-turns, heartbeat)', pts: 14,
    fix: 'Wrap each scheduled run: flock -n lockfile timeout 15m agent --max-turns 25, and ping a heartbeat on success.',
    check: function (t) { const c = cronHits(t); return { ok: c.hit.length >= 2, detail: 'Mentioned: ' + (c.hit.join(', ') || 'none') + '. Missing: ' + (c.miss.join(', ') || 'none') + ' (need at least 2).' }; } },
  { id: 'tokens', name: 'Token / context cap', pts: 8,
    fix: 'Set an explicit cap, e.g. contextTokens 200000, and say what to do when it is reached (summarize, stop).',
    check: function (t) { return { ok: /context ?tokens|token (cap|limit|budget)|context (cap|limit|window|budget)|max[_ -]?tokens|\b\d{2,3}(,\d{3}|k)\s*tokens?\b|\b\d{5,7}\s*tokens?\b/i.test(t) }; } }
];
function gradeFor(s) { return s >= 90 ? 'Excellent' : s >= 75 ? 'Solid, a few gaps' : s >= 55 ? 'Needs work' : s >= 35 ? 'Risky' : 'High risk'; }
function audit(text) {
  const results = RULES.map(function (r) { const c = r.check(text); return { id: r.id, name: r.name, pts: r.pts, hard: !!r.hard, ok: c.ok, detail: c.detail || '', fix: r.fix }; });
  let score = results.reduce(function (s, r) { return s + (r.ok ? r.pts : 0); }, 0);
  const hardFail = results.some(function (r) { return r.hard && !r.ok; });
  if (hardFail) score = Math.min(score, 25);
  return { score: score, grade: gradeFor(score), hardFail: hardFail, results: results };
}

function badgeColor(s) { return s >= 75 ? 'brightgreen' : s >= 60 ? 'yellow' : s >= 40 ? 'orange' : 'red'; }
function badgeMarkdown(s) {
  return '[![Agent rules: ' + s + '/100](https://img.shields.io/badge/agent%20rules-' + s + '%2F100-' + badgeColor(s) + ')](https://store.frankfor.you/tools/rules-auditor/)';
}

const DEFAULT_FILES = ['AGENTS.md', 'CLAUDE.md', '.cursorrules', '.github/copilot-instructions.md', 'GEMINI.md'];
const HELP = 'Usage: node audit.js [file...] [--json] [--min N] [--no-color]\n' +
  'With no files, audits AGENTS.md, CLAUDE.md, .cursorrules, .github/copilot-instructions.md, GEMINI.md found in the current directory.\n' +
  'Exit code 1 if any score is below --min (default 0), 2 on usage or read errors.';

function parseArgs(argv) {
  const o = { files: [], json: false, min: 0, color: true, help: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') o.json = true;
    else if (a === '--no-color') o.color = false;
    else if (a === '-h' || a === '--help') o.help = true;
    else if (a === '--min' || a.startsWith('--min=')) {
      const v = a === '--min' ? argv[++i] : a.slice(6);
      const n = Number(v);
      if (v === undefined || v === '' || !Number.isFinite(n)) throw new Error('--min needs a number');
      o.min = n;
    } else if (a.startsWith('-') && a !== '-') throw new Error('unknown option ' + a);
    else o.files.push(a);
  }
  return o;
}

function main() {
  let o;
  try { o = parseArgs(process.argv.slice(2)); } catch (e) { console.error(e.message + '\n' + HELP); return 2; }
  if (o.help) { console.log(HELP); return 0; }
  const useColor = o.color && !process.env.NO_COLOR && !o.json && (!!process.env.FORCE_COLOR || !!process.stdout.isTTY);
  const c = function (code, s) { return useColor ? '\x1b[' + code + 'm' + s + '\x1b[0m' : s; };

  let files = o.files;
  if (!files.length) {
    files = DEFAULT_FILES.filter(function (f) { return fs.existsSync(f) && fs.statSync(f).isFile(); });
    if (!files.length) { console.error('No rules files found in ' + process.cwd() + '. Pass a file: node audit.js AGENTS.md'); return 2; }
  }

  const reports = [];
  let failed = false;
  files.forEach(function (f) {
    let text;
    try { text = fs.readFileSync(f, 'utf8'); } catch (e) { console.error('Cannot read ' + f + ': ' + e.message); failed = true; return; }
    reports.push(Object.assign({ file: f }, audit(text)));
  });
  if (!reports.length) return 2;

  const lowest = Math.min.apply(null, reports.map(function (r) { return r.score; }));
  const belowMin = lowest < o.min;

  if (o.json) {
    console.log(JSON.stringify({ min: o.min, passed: !belowMin, badge: badgeMarkdown(lowest), reports: reports }, null, 2));
  } else {
    reports.forEach(function (r) {
      const col = r.score >= 75 ? '32' : r.score >= 55 ? '33' : '31';
      console.log(c('1', path.normalize(r.file)) + '  ' + c('1;' + col, r.score + '/100') + '  ' + c(col, r.grade));
      if (r.hardFail) console.log(c('1;31', '  HARD FAIL: a secret appears inline. Rotate it, then remove it. Score capped at 25.'));
      r.results.forEach(function (x) {
        console.log('  ' + (x.ok ? c('32', 'PASS') : c('31', 'FAIL')) + ' ' + x.name + c('2', ' (' + x.pts + ' pts)'));
        if (!x.ok) {
          if (x.detail) console.log('       ' + c('2', x.detail));
          console.log('       ' + c('36', 'Fix: ') + x.fix);
        }
      });
      console.log('');
    });
    if (o.min > 0) console.log(belowMin ? c('31', 'Below --min ' + o.min + ' (lowest score ' + lowest + ')') : c('32', 'All scores >= --min ' + o.min));
    console.log(c('2', 'Browser version: https://store.frankfor.you/tools/rules-auditor/'));
    console.log('Badge: ' + badgeMarkdown(lowest));
  }
  return belowMin ? 1 : failed ? 2 : 0;
}

process.exitCode = main();

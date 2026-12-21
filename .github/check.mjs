import { test } from 'node:test';
import { createRequire } from 'node:module';
// Privacy checks for Glyphbeat. Diagnostics deliberately omit matched values.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { lstatSync, readFileSync, readdirSync } from 'node:fs';
import { dirname, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

export const ALLOWED_FILES = Object.freeze([
  '.github/check.mjs', '.github/workflows/check.yml', '.gitignore',
  'README.md', 'LICENSE', 'index.html', 'icon.svg', 'manifest.webmanifest',
]);

const NOREPLY = /^(?:\d+\+)?[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?(?:\[bot\])?@users\.noreply\.github\.com$/i;
const GITHUB_SERVICE = Object.freeze({ name: 'GitHub', email: 'noreply@github.com' });
const EMAIL = /[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi;
const CONTENT_RULES = [
  ['private-key', /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/],
  ['github-token', /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b/],
  ['cloud-access-key', /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/],
  ['service-secret', /\b(?:sk-[A-Za-z0-9_-]{24,}|[sr]k_live_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{16,})\b/],
  ['jwt', /\beyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\b/],
  ['personal-path', /(?:[A-Za-z]:[\\/]Users[\\/][^\s\\/"'<>]+|\/(?:Users|home)\/[^/\s"'<>]+\/)/],
  ['private-drive-link', /https:\/\/(?:drive|docs)\.google\.com\/(?:file\/d\/|document\/d\/|spreadsheets\/d\/|presentation\/d\/|drive\/folders\/)/i],
  ['embedded-url-password', /https?:\/\/[^\s:@/]+:[^\s@/]+@/i],
  ['embedded-secret', /\b(?:api[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|password)\b["']?\s*[:=]\s*["'][A-Za-z0-9+/_=.-]{24,}["']/i],
];
const RUNTIME_RULES = [
  ['runtime-network-api', /\b(?:fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon)\s*\(/],
  ['external-runtime-resource', /<(?:script|link|img|iframe|audio|video|source)\b[^>]*\b(?:src|href|srcset)\s*=\s*["']\s*(?:https?:)?\/\//i],
  ['external-css-resource', /(?:@import\s*|url\(\s*)["']?(?:https?:)?\/\//i],
  ['remote-form', /<form\b[^>]*\baction\s*=\s*["']\s*(?:https?:)?\/\//i],
];

function finding(path, code, text, offset = 0) {
  return { path, code, line: text.slice(0, offset).split('\n').length };
}

export function inspectText(path, text) {
  const findings = [];
  for (const [code, pattern] of [...CONTENT_RULES, ...(path.endsWith('index.html') ? RUNTIME_RULES : [])]) {
    const match = pattern.exec(text);
    if (match) findings.push(finding(path, code, text, match.index));
  }
  for (const match of text.matchAll(EMAIL)) {
    const candidate = match[0].replace(/^['`]+/, '');
    if (!NOREPLY.test(candidate) && candidate !== GITHUB_SERVICE.email) findings.push(finding(path, 'personal-email', text, match.index));
  }
  if (text.includes('\0')) findings.push({ path, code: 'unexpected-binary-content' });
  return findings;
}

export function inspectCommit(metadata, { project = 'Glyphbeat', allowedAliases = [] } = {}) {
  const commit = metadata.commit ?? metadata;
  const findings = [];
  for (const role of ['author', 'committer']) {
    const person = commit[role] ?? {};
    const email = typeof person.email === 'string' ? person.email : '';
    const service = email === GITHUB_SERVICE.email && person.name === GITHUB_SERVICE.name;
    if (!NOREPLY.test(email) && !service) findings.push({ code: 'commit-email', role });
    const alias = email.split('@')[0].replace(/^\d+\+/, '');
    const allowedNames = new Set([project, `${project} contributors`, `${project} maintainers`, ...allowedAliases]);
    if (NOREPLY.test(email)) allowedNames.add(alias);
    if (service) allowedNames.add(GITHUB_SERVICE.name);
    if (!allowedNames.has(person.name)) findings.push({ code: 'commit-name', role });
  }
  return findings;
}

// Call this on the result of the actual exporter, with a synthetic sentinel input.
// Never pass a real user's text into test diagnostics.
export function inspectDefaultExport(artifact, { sourceText = '' } = {}) {
  const findings = [];
  const privateField = /(?:source|original|input|prompt|token|motif|raw|character|hash)/i;
  const seen = new WeakSet();
  function visit(value, path) {
    if (typeof value === 'string' && sourceText.length >= 4 && value.includes(sourceText)) {
      findings.push({ path, code: 'source-in-default-export' });
    }
    if (!value || typeof value !== 'object' || seen.has(value)) return;
    seen.add(value);
    for (const [key, child] of Object.entries(value)) {
      const childPath = `${path}.${key}`;
      if (privateField.test(key)) findings.push({ path: childPath, code: 'source-field-in-default-export' });
      visit(child, childPath);
    }
  }
  visit(artifact, 'export');
  return findings;
}

function localFiles(root) {
  const result = [];
  function visit(directory) {
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
      if (entry.name === '.git') continue;
      const absolute = resolve(directory, entry.name);
      if (entry.isDirectory()) visit(absolute);
      else result.push(relative(root, absolute).split(sep).join('/'));
    }
  }
  visit(root);
  return result;
}

export function inspectRepository(root, { files, requireAllFiles = true, checkHistory = true } = {}) {
  const findings = [];
  let inGit = false;
  if (!files) {
    try {
      execFileSync('git', ['rev-parse', '--show-toplevel'], { cwd: root, stdio: ['ignore', 'pipe', 'ignore'] });
      inGit = true;
      files = execFileSync('git', ['ls-files', '-z', '--cached', '--others', '--exclude-standard'],
        { cwd: root, encoding: 'utf8' }).split('\0').filter(Boolean);
    } catch { files = localFiles(root); }
  }
  const uniqueFiles = [...new Set(files)].sort();
  for (const path of uniqueFiles) {
    if (!ALLOWED_FILES.includes(path)) { findings.push({ path, code: 'unexpected-file' }); continue; }
    const absolute = resolve(root, path);
    if (!lstatSync(absolute).isFile() || lstatSync(absolute).isSymbolicLink()) {
      findings.push({ path, code: 'unexpected-file-type' }); continue;
    }
    findings.push(...inspectText(path, readFileSync(absolute, 'utf8')));
  }
  if (requireAllFiles) for (const path of ALLOWED_FILES) {
    if (!uniqueFiles.includes(path)) findings.push({ path, code: 'missing-file' });
  }
  if (checkHistory && inGit) {
    const rows = execFileSync('git', ['log', '--all', '--format=%H%x1f%an%x1f%ae%x1f%cn%x1f%ce%x1e'],
      { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).split('\x1e').filter(row => row.trim());
    for (const row of rows) {
      const [sha, authorName, authorEmail, committerName, committerEmail] = row.trim().split('\x1f');
      const commit = { author: { name: authorName, email: authorEmail }, committer: { name: committerName, email: committerEmail } };
      for (const issue of inspectCommit(commit)) findings.push({ ...issue, commit: sha });
    }
  }
  return { ok: findings.length === 0, files: uniqueFiles.length, findings };
}

export function selfTest() {
  const noreply = ['123+alias', 'users.noreply.github.com'].join('@');
  const personal = ['someone', 'example.org'].join('@');
  const safe = { author: { name: 'alias', email: noreply }, committer: { name: 'alias', email: noreply } };
  assert.equal(inspectCommit(safe).length, 0);
  assert.equal(inspectCommit({ author: safe.author, committer: GITHUB_SERVICE }).length, 0);
  assert(inspectCommit({ author: safe.author, committer: { ...GITHUB_SERVICE, name: 'Private Name' } }).length);
  const bot = { name: 'github-actions[bot]', email: '41898282+github-actions[bot]@users.noreply.github.com' };
  assert.equal(inspectCommit({ author: bot, committer: bot }).length, 0);
  assert(inspectCommit({ ...safe, committer: { name: 'alias', email: personal } }).some(f => f.code === 'commit-email'));
  assert(inspectCommit({ ...safe, author: { name: 'A Private Name', email: noreply } }).some(f => f.code === 'commit-name'));
  assert.equal(inspectText('README.md', noreply).length, 0);
  assert(inspectText('README.md', personal).some(f => f.code === 'personal-email'));
  const examples = [
    ['github-token', ['ghp_', 'a'.repeat(36)].join('')],
    ['private-key', ['-----BEGIN ', 'PRIVATE KEY-----'].join('')],
    ['personal-path', ['C:', '\\Users\\', 'someone', '\\audio.wav'].join('')],
    ['personal-path', ['/', 'home', '/', 'someone', '/', 'audio.wav'].join('')],
    ['cloud-access-key', ['AKIA', 'A'.repeat(16)].join('')],
    ['service-secret', ['sk-', 'a'.repeat(30)].join('')],
    ['runtime-network-api', ['fet', 'ch(', 'url', ')'].join('')],
    ['external-runtime-resource', ['<script src="', 'https:', '//example.org/a.js"></script>'].join('')],
  ];
  for (const [code, text] of examples) assert(inspectText('index.html', text).some(f => f.code === code), code);
  const musical = { version: 1, tracks: { melody: [{ pitch: 60, beat: 0, duration: 1, velocity: 80 }] } };
  assert.equal(inspectDefaultExport(musical).length, 0);
  for (const field of ['sourceText', 'raw', 'sourceHash', 'motifId', 'sourceIndex', 'source']) {
    assert(inspectDefaultExport({ tracks: { melody: [{ pitch: 60, [field]: 'synthetic' }] } }).length, field);
  }
  assert(inspectDefaultExport({ title: 'synthetic secret' }, { sourceText: 'synthetic secret' }).length);
  const ownSource = readFileSync(fileURLToPath(import.meta.url), 'utf8');
  assert.equal(inspectText('.github/check.mjs', ownSource).length, 0, 'The scanner must not flag its own test fixtures.');
  return { ok: true, checks: 25 };
}

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const appHtml = readFileSync(resolve(root, 'index.html'), 'utf8');
const modules = {};
for (const [part, name] of [['engine','TextMusicEngine'],['midi','TextMusicMidi'],['audio','TextMusicAudio'],['export','GlyphbeatExport']]) {
  const opening = '<script id="glyphbeat-' + part + '">';
  const start = appHtml.indexOf(opening) + opening.length;
  const end = appHtml.indexOf('</script>', start);
  assert.ok(start >= opening.length && end > start, 'Missing runtime section: ' + part);
  Function('module', appHtml.slice(start, end))(undefined);
  modules['../src/' + (part === 'export' ? 'score-export' : part) + '.js'] = globalThis[name];
}
const nativeRequire = createRequire(import.meta.url);
const require = name => Object.hasOwn(modules, name) ? modules[name] : nativeRequire(name);

// engine.test.js
{
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {generate,hashText,inScale,STYLES,getSourceUnits}=require('../src/engine.js');
const {exportMidi}=require('../src/midi.js');

test('text hashing is deterministic across Unicode strings',()=>{
  assert.equal(hashText('π 🧪 emoji'),hashText('π 🧪 emoji'));
  assert.notEqual(hashText('π 🧪 emoji'),hashText('π 🧪 emoji '));
});
test('same input/settings yields identical music',()=>{
  const a=generate('function demo() { return 42; }',{filter:67,style:'jazz',complexity:77,key:'auto'});
  const b=generate('function demo() { return 42; }',{filter:67,style:'jazz',complexity:77,key:'auto'});
  assert.deepEqual(a,b);
});
test('different inputs produce distinct source fingerprints and melodies',()=>{
  const a=generate('abcdefgh',{filter:75});
  const b=generate('abcdefgh!',{filter:75});
  assert.notEqual(a.sourceHash,b.sourceHash);
  assert.notDeepEqual(a.tracks.melody,b.tracks.melody);
});
test('zero filtering preserves raw MIDI pitch, onset, duration, velocity',()=>{
  const s=generate('abcde ()[]=\nDEF 12345',{filter:0,complexity:100});
  assert.equal(s.tracks.chords.length,0);
  assert.equal(s.tracks.bass.length,0);
  assert.equal(s.tracks.drums.length,0);
  for (let i=0;i<s.raw.length;i++) {
    for (const k of ['pitch','beat','duration','velocity','source','sourceIndex'])
      assert.equal(s.raw[i][k],s.tracks.melody[i][k]);
  }
});
test('full filtering brings melody entirely into specified musical scale',()=>{
  for (const style of Object.keys(STYLES)) {
    const score=generate('const a = [0, 1, 2, 3, 4];',{filter:100,style,key:7});
    assert.ok(score.tracks.melody.length>0);
    for (const n of score.tracks.melody) assert.ok(inScale(n.pitch,7,score.scale),`${style} off scale: ${n.pitch}`);
  }
});
test('notes stay within score bounds and finite musical ranges',()=>{
  const source='♬ (write fun stuff) ∑'.repeat(500);
  for (const bars of [4,8,16]) for (const filter of [0,1,50,99,100]) {
    const score=generate(source,{bars,filter,complexity:100,bpm:200});
    assert.ok(score.stats.usedCharacters<=160);
    for (const n of score.allNotes) {
      assert.ok(Number.isFinite(n.beat)&&Number.isFinite(n.duration));
      assert.ok(n.beat>=0 && n.beat<bars*4,`out-of-bounds onset ${n.beat}`);
      assert.ok(n.duration>0 && n.duration<bars*4+0.2);
      assert.ok(n.pitch>=0 && n.pitch<=127);
      assert.ok(n.velocity>=1 && n.velocity<=127);
    }
  }
});
test('empty input produces empty arrangement',()=>{
  const score=generate('',{filter:100,complexity:100});
  assert.equal(score.raw.length,0);
  assert.equal(score.allNotes.length,0);
  assert.equal(score.stats.usedCharacters,0);
});
test('style and musical sliders control arrangement complexity',()=>{
  const text='The same input text repeated: musical texture. '.repeat(4);
  const raw=generate(text,{filter:0,complexity:100});
  const sparse=generate(text,{filter:100,complexity:0});
  const layered=generate(text,{filter:100,complexity:100});
  assert.equal(raw.tracks.chords.length,0);
  assert.equal(sparse.tracks.chords.length,0);
  assert.ok(layered.tracks.chords.length>0 && layered.tracks.bass.length>0 && layered.tracks.drums.length>0);
  assert.ok(layered.allNotes.length>sparse.allNotes.length);
});
test('swing delays the offbeat eighth and interpolates adjacent sixteenths',()=>{
  const text='x'.repeat(64); // 16 beats, four source units per beat.
  for (const [style,expected] of [
    ['jazz',[0,.30,.60,.80]],
    ['electronic',[0,.2575,.515,.7575]],
    ['classical',[0,.25,.50,.75]],
  ]) {
    const score=generate(text,{style,bars:4,filter:100,complexity:0,key:0});
    assert.equal(score.tracks.melody.length,64);
    for(let i=0;i<64;i++) {
      const target=Math.floor(i/4)+expected[i%4];
      assert.ok(Math.abs(score.tracks.melody[i].beat-target)<1e-8,
        `${style}: incorrect swung subdivision ${i}`);
    }
  }
});
test('swing blends from raw timing without changing the raw source mapping',()=>{
  const source='x'.repeat(64), options={style:'jazz',bars:4,complexity:0,key:0};
  const raw=generate(source,{...options,filter:0});
  const full=generate(source,{...options,filter:100});
  const half=generate(source,{...options,filter:50});
  assert.deepEqual(full.raw,raw.raw);
  assert.deepEqual(half.raw,raw.raw);
  for(let i=0;i<64;i++) {
    assert.equal(raw.tracks.melody[i].beat,raw.raw[i].beat);
    const expected=(raw.raw[i].beat+full.tracks.melody[i].beat)/2;
    assert.ok(Math.abs(half.tracks.melody[i].beat-expected)<=.00011);
  }
});
test('backing hi-hats share melody swing while quarter-beat drum anchors stay fixed',()=>{
  const text='x'.repeat(64);
  for (const style of Object.keys(STYLES)) {
    const settings={style,bars:4,complexity:100,key:0};
    const full=generate(text,{...settings,filter:100});
    const partial=generate(text,{...settings,filter:60});
    const zero=generate(text,{...settings,filter:0});
    assert.deepEqual(full.raw,zero.raw);
    assert.deepEqual(partial.raw,zero.raw);
    assert.equal(zero.tracks.drums.length,0);
    for (const [score,blend] of [[full,1],[partial,.6]]) {
      const hats=score.tracks.drums.filter(n=>n.kind==='hat');
      assert.equal(hats.length,32);
      for (let i=0;i<hats.length;i++) {
        const target=i*.5+(i%2 ? STYLES[style].swing*.5*blend : 0);
        assert.ok(Math.abs(hats[i].beat-target)<.00011,`${style}: hat ${i} out of groove`);
        if (blend===1) assert.equal(hats[i].beat,full.tracks.melody[i*2].beat);
        assert.ok(hats[i].beat+hats[i].duration<=score.beats);
      }
      const anchors=score.tracks.drums.filter(n=>n.kind!=='hat');
      assert.deepEqual(anchors.map(n=>n.beat),Array.from({length:16},(_,i)=>i));
    }
  }
});
test('long source samples beginning and end',()=>{
  const src='abc'.repeat(200)+'Ω';
  const sampled=getSourceUnits(src,64);
  assert.equal(sampled[0].ch,'a');
  assert.equal(sampled.at(-1).ch,'Ω');
});
test('sparse nonempty inputs recover missed symbols without collapsing their timing slots',()=>{
  // All 64 evenly spaced anchors are whitespace; meaningful symbols lie between them.
  const chars=Array(631).fill(' ');
  chars[101]='{'; chars[102]='x'; chars[211]='🧪'; chars[501]='}';
  const source=chars.join('');
  const units=getSourceUnits(source,64);
  assert.equal(units.length,64);
  assert.deepEqual(units.filter(u=>u.ch!==' '),[
    {ch:'{',index:101,depth:0},{ch:'🧪',index:211,depth:1},{ch:'}',index:501,depth:1}
  ]);
  assert.equal(units[10].index,101);
  assert.equal(units[21].index,211);
  assert.equal(units[50].index,501);
  assert.ok(units.every((u,i)=>i===0||u.index>units[i-1].index));
  const raw=generate(source,{bars:4,filter:0,complexity:100});
  const filtered=generate(source,{bars:4,filter:100,complexity:100});
  assert.deepEqual(raw.tracks.melody,raw.raw.map(n=>({...n,track:'melody'})));
  assert.deepEqual(raw.raw,filtered.raw);
  assert.deepEqual(raw.raw.map(n=>n.sourceIndex),[101,211,501]);
  assert.equal(raw.stats.usedCharacters,64);
  assert.equal(generate(' '.repeat(631),{bars:4}).raw.length,0);
  // Ordinary inputs with at least one sounding anchor keep their existing mapping.
  chars[0]='a';
  assert.deepEqual(getSourceUnits(chars.join(''),64).map(u=>u.index),Array.from({length:64},(_,i)=>i*10));
});
function decodeVlq(data,pos) {
  let value=0, n=0, b;
  do { b=data[pos+n];value=(value<<7)|(b&127);n++;assert.ok(n<=4); } while (b&128);
  return [value,n];
}
test('sampled notes retain structural context of skipped delimiters and Unicode offsets',()=>{
  // Both delimiters fall between anchors at the 64-unit sampling budget.
  const chars=Array(321).fill('x');
  chars[1]='🧪'; chars[2]='{'; chars[318]='}';
  const source=chars.join('');
  const full=getSourceUnits(source,321);
  for (const budget of [64,128,160]) {
    const units=getSourceUnits(source,budget);
    assert.equal(units.length,budget);
    assert.equal(units[0].index,0); assert.equal(units.at(-1).index,320);
    for (const unit of units) {
      assert.equal(unit.ch,chars[unit.index]);
      const expected=unit.index>2 && unit.index<=318 ? 1 : 0;
      assert.equal(unit.depth,expected);
      assert.equal(unit.depth,full[unit.index].depth);
    }
  }
});
test('shared raw pitches and velocities are independent of the sampling budget',()=>{
  const chars=Array(321).fill('x'); chars[2]='{'; chars[318]='}';
  const source=chars.join('');
  const scores=[4,8,16].map(bars=>generate(source,{bars,filter:0,key:0}));
  const maps=scores.map(s=>new Map(s.raw.map(n=>[n.sourceIndex,n])));
  let compared=0;
  for (const [index,note] of maps[0]) for (const other of maps.slice(1)) {
    const match=other.get(index);
    if (match) {
      assert.equal(note.pitch,match.pitch,'pitch at code-point '+index);
      assert.equal(note.velocity,match.velocity,'velocity at code-point '+index);
      if(index>2 && index<318) compared++;
    }
  }
  assert.ok(compared>0);
});
test('deep nesting stays saturated until excess opens close; unmatched closers stay at zero',()=>{
  const text='}'+ '{'.repeat(20)+'x'+'}'.repeat(5)+'y'+'}'.repeat(15)+'z}w';
  const units=getSourceUnits(text,100);
  for(const [ch,depth] of [['x',16],['y',15],['z',0],['w',0]]) {
    assert.equal(units.find(unit=>unit.ch===ch).depth,depth);
  }
});
test('MIDI is valid type-1 file with five independently sized tracks and correct delta times',()=>{
  const score=generate('console.log("HELLO WORLD");',{filter:65,complexity:90});
  const b=exportMidi(score);
  const ascii=(s)=>Array.from(s).map(c=>c.charCodeAt(0));
  assert.deepEqual(Array.from(b.slice(0,4)),ascii('MThd'));
  assert.equal((b[8]<<8)|b[9],1); // format type 1
  assert.equal((b[10]<<8)|b[11],5); // 1 tempo track + 4 voices
  assert.equal((b[12]<<8)|b[13],480);
  let cursor=14, totalNotes=0;
  for (let track=0;track<5;track++) {
    assert.deepEqual(Array.from(b.slice(cursor,cursor+4)),ascii('MTrk'));
    const size=(b[cursor+4]*2**24+b[cursor+5]*2**16+b[cursor+6]*2**8+b[cursor+7])>>>0;
    const end=cursor+8+size;
    assert.ok(end<=b.length);
    cursor+=8;
    let lastTick=0, running=0, sawEnd=false;
    while (cursor<end) {
      const [delta,byteCount]=decodeVlq(b,cursor);cursor+=byteCount;lastTick+=delta;
      assert.ok(lastTick<1_000_000);
      let status=b[cursor++];
      if (status<0x80){cursor--;status=running;} else if (status<0xf0)running=status;
      if (status===0xff) {
        const meta=b[cursor++];const [len,ilen]=decodeVlq(b,cursor);cursor+=ilen;
        if (meta===0x2f){assert.equal(len,0);sawEnd=true;}
        cursor+=len;
      } else if (status===0xf0 || status===0xf7) {
        const [len,n]=decodeVlq(b,cursor);cursor+=n+len;
      } else {
        const cmd=status&0xf0;
        const nbytes=cmd===0xc0||cmd===0xd0?1:2;
        if (cmd===0x90&&b[cursor+1]>0)totalNotes++;
        cursor+=nbytes;
      }
    }
    assert.equal(cursor,end);assert.ok(sawEnd);
  }
  assert.equal(cursor,b.length);
  assert.equal(totalNotes,score.allNotes.length);
});

test('repeated Unicode and source-code tokens are detected by code-point offsets',()=>{
  const {detectRepeatedTokens}=require('../src/engine.js');
  const t=detectRepeatedTokens('🧪 café plus café plus 🧪');
  assert.equal(t.uniqueMotifs,2);
  assert.equal(t.occurrences,4);
  assert.equal(t.locations.get(2).position,0); // c in first café, after emoji and space
  assert.equal(t.locations.get(12).position,0); // c in second café
  assert.equal(t.locations.get(2).motifId,t.locations.get(12).motifId);
});

test('repeated words produce identical high-filter melodic pitch contours',()=>{
  const s=generate('fibonacci   fibonacci   fibonacci',{filter:100,complexity:0,key:0,bars:8});
  const groups=new Map();
  for(const n of s.tracks.melody) if(n.motifId){
    const k=Math.floor(n.sourceIndex/12); // each word starts at 0, 12, 24
    if(!groups.has(k))groups.set(k,[]);
    groups.get(k).push([n.motifPosition,n.pitch]);
  }
  assert.equal(s.stats.uniqueMotifs,1);
  assert.equal(s.stats.motifOccurrences,3);
  assert.equal(groups.size,3);
  assert.deepEqual(groups.get(0),groups.get(1));
  assert.deepEqual(groups.get(1),groups.get(2));
  assert.ok(s.tracks.melody.every(n=>inScale(n.pitch,0,s.scale)));
});

test('repeated motifs leave unfiltered character-derived mapping unaltered',()=>{
  const s=generate('lambda lambda lambda',{filter:0,complexity:100});
  for(let i=0;i<s.raw.length;i++){
    for(const k of ['pitch','beat','duration','velocity']) assert.equal(s.tracks.melody[i][k],s.raw[i][k]);
  }
  assert.equal(s.tracks.chords.length,0);
});

test('chord selector favors consonance with given melody while returning valid degree',()=>{
  const {chooseChordDegree}=require('../src/engine.js');
  const scale=STYLES.classical.scale;
  const melody=[{pitch:60,beat:0,duration:1,velocity:100},
    {pitch:64,beat:1,duration:1,velocity:100},
    {pitch:67,beat:2,duration:1,velocity:100}];
  const degree=chooseChordDegree(melody,0,scale,0,4,null);
  assert.equal(degree,0); // C-E-G triad over C major
  assert.equal(chooseChordDegree([],0,scale,0,4,null),4);
});

test('stereo panning is safe, centered for bass/drums and deterministic',()=>{
  const {voicePan}=require('../src/audio.js');
  assert.equal(voicePan({track:'bass',pitch:36,beat:2}),0);
  assert.equal(voicePan({track:'drums',pitch:38,beat:1}),0);
  for(const track of ['melody','chords']) for(let p=0;p<128;p++){
    const n={track,pitch:p,beat:123.45};
    assert.ok(voicePan(n)>=-.32 && voicePan(n)<=.32);
    assert.equal(voicePan(n),voicePan({...n}));
  }
});

}

// music-regressions.test.js
{
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {createHash}=require('node:crypto');
const {generate,detectRepeatedTokens,chooseChordDegree,STYLES}=require('../src/engine.js');
const {exportMidi}=require('../src/midi.js');

test('combining marks stay inside repeated tokens at original code-point offsets',()=>{
  for (const token of ['किरण','हिन्दी','cafe\u0301']) {
    const chars=Array.from(token), offset=2+chars.length+1;
    const result=detectRepeatedTokens('🧪 '+token+' '+token);
    assert.equal(result.uniqueMotifs,1);
    assert.equal(result.occurrences,2);
    assert.equal(result.locations.size,chars.length*2);
    for (let position=0;position<chars.length;position++) {
      assert.equal(result.locations.get(2+position).position,position);
      assert.equal(result.locations.get(offset+position).position,position);
      assert.equal(result.locations.get(offset+position).token,token.normalize('NFC'));
    }
  }
});

test('sampled motif locations stay bounded without changing full occurrence statistics',()=>{
  const {getSourceUnits,detectRepeatedTokens,generate}=require('../src/engine.js');
  const source='alpha cafe\u0301 café { repeatedName } '.repeat(120);
  const wanted=new Set(getSourceUnits(source,160).map(u=>u.index));
  const full=detectRepeatedTokens(source), sparse=detectRepeatedTokens(source,wanted);
  assert.equal(full.uniqueMotifs,sparse.uniqueMotifs);
  assert.equal(full.occurrences,sparse.occurrences);
  assert.ok(full.locations.size>wanted.size*8);
  assert.ok(sparse.locations.size>0 && sparse.locations.size<=wanted.size);
  for (const index of wanted) assert.deepEqual(sparse.locations.get(index),full.locations.get(index));
  for (const index of sparse.locations.keys()) assert.ok(wanted.has(index));
  const score=generate(source,{bars:16,style:'jazz',filter:65});
  assert.equal(score.stats.uniqueMotifs,full.uniqueMotifs);
  assert.equal(score.stats.motifOccurrences,full.occurrences);
  for(const n of score.raw){
    const location=full.locations.get(n.sourceIndex);
    assert.equal(n.motifId,location?.motifId);
    assert.equal(n.motifPosition,location?.position);
  }
});

test('NFC-equivalent words share motif identities without changing their original offsets',()=>{
  const a='caf\u00e9', b='cafe\u0301';
  const motifs=detectRepeatedTokens(a+' '+b);
  assert.equal(motifs.uniqueMotifs,1);
  assert.equal(motifs.occurrences,2);
  assert.equal(motifs.locations.get(3).motifId,motifs.locations.get(5).motifId);
  assert.equal(motifs.locations.get(3).canonicalPosition,3);
  assert.equal(motifs.locations.get(8).canonicalPosition,3);
  assert.equal(motifs.locations.get(9).canonicalPosition,3);
  assert.equal(motifs.locations.get(9).position,4);
  const result=generate(a+' '+b,{filter:100,complexity:0,key:0,bars:4});
  const left=result.tracks.melody.filter(n=>n.sourceIndex<4).map(n=>n.pitch);
  const right=result.tracks.melody.filter(n=>n.sourceIndex>=5).map(n=>n.pitch);
  assert.deepEqual(left,right.slice(0,4));
  assert.equal(right[3],right[4]);
  const raw=generate(a+' '+b,{filter:0,complexity:100,key:0});
  assert.deepEqual(raw.tracks.melody.map(({pitch,beat,duration,velocity})=>({pitch,beat,duration,velocity})),
    raw.raw.map(({pitch,beat,duration,velocity})=>({pitch,beat,duration,velocity})));
  assert.equal(raw.tracks.chords.length,0);
});

test('inverted chords remain ascending diatonic tones within a usable register',()=>{
  const {voiceLeadChord}=require('../src/engine.js');
  for(const style of Object.values(STYLES)) for(let tonic=0;tonic<12;tonic++) {
    let previous=null;
    for(const degree of style.progression) {
      for(const strength of [0,.4,1]) {
        const chord=voiceLeadChord(tonic,style.scale,degree,3,previous,strength);
        assert.equal(chord.length,3);
        assert(chord.every((pitch,i)=>pitch>=43&&pitch<=86&&(i===0||pitch>chord[i-1])));
        assert(chord.every(p=>style.scale.some(s=>(p-tonic-s)%12===0)));
        assert.deepEqual(chord,voiceLeadChord(tonic,style.scale,degree,3,previous,strength));
      }
      previous=voiceLeadChord(tonic,style.scale,degree,3,previous,1);
    }
  }
});

test('strong voice leading reduces progression jumps without changing source melody',()=>{
  const {voiceLeadChord}=require('../src/engine.js');
  const scale=STYLES.classical.scale,degrees=[0,4,5,3,0,4,5,0];
  const fixed=degrees.map(d=>[0,2,4].map(j=>48+scale[(d+2*j)%scale.length]+12*Math.floor((d+2*j)/scale.length)));
  let previous=null;
  const led=degrees.map(d=>previous=voiceLeadChord(0,scale,d,3,previous,1));
  const movement=arr=>arr.slice(1).reduce((sum,p,i)=>sum+p.reduce((s,x,j)=>s+Math.abs(x-arr[i][j]),0),0);
  assert(movement(led)<movement(fixed),`expected smoother motion: ${movement(led)} versus ${movement(fixed)}`);
  const source='for(let x=0;x<8;x++){ if(x%2){ update(x); } }';
  const a=generate(source,{style:'classical',filter:0,complexity:100,bars:8});
  const b=generate(source,{style:'classical',filter:100,complexity:100,bars:8});
  assert.deepEqual(a.tracks.melody,a.raw.map(n=>({...n,track:'melody'})));
  assert(b.tracks.chords.length>0);
});

test('bass root releases before the second-half note at every arrangement strength',()=>{
  const source='synthetic groove groove';
  for (const style of Object.keys(STYLES)) for (const bars of [4,8,16]) {
    for (const complexity of [0,5,33,34,65,100]) {
      const score=generate(source,{style,bars,filter:100,complexity,key:0});
      const bass=score.tracks.bass;
      assert.equal(bass.length,complexity===0?0:bars*(complexity>33?2:1));
      for (let i=0;i<bass.length;i++) {
        const n=bass[i];
        const end=n.beat+n.duration;
        assert.ok(end<=(bass[i+1]?.beat??score.beats)+1e-8,`${style}: overlapping bass notes at ${n.beat}`);
        if (n.beat%4===0) assert.equal(n.duration,complexity>33?2:Number((1.65+complexity/100*1.5).toFixed(4)));
        else assert.equal(n.duration,1.6);
      }
      assert.deepEqual(score.raw,generate(source,{style,bars,filter:0,complexity,key:0}).raw);
    }
  }
});

test('dollar-prefixed identifiers retain distinct motifs and source offsets',()=>{
  const result=detectRepeatedTokens('🧪 $name $name name name');
  assert.equal(result.uniqueMotifs,2);
  assert.equal(result.locations.get(2).token,'$name');
  assert.equal(result.locations.get(8).position,0);
  assert.equal(result.locations.get(14).token,'name');
  assert.equal(result.locations.get(2).motifId,result.locations.get(8).motifId);
  assert.notEqual(result.locations.get(2).motifId,result.locations.get(14).motifId);
});

test('expanded motif recognition preserves the original raw musical mapping',()=>{
  const score=generate('🧪 $tone = cafe\u0301; $tone = cafe\u0301;',
    {filter:0,complexity:100,bars:4,key:0});
  const musicalFields=notes=>notes.map(({pitch,beat,duration,velocity,source,sourceIndex})=>
    ({pitch,beat,duration,velocity,source,sourceIndex}));
  const raw=musicalFields(score.raw);
  assert.deepEqual(musicalFields(score.tracks.melody),raw);
  // Captured from the recovered implementation before changing token parsing.
  assert.equal(createHash('sha256').update(JSON.stringify(raw)).digest('hex'),
    '345e3a87e15812b6ca64e83fc4b76609fe630ce9374228c33b6c5f624f396597');
  assert.equal(score.tracks.chords.length,0);
});

test('harmony includes held notes and excludes notes ending exactly at the bar',()=>{
  const scale=STYLES.classical.scale;
  const held=[60,64,67].map(pitch=>({pitch,beat:3,duration:4,velocity:100}));
  assert.equal(chooseChordDegree(held,1,scale,0,4,null),0);
  assert.equal(chooseChordDegree(held.map(n=>({...n,duration:1})),1,scale,0,4,null),4);
});

test('harmony weights only the duration overlapping the selected bar',()=>{
  const melody=[
    ...[60,64,67].map(pitch=>({pitch,beat:3.99,duration:8,velocity:100})),
    ...[67,71,74].map(pitch=>({pitch,beat:0,duration:.5,velocity:100}))
  ];
  assert.equal(chooseChordDegree(melody,0,STYLES.classical.scale,0,0,null),4);
});

test('harmony influence retains progression at zero and accepts melody at full weight',()=>{
  const melody=[60,64,67].map(pitch=>({pitch,beat:0,duration:2,velocity:100}));
  const select=influence=>chooseChordDegree(melody,0,STYLES.classical.scale,0,4,null,influence);
  assert.equal(select(0),4);
  assert.equal(select(1),0);
  assert.equal(select(undefined),select(1));
});

test('electronic chord pulses fade through the former 65 percent boundary',()=>{
  const velocities=[64,65,66].map(filter=>generate('pulse pulse pulse',
    {style:'electronic',filter,complexity:100,bars:4,key:0})
    .tracks.chords.filter(n=>n.beat===2.01).map(n=>n.velocity));
  assert.equal(velocities[0].length,4);
  for (let i=1;i<velocities.length;i++) for (let voice=0;voice<4;voice++) {
    const change=velocities[i][voice]-velocities[i-1][voice];
    assert.ok(change>=0 && change<=2);
  }
});

function readMidi(bytes) {
  const view=new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength);
  assert.equal(Buffer.from(bytes.slice(0,4)).toString(),'MThd');
  assert.equal(view.getUint16(8),1);
  assert.equal(view.getUint16(12),480);
  const tracks=[];
  let cursor=14;
  const vlq=()=>{
    let value=0,count=0,byte;
    do {
      assert.ok(cursor<bytes.length);
      byte=bytes[cursor++];value=value*128+(byte&127);count++;
      assert.ok(count<=4,'MIDI delta times use at most four bytes');
    } while(byte&128);
    return value;
  };
  for(let index=0;index<view.getUint16(10);index++) {
    assert.equal(Buffer.from(bytes.slice(cursor,cursor+4)).toString(),'MTrk');
    const end=cursor+8+view.getUint32(cursor+4);
    cursor+=8;
    let tick=0,endTick=null;
    const events=[], controls=[], programs=[];
    while(cursor<end) {
      tick+=vlq();
      const status=bytes[cursor++];
      if(status===0xff) {
        const kind=bytes[cursor++],length=vlq();
        if(kind===0x2f) {assert.equal(length,0);endTick=tick;}
        cursor+=length;
      } else {
        const command=status&0xf0;
        assert.ok([0x80,0x90,0xb0,0xc0].includes(command));
        const first=bytes[cursor++];assert.ok(first<128);
        if(command===0xc0) programs.push({tick,channel:status&15,program:first,beforeNotes:events.length===0});
        else {
          const velocity=bytes[cursor++];assert.ok(velocity<128);
          if(command===0xb0) controls.push({tick,channel:status&15,controller:first,value:velocity,beforeNotes:events.length===0});
          else events.push({tick,command,channel:status&15,pitch:first,velocity});
        }
      }
    }
    assert.equal(cursor,end);
    assert.notEqual(endTick,null);
    tracks.push({events,controls,programs,endTick});
  }
  assert.equal(cursor,bytes.length);
  return tracks;
}

const note=(pitch=60,beat=0,duration=1,velocity=90)=>({pitch,beat,duration,velocity});
const scoreWith=notes=>({bpm:120,beats:8,style:'ambient',tracks:{melody:notes}});

test('MIDI retains complete bar duration in every track including trailing silence',()=>{
  const score=generate('a',{filter:100,complexity:0,bars:8});
  assert.ok(score.tracks.melody[0].duration<score.beats);
  const tracks=readMidi(exportMidi(score));
  assert.equal(tracks.length,5);
  assert.ok(tracks.every(t=>t.endTick===32*480));
  const empty=readMidi(exportMidi(scoreWith([])));
  assert.ok(empty.every(t=>t.endTick===8*480 && t.events.length===0));
});

test('MIDI retriggers shorten the earlier same-pitch note and leave other pitches alone',()=>{
  const score=scoreWith([note(60,1,3,80),note(61,1,3,70),note(60,2,1,96)]);
  const before=structuredClone(score);
  const events=readMidi(exportMidi(score))[1].events;
  const atRetrigger=events.filter(e=>e.tick===2*480 && e.pitch===60);
  assert.deepEqual(atRetrigger.map(e=>e.command),[0x80,0x90]);
  assert.equal(events.find(e=>e.command===0x80 && e.pitch===61).tick,4*480);
  assert.equal(events.filter(e=>e.command===0x90).length,3);
  assert.deepEqual(score,before,'export must not shorten the in-memory audio score');
  assert.deepEqual(exportMidi(scoreWith([...score.tracks.melody].reverse())),exportMidi(score));
});

test('MIDI merges exact simultaneous unisons deterministically',()=>{
  const events=readMidi(exportMidi(scoreWith([note(60,0,1,50),note(60,0,2,90)])))[1].events;
  assert.deepEqual(events,[
    {tick:0,command:0x90,channel:0,pitch:60,velocity:90},
    {tick:960,command:0x80,channel:0,pitch:60,velocity:0}
  ]);
});

test('generated MIDI never overlaps the same pitch on one channel',()=>{
  for(const filter of [0,15,29,30,65,100]) {
    const score=generate('abc'.repeat(100),{filter,style:'classical',key:0,bars:4,complexity:100});
    for(const track of readMidi(exportMidi(score))) {
      const active=new Set();
      for(const event of track.events) {
        const key=event.channel+':'+event.pitch;
        if(event.command===0x90) {
          assert.ok(!active.has(key),'same-pitch voice must end before retrigger');
          active.add(key);
        } else {
          assert.ok(active.has(key),'every note-off must have a matching note-on');
          active.delete(key);
        }
      }
      assert.equal(active.size,0);
      assert.equal(track.endTick,score.beats*480);
    }
  }
});

test('MIDI rejects malformed numeric values instead of encoding corrupt status bytes',()=>{
  for(const bpm of [0,-1,NaN,Infinity,'120',1e-10,60000001]) {
    assert.throws(()=>exportMidi({...scoreWith([]),bpm}),/MIDI/);
  }
  for(const beats of [-1,NaN,Infinity,'8',(0x0fffffff+1)/480]) {
    assert.throws(()=>exportMidi({...scoreWith([]),beats}),/MIDI/);
  }
  for(const [field,values] of [
    ['pitch',[-1,128,60.5,NaN]],['velocity',[0,128,90.5,Infinity]],
    ['beat',[-1,8,NaN]],['duration',[0,-1,Infinity,NaN,9]]
  ]) for(const value of values) {
    assert.throws(()=>exportMidi(scoreWith([{...note(),[field]:value}])),/MIDI/);
  }
  assert.throws(()=>exportMidi({...scoreWith([]),tracks:{melody:{}}}),/MIDI/);
  assert.throws(()=>exportMidi(null),/MIDI/);
});

test('MIDI score volume sets channel volume before notes without changing their velocity',()=>{
  const score=generate('pulse pulse pulse',{style:'electronic',filter:100,complexity:100,bars:4});
  const snapshot=modules['../src/score-export.js'].snapshot;
  const original=readMidi(exportMidi(score));
  assert.ok(original.every(t=>t.controls.length===0),'unspecified volume retains previous MIDI behavior');
  for (const volume of [0,.01,.20,.50,1]) {
    const copy=snapshot(score,{},volume), before=structuredClone(copy);
    const tracks=readMidi(exportMidi(copy));
    assert.deepEqual(tracks[0].controls,[]);
    for (const [i,channel] of [0,1,2,9].entries()) {
      const track=tracks[i+1];
      assert.deepEqual(track.controls,[{tick:0,channel,controller:7,value:Math.round(volume*127),beforeNotes:true}]);
      assert.deepEqual(track.events,original[i+1].events);
      assert.equal(track.endTick,original[i+1].endTick);
    }
    assert.deepEqual(copy,before);
  }
  const muted=readMidi(exportMidi(snapshot(score,{bass:false},0)));
  assert.deepEqual(muted[3].events,[]);
  assert.equal(muted[3].controls[0].value,0);
});
test('MIDI keeps preset programs and honors a changed tonal voice without touching percussion',()=>{
  const snapshot=modules['../src/score-export.js'].snapshot;
  const fallback={ambient:[10,48,33],classical:[40,48,33],jazz:[10,48,33],electronic:[81,88,33],minimal:[10,48,33]};
  const names=['melody','chords','bass'], voices={sine:79,triangle:11,square:80,sawtooth:81};
  for(const [style,defaults] of Object.entries(fallback)){
    const score=snapshot(generate('Pulse echo pulse',{style,filter:100,complexity:100,bars:4}),{},.23);
    const original=exportMidi(score), previous=readMidi(original);
    assert.deepEqual(original,exportMidi({...score,instruments:{}}));
    assert.deepEqual(original,exportMidi({...score,instruments:undefined}));
    assert.deepEqual(original,exportMidi({...score,instruments:{melody:'unknown',chords:null,bass:'constructor',drums:'square'}}));
    for(const [channel,name] of names.entries()){
      for(const [voice,gm] of Object.entries(voices)){
        const custom={...score,instruments:{...score.instruments,[name]:voice,drums:'sawtooth'}};
        const tracks=readMidi(exportMidi(custom));
        const expected=defaults.slice();if(voice!==score.instruments[name])expected[channel]=gm;
        for(const [i,program] of expected.entries()){
          assert.deepEqual(tracks[i+1].programs,[{tick:0,channel:i,program,beforeNotes:true}]);
        }
        assert.deepEqual(tracks[0].programs,[]);assert.deepEqual(tracks[4].programs,[]);
        assert.ok(tracks[4].events.length>0 && tracks[4].events.every(e=>e.channel===9));
        assert.deepEqual(tracks.map(t=>[t.events,t.controls,t.endTick]),previous.map(t=>[t.events,t.controls,t.endTick]));
      }
    }
  }
});

test('MIDI rejects malformed explicit channel volume',()=>{
  for(const volume of [-.01,1.01,NaN,Infinity,'0.2',null]) {
    assert.throws(()=>exportMidi({...scoreWith([]),volume}),/MIDI channel volume/);
  }
});

test('MIDI supports the legal maximum four-byte delta without integer overflow',()=>{
  const score={...scoreWith([]),beats:0x0fffffff/480};
  assert.ok(readMidi(exportMidi(score)).every(t=>t.endTick===0x0fffffff));
});

}

// audio.test.js
{
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {Player,renderWav,encodeWav,DEFAULT_VOLUME}=require('../src/audio.js');

class Param {
  constructor(value=0) {this.value=value;this.events=[];}
  setValueAtTime(value,time) {assert.ok(Number.isFinite(value));this.value=value;this.events.push(['set',value,time]);}
  linearRampToValueAtTime(value,time) {this.value=value;this.events.push(['linear',value,time]);}
  exponentialRampToValueAtTime(value,time) {assert.ok(value>0);this.value=value;this.events.push(['exponential',value,time]);}
  cancelScheduledValues(time) {this.events.push(['cancel',time]);}
}
class Node {
  constructor(kind) {
    this.kind=kind;this.connections=[];this.disconnected=false;this.onended=null;this.stops=[];
    for (const name of ['gain','frequency','Q','pan','threshold','knee','ratio','attack','release']) this[name]=new Param();
  }
  connect(node) {this.connections.push(node);return node;}
  disconnect() {this.disconnected=true;this.connections=[];}
  start(time) {this.started=time;}
  stop(time) {this.stops.push(time);}
}
function buffer(channels,length,sampleRate,value=0) {
  const data=Array.from({length:channels},()=>new Float32Array(length).fill(value));
  return {length,numberOfChannels:channels,sampleRate,getChannelData:i=>data[i]};
}
function installAudio(t,{autoResume=true,renderError=false}={}) {
  const previous=globalThis.window, contexts=[], offline=[];
  class Context {
    constructor() {
      this.state='suspended';this.currentTime=3;this.sampleRate=44100;this.destination={kind:'destination'};
      this.nodes=[];this.buffers=[];this.resumes=[];contexts.push(this);
    }
    make(kind) {const n=new Node(kind);this.nodes.push(n);return n;}
    createGain() {return this.make('gain');}
    createDynamicsCompressor() {return this.make('compressor');}
    createOscillator() {return this.make('oscillator');}
    createBufferSource() {return this.make('buffer-source');}
    createBiquadFilter() {return this.make('filter');}
    createStereoPanner() {return this.make('panner');}
    createBuffer(channels,length,sampleRate) {const b=buffer(channels,length,sampleRate);this.buffers.push(b);return b;}
    resume() {
      if (autoResume) {this.state='running';return Promise.resolve();}
      return new Promise((resolve,reject)=>this.resumes.push({resolve:()=>{this.state='running';resolve();},reject}));
    }
    output() {return this.nodes.find(n=>n.connections.includes(this.destination));}
  }
  class Offline extends Context {
    constructor(channels,length,sampleRate) {super();this.channels=channels;this.length=length;this.sampleRate=sampleRate;offline.push(this);}
    async startRendering() {
      this.renderedGain=this.output().gain.value;
      if (renderError) throw new Error('Simulated renderer failure');
      // This checks output routing and encoding; it does not simulate synthesis quality.
      return buffer(this.channels,this.length,this.sampleRate,.25*this.renderedGain);
    }
  }
  globalThis.window={AudioContext:Context,OfflineAudioContext:Offline};
  t.after(()=>{if (previous===undefined) delete globalThis.window;else globalThis.window=previous;});
  return {contexts,offline};
}
const tone=(pitch=60)=>({beats:4,bpm:120,instruments:{melody:'sawtooth'},tracks:{
  melody:[{track:'melody',pitch,beat:1,duration:.25,velocity:90}],chords:[],bass:[],drums:[]
}});
const percussion=()=>({beats:4,bpm:120,instruments:{},tracks:{melody:[],chords:[],bass:[],drums:[
  {track:'drums',pitch:36,beat:0,duration:.1,velocity:80,kind:'kick'},
  {track:'drums',pitch:38,beat:1,duration:.1,velocity:80,kind:'snare'},
  {track:'drums',pitch:42,beat:1.5,duration:.1,velocity:60,kind:'hat'}
]}});

test('settings import cancels pending Raw and Composition playback with Live edit enabled',async t=>{
  const {contexts}=installAudio(t,{autoResume:false});
  const {encodeSettings}=modules['../src/score-export.js'];
  const file=settingsFile(encodeSettings(settingsFixture({variation:907})));
  for (const button of ['play','rawPreview']) {
    const ui=transportHarness({useRealPlayer:true});
    ui.element('liveEdit').checked=true;ui.element('variation').value='0';
    const pending=ui.click(button),ctx=contexts.at(-1);
    try {
      assert.equal(ctx.resumes.length,1);
      await pickSettings(ui,file);
      assert.equal(ui.element('variation').value,'907');
      ctx.resumes[0].resolve();await pending;
      assert.equal(ctx.resumes.length,1);
      assert.equal(ctx.nodes.length,0);
      assert.equal(ui.player.playing,false);
      assert.equal(ui.player.activePass,null);
    } finally {
      ui.click('stop');
      for (const resume of ctx.resumes) resume.resolve();
      await pending;
    }
  }
});

test('stop during a suspended audio resume cannot start delayed playback',async t=>{
  const {contexts}=installAudio(t,{autoResume:false}), player=new Player();t.after(()=>player.stop());
  const pending=player.play(tone());player.stop();contexts[0].resumes[0].resolve();
  assert.equal(await pending,false);assert.equal(player.playing,false);
  assert.equal(contexts[0].nodes.length,0);assert.equal(player.timeout,null);
});
test('resolved resume without a running audio context cannot start a score',async t=>{
  const {contexts}=installAudio(t),player=new Player();t.after(()=>player.stop());
  for (const state of ['closed','suspended','interrupted']) {
    const pending=player.play(tone()),ctx=contexts.at(-1);
    ctx.state=state; // change state before the resolved resume continuation
    await assert.rejects(pending,/Audio context is not running/);
    assert.equal(player.playing,false);assert.equal(player.graph,null);
    assert.equal(player.timeout,null);assert.equal(ctx.nodes.length,0);
  }
  assert.equal(await player.play(tone()),true,'an explicit retry must work');
});
test('only the newest competing play starts, even when resumes resolve out of order',async t=>{
  const {contexts}=installAudio(t,{autoResume:false}), player=new Player();t.after(()=>player.stop());
  const first=player.play(tone(48)), second=player.play(tone(72)), ctx=contexts[0];
  ctx.resumes[1].resolve();assert.equal(await second,true);
  ctx.resumes[0].resolve();assert.equal(await first,false);
  const oscillators=ctx.nodes.filter(n=>n.kind==='oscillator');assert.equal(oscillators.length,1);
  assert.ok(Math.abs(oscillators[0].frequency.value-523.2511306011972)<.00001);
  assert.equal(player.playing,true);
});
test('a cancelled failed resume cannot interrupt a newer successful play',async t=>{
  const {contexts}=installAudio(t,{autoResume:false}), player=new Player();t.after(()=>player.stop());
  const first=player.play(tone()), second=player.play(tone(72)), ctx=contexts[0];
  ctx.resumes[1].resolve();assert.equal(await second,true);
  ctx.resumes[0].reject(new Error('Obsolete resume failure'));assert.equal(await first,false);
  assert.equal(player.playing,true);
});
test('restarting and stopping disconnect every source, filter, panner, gain and limiter',async t=>{
  const {contexts}=installAudio(t), player=new Player();t.after(()=>player.stop());
  await player.play(tone());const ctx=contexts[0], firstNodes=ctx.nodes.slice();
  assert.ok(firstNodes.some(n=>n.kind==='panner'));assert.ok(firstNodes.some(n=>n.kind==='filter'));
  await player.play(tone(72));assert.ok(firstNodes.every(n=>n.disconnected));
  player.stop();assert.ok(ctx.nodes.every(n=>n.disconnected));
  assert.ok(ctx.nodes.filter(n=>n.kind==='oscillator').every(n=>n.stops.includes(0)));
  assert.equal(player.sources.length,0);assert.equal(player.graph,null);assert.equal(player.timeout,null);
});
test('finished voices release their own graph before overall playback ends',async t=>{
  const {contexts}=installAudio(t), player=new Player();t.after(()=>player.stop());
  await player.play(tone());const ctx=contexts[0], source=player.sources[0];
  source.onended();
  assert.equal(player.graph.sources.size,0);assert.equal(player.graph.nodes.size,3);
  assert.ok(ctx.nodes.filter(n=>['oscillator','filter','panner'].includes(n.kind)).every(n=>n.disconnected));
});
function playbackTimers(t) {
  let next=0;const pending=new Map();
  t.mock.method(globalThis,'setTimeout',(callback,delay)=>{
    const id=++next;pending.set(id,{callback,delay});return id;
  });
  t.mock.method(globalThis,'clearTimeout',id=>pending.delete(id));
  function fire(id) {
    const timer=pending.get(id);assert.ok(timer);pending.delete(id);timer.callback();
  }
  return {pending,fire};
}
for (const action of ['Stop','natural retirement']) {
  test(`loop tail disconnects correctly on ${action}`,async t=>{
    const {contexts}=installAudio(t),{pending,fire}=playbackTimers(t),player=new Player();
    const score={beats:16,bpm:120,instruments:{melody:'sine'},tracks:{melody:[
      {track:'melody',pitch:60,beat:0,duration:.2,velocity:90},
      {track:'melody',pitch:67,beat:3.5,duration:2.5,velocity:85}],
      chords:[],bass:[],drums:[]}};
    try {
      await player.play(score,{},.2,{},0,{startBeat:0,endBeat:4});
      const ctx=contexts[0],previous=player.graph,nodes=[...previous.nodes],late=player.sources.at(-1);
      ctx.currentTime=player.startedAt+2.02;fire(player.timeout);
      const current=player.graph,retirement=[...pending].find(([,timer])=>timer.delay===180);
      assert.ok(retirement,'a natural 180-ms retirement remains scheduled after wrap');
      assert.notEqual(previous,current);
      assert.equal(previous.disposed,false);
      assert.ok(nodes.every(node=>!node.disconnected));
      const [id,{callback}]=retirement,stopCount=late.stops.length;
      if(action==='Stop') {
        player.stop();
        assert.equal(current.disposed,true);
        assert.equal(player.playing,false);
        assert.equal(pending.size,0);
        player.stop();callback(); // Repeated stop and stale cleanup must be harmless.
      } else {
        fire(id);
        assert.equal(player.graph,current);
        assert.equal(current.disposed,false);
        assert.equal(player.playing,true);
        assert.equal(pending.size,1);
      }
      assert.equal(previous.disposed,true);
      assert.ok(nodes.every(node=>node.disconnected));
      assert.equal(late.stops.length,stopCount+1);
      assert.equal(late.stops.at(-1),0);
    } finally {player.stop();}
  });
}

for (const [button,mode] of [['play','Composition'],['rawPreview','Raw']]) {
  test(`source trace follows the actual ${mode} loop pass`,async t=>{
    const {contexts}=installAudio(t),{fire}=playbackTimers(t);
    const ui=transportHarness({useRealPlayer:true}),editor=ui.element('sourceText'),roll=ui.element('pianoRoll'),selections=[];
    try {
      editor.value='A';editor.setSelectionRange=(...span)=>selections.push(span);
      ui.element('style').value='ambient';ui.element('key').value='C';ui.element('bpm').value='82';
      for(const n of ['chords','bass','drums'])ui.element(n+'Enabled').checked=false;
      ui.click('generate');ui.element('loopEnabled').checked=true;
      ui.element('loopStartBar').value='1';ui.element('loopEndBar').value='1';
      roll.getBoundingClientRect=()=>({left:0,width:800,height:0});
      roll.events.click({clientX:47.75});await ui.click(button); // .25 in the 16-beat score
      const ctx=contexts[0];
      const showAt=beat=>{ctx.currentTime=ui.player.startedAt+beat*60/82;ui.click('showSourceNote');};
      showAt(.26);assert.equal(ui.player.sources.length,0);
      assert.deepEqual(selections,[]);assert.match(ui.element('sourceTraceMessage').textContent,/No active source note/);
      ctx.currentTime=ui.player.startedAt+4*60/82+.01;fire(ui.player.timeout);
      showAt(.01);assert.equal(ui.player.sources.length,1);assert.deepEqual(selections,[[0,1]]);
    } finally {ui.click('stop');}
  });
}

for (const [button,mode] of [['play','Composition'],['rawPreview','Raw']]) {
  test(`changing the loop while a ${mode} seek is pending supersedes the old range`,async t=>{
    const {contexts}=installAudio(t,{autoResume:false}),{fire}=playbackTimers(t);
    const ui=transportHarness({useRealPlayer:true}),roll=ui.element('pianoRoll');
    try {
      ui.element('sourceText').value='A';ui.element('style').value='ambient';
      ui.element('key').value='C';ui.element('bpm').value='82';
      ui.click('generate');ui.element('loopEnabled').checked=true;
      ui.element('loopStartBar').value='1';ui.element('loopEndBar').value='1';
      roll.getBoundingClientRect=()=>({left:0,width:800,height:0});
      const first=ui.click(button),ctx=contexts[0];ctx.resumes[0].resolve();await first;
      ctx.currentTime=4;roll.events.click({clientX:47.75});
      const oldSeek=ctx.resumes[1];
      ui.element('loopStartBar').value='2';ui.element('loopStartBar').events.change();
      assert.equal(ui.element('loopEndBar').value,'2');
      assert.equal(ctx.resumes.length,3,'changing loop during a seek replaces the pending request');
      ctx.resumes[2].resolve();await Promise.resolve();await Promise.resolve();
      oldSeek.resolve();await Promise.resolve();await Promise.resolve();
      const beat=()=>Math.round((ctx.currentTime+.06-ui.player.startedAt)*82/60*1000)/1000;
      assert.equal(beat(),4);
      ctx.currentTime=ui.player.startedAt+8*60/82+.01;fire(ui.player.timeout);
      assert.equal(beat(),4);
      assert.equal(ui.player.playing,true);
    } finally {ui.click('stop');}
  });
}

test('natural completion cleans the graph before notifying the UI',async t=>{
  const {contexts}=installAudio(t), player=new Player();t.after(()=>player.stop());
  const {pending,fire}=playbackTimers(t);let count=0;
  player.onend=()=>{assert.equal(player.graph,null);count++;};
  await player.play(tone());
  contexts[0].currentTime=player.startedAt+player.duration+.4;
  fire(player.timeout);
  assert.equal(count,1);assert.equal(player.playing,false);assert.equal(player.timeout,null);
  assert.equal(pending.size,0);assert.ok(contexts[0].nodes.every(n=>n.disconnected));
});
test('suspended audio clock preserves playback despite repeated wall-clock deadlines',async t=>{
  const {contexts}=installAudio(t),player=new Player();t.after(()=>player.stop());
  const {pending,fire}=playbackTimers(t);let count=0;player.onend=()=>count++;
  await player.play(tone());const ctx=contexts[0],graph=player.graph;
  ctx.currentTime=player.startedAt+.5;ctx.state='suspended';
  for(let i=0;i<3;i++) {
    fire(player.timeout);
    assert.equal(player.playing,true);assert.equal(player.graph,graph);assert.equal(count,0);
    assert.equal(pending.size,1);assert.ok(pending.get(player.timeout).delay<=1000);
  }
  assert.equal(player.getProgress(),.25);
  ctx.state='running';ctx.currentTime=player.startedAt+player.duration+.1;
  fire(player.timeout);assert.equal(player.playing,true,'preserve release tail');
  ctx.currentTime+=.3;fire(player.timeout);
  assert.equal(count,1);assert.equal(player.playing,false);assert.equal(pending.size,0);
  assert.ok(ctx.nodes.every(n=>n.disconnected));
});
test('cancelled completion callback cannot end a replacement playback',async t=>{
  const {contexts}=installAudio(t),player=new Player();t.after(()=>player.stop());
  const {pending,fire}=playbackTimers(t);let count=0;player.onend=()=>count++;
  await player.play(tone());fire(player.timeout);
  const old=pending.get(player.timeout).callback;
  await player.play(tone(72));const current=player.timeout;
  old();assert.equal(player.timeout,current);assert.equal(player.playing,true);assert.equal(count,0);
  contexts[0].state='closed';fire(current);
  assert.equal(player.playing,false);assert.equal(count,1);assert.equal(pending.size,0);
});
test('master volume defaults to 20 percent and supports precise quiet levels and true zero',async t=>{
  const {contexts}=installAudio(t), player=new Player();t.after(()=>player.stop());
  assert.equal(DEFAULT_VOLUME,.2);assert.equal(player.volume,.2);await player.play(tone());
  const output=contexts[0].output();assert.equal(output.gain.value,.2);
  assert.equal(player.setVolume(.01),.01);assert.equal(output.gain.value,.01);
  assert.equal(player.setVolume(0),0);assert.equal(output.gain.value,0);
  assert.deepEqual(output.gain.events.at(-1),['set',0,contexts[0].currentTime]);
  await player.play(tone());assert.equal(contexts[0].output().gain.value,0);
  assert.equal(player.setVolume(-2),0);assert.equal(player.setVolume(2),1);assert.equal(player.setVolume(NaN),.2);
});
test('a volume adjustment made while resume is pending applies to the eventual playback',async t=>{
  const {contexts}=installAudio(t,{autoResume:false}), player=new Player();t.after(()=>player.stop());
  const pending=player.play(tone(),{},.5);player.setVolume(.01);contexts[0].resumes[0].resolve();
  assert.equal(await pending,true);assert.equal(contexts[0].output().gain.value,.01);
});
test('snare and hats use deterministic filtered noise shared by playback and offline rendering',async t=>{
  const {contexts,offline}=installAudio(t), player=new Player();t.after(()=>player.stop());
  await player.play(percussion());const realtime=contexts[0];
  assert.equal(realtime.nodes.filter(n=>n.kind==='oscillator').length,1);
  assert.equal(realtime.nodes.filter(n=>n.kind==='buffer-source').length,2);
  assert.deepEqual(realtime.nodes.filter(n=>n.kind==='filter').map(n=>n.type),['bandpass','highpass']);
  await renderWav(percussion());
  assert.equal(realtime.buffers.length,2);assert.equal(offline[0].buffers.length,2);
  for (let i=0;i<2;i++) {
    const data=realtime.buffers[i].getChannelData(0);
    assert.deepEqual(data,offline[0].buffers[i].getChannelData(0));
    assert.ok(data.some(v=>v>.1)&&data.some(v=>v<-.1));
    assert.ok(data.every(v=>Number.isFinite(v)&&v>=-1&&v<1));
  }
  assert.equal(offline[0].renderedGain,.2);assert.ok(offline[0].nodes.every(n=>n.disconnected));
});
test('offline export respects zero and low volume, tracks, and releases resources',async t=>{
  const {offline}=installAudio(t);
  const muted=await renderWav(percussion(),{drums:false},8000,0);
  assert.equal(offline[0].renderedGain,0);assert.equal(offline[0].buffers.length,0);
  const bytes=new Uint8Array(await muted.arrayBuffer());assert.ok(bytes.slice(44).every(v=>v===0));
  await renderWav(tone(),{},8000,.01);assert.equal(offline[1].renderedGain,.01);
  assert.ok(offline.every(ctx=>ctx.nodes.every(n=>n.disconnected)));
});
test('failed offline rendering also disconnects its complete graph',async t=>{
  const {offline}=installAudio(t,{renderError:true});
  await assert.rejects(renderWav(percussion()),/Simulated renderer failure/);
  assert.ok(offline[0].nodes.every(n=>n.disconnected));
});
test('partial scheduler failure disconnects already created nodes',async t=>{
  const {contexts}=installAudio(t,{autoResume:false}), player=new Player();t.after(()=>player.stop());
  const pending=player.play(tone()), ctx=contexts[0];
  ctx.createOscillator=()=>{throw new Error('Simulated source failure');};ctx.resumes[0].resolve();
  await assert.rejects(pending,/Simulated source failure/);
  assert.ok(ctx.nodes.every(n=>n.disconnected));assert.equal(player.playing,false);
});
test('mono fallback still connects output and stops cleanly',async t=>{
  const {contexts}=installAudio(t,{autoResume:false}), player=new Player();t.after(()=>player.stop());
  const pending=player.play(tone()), ctx=contexts[0];ctx.createStereoPanner=undefined;ctx.resumes[0].resolve();
  assert.equal(await pending,true);assert.ok(ctx.output());player.stop();assert.ok(ctx.nodes.every(n=>n.disconnected));
});
test('fast source notes keep their score duration in playback and WAV scheduling',async t=>{
  const {contexts,offline}=installAudio(t),player=new Player();t.after(()=>player.stop());
  const generate=require('../src/engine.js').generate;
  const score=generate('x'.repeat(64),{bars:4,bpm:200,filter:0,complexity:0});
  const notes=score.tracks.melody;
  assert.ok(notes.some(n=>n.duration*60/score.bpm<.035),'fixture must include short source notes');
  await player.play(score);
  await renderWav(score,{},8000);
  for (const [ctx,offset] of [[contexts[0],player.startedAt],[offline[0],.05]]) {
    const oscillators=ctx.nodes.filter(n=>n.kind==='oscillator');
    assert.equal(oscillators.length,notes.length);
    for (const [i,n] of notes.entries()) {
      const oscillator=oscillators[i],gain=ctx.nodes[ctx.nodes.indexOf(oscillator)+1].gain;
      const end=offset+(n.beat+n.duration)*60/score.bpm;
      assert.ok(Math.abs(gain.events.at(-1)[2]-end)<1e-9,'envelope end must match score duration');
      assert.ok(Math.abs(oscillator.stops[0]-(end+.02))<1e-9,'cleanup tail follows the score end');
    }
  }
});
test('short percussion envelopes never extend beyond their score notes',async t=>{
  const {contexts,offline}=installAudio(t),player=new Player();t.after(()=>player.stop());
  const score=percussion();score.bpm=200;
  for (const n of score.tracks.drums) n.duration=.05;
  await player.play(score);await renderWav(score,{},8000);
  for (const [ctx,offset] of [[contexts[0],player.startedAt],[offline[0],.05]]) {
    const sources=ctx.nodes.filter(n=>n.kind==='oscillator'||n.kind==='buffer-source');
    assert.equal(sources.length,3);
    for (const [i,n] of score.tracks.drums.entries()) {
      const source=sources[i],gain=ctx.nodes[ctx.nodes.indexOf(source)+1].gain;
      const end=offset+(n.beat+n.duration)*60/score.bpm;
      assert.ok(Math.abs(gain.events.at(-1)[2]-end)<1e-9,'percussion envelope must respect score duration');
      assert.ok(Math.abs(source.stops[0]-(end+.01))<1e-9,'only the cleanup tail may follow the score end');
      if (source.buffer) assert.equal(source.buffer.length,Math.ceil(ctx.sampleRate*n.duration*60/score.bpm));
    }
  }
});
test('track mix combines eligibility, mute, solo and bounded attenuation without mutation',()=>{
  const {resolveTrackMix}=require('../src/audio.js');
  const all={melody:1,chords:1,bass:1,drums:1};
  assert.deepEqual(resolveTrackMix(),all);
  assert.deepEqual(resolveTrackMix(null,null),all);
  const mix=Object.freeze({melody:Object.freeze({volume:.35,solo:true}),chords:{volume:2,solo:true},bass:{mute:true,solo:true},drums:{volume:-1}});
  assert.deepEqual(resolveTrackMix({},mix),{melody:.35,chords:1,bass:0,drums:0});
  assert.deepEqual(resolveTrackMix({melody:false,chords:false},mix),{melody:0,chords:0,bass:0,drums:0});
  assert.deepEqual(resolveTrackMix({}, {bass:{solo:true,mute:true}}),{...all,bass:0});
  assert.deepEqual(resolveTrackMix({bass:false}, {bass:{solo:true}}),{...all,bass:0});
  assert.deepEqual(resolveTrackMix({}, {drums:{solo:true,volume:0}}),{melody:0,chords:0,bass:0,drums:0});
  for (const value of [NaN,Infinity,null,'0.3']) assert.equal(resolveTrackMix({}, {melody:{volume:value}}).melody,1);
});
test('fractional tracks have one shared pre-master bus in realtime and WAV, with no score mutation', async t=>{
  const {contexts,offline}=installAudio(t), player=new Player();t.after(()=>player.stop());
  const score=tone();score.tracks.melody.push({...score.tracks.melody[0],beat:2});score.tracks.drums=percussion().tracks.drums;
  const before=JSON.stringify(score), mix={melody:{volume:.35},drums:{mute:true}};
  function validate(ctx){
    const bus=ctx.nodes.filter(n=>n.kind==='gain'&&n.gain.value===.35);
    assert.equal(bus.length,1);
    const master=ctx.output();assert.equal(master.gain.value,.125);
    assert.equal(bus[0].connections[0].gain.value,.80);
    assert.equal(bus[0].connections[0].connections[0].kind,'compressor');
    assert.deepEqual(bus[0].connections[0].connections[0].connections,[master]);
    assert.equal(ctx.nodes.filter(n=>n.connections.includes(bus[0])).length,2);
    assert.equal(ctx.nodes.filter(n=>n.kind==='oscillator').length,2);
    assert.equal(ctx.nodes.filter(n=>n.kind==='buffer-source').length,0);
  }
  await player.play(score,{},.125,mix);validate(contexts[0]);
  const proto=globalThis.window.OfflineAudioContext.prototype, old=proto.startRendering;
  proto.startRendering=function(){validate(this);return old.call(this);};
  try {await renderWav(score,{},8000,.125,mix);} finally {proto.startRendering=old;}
  assert.ok(offline[0].nodes.every(n=>n.disconnected));player.stop();
  assert.ok(contexts[0].nodes.every(n=>n.disconnected));assert.equal(JSON.stringify(score),before);
});
test('default and explicit unity allocate no per-track bus; zero track volume allocates no voices',async t=>{
  const {contexts}=installAudio(t), player=new Player();t.after(()=>player.stop());
  const score=tone();score.tracks.drums=percussion().tracks.drums;
  for(const spec of [{},{melody:{volume:1},drums:{volume:1}}]){
    await player.play(score,{},.2,spec);
    const active=contexts[0].nodes.filter(n=>!n.disconnected);
    assert.equal(active.filter(n=>n.kind==='oscillator'||n.kind==='buffer-source').length,4);
    const common=active.find(n=>n.kind==='gain'&&n.gain.value===.80);
    assert.equal(active.filter(n=>n.connections.includes(common)).length,4);
    player.stop();
  }
  await player.play(score,{},.2,{melody:{volume:0},drums:{mute:true}});
  assert.equal(player.graph.sources.size,0);assert.equal(player.graph.nodes.size,3);
});
test('pending preview snapshots the mix before audio resumes; master level stays independent',async t=>{
  const {contexts}=installAudio(t,{autoResume:false}),player=new Player();t.after(()=>player.stop());
  const mix={melody:{volume:.4}},pending=player.play(tone(),{},.15,mix);
  mix.melody.volume=0;player.setVolume(.05);contexts[0].resumes[0].resolve();assert.equal(await pending,true);
  assert.equal(player.sources.length,1);assert.ok(contexts[0].nodes.some(n=>n.kind==='gain'&&n.gain.value===.4));
  assert.equal(contexts[0].output().gain.value,.05);
});
test('WAV APIs reject fractional rates and preserve the PCM byte-rate relation',async t=>{
  const {offline}=installAudio(t);
  await assert.rejects(renderWav(tone(),{},44100.5),/whole-number WAV sample rate/);
  assert.equal(offline.length,0);
  assert.throws(()=>encodeWav(buffer(2,1,44100.5)),/positive whole number/);
  const wav=new DataView(await encodeWav(buffer(2,1,44100)).arrayBuffer());
  assert.equal(wav.getUint32(28,true),wav.getUint32(24,true)*wav.getUint16(32,true));
});
test('advanced waveforms reach live audio, WAV, score JSON and the MIDI writer',async t=>{
  const {contexts,offline}=installAudio(t), elements=new Map(), downloads=new Map();
  const audio=modules['../src/audio.js'], midi=modules['../src/midi.js'];
  const values={sourceText:'Echo echo echo',filter:'100',complexity:'100',style:'ambient',
    key:'auto',bpm:'120',bars:'4'};
  const element=id=>{
    if(!elements.has(id))elements.set(id,{value:values[id]??'',checked:true,style:{setProperty(){}},
      events:{},setAttribute(){},addEventListener(event,fn){this.events[event]=fn;},
      getBoundingClientRect(){return {width:0,height:0};},classList:{add(){},remove(){}}});
    return elements.get(id);
  };
  const browser={TextMusicEngine:modules['../src/engine.js'],TextMusicAudio:audio,
    GlyphbeatExport:modules['../src/score-export.js'],addEventListener(){}};
  let midiScore;
  browser.TextMusicMidi={exportMidi(score){midiScore=score;return midi.exportMidi(score);}};
  const doc={getElementById:element,querySelector:element,addEventListener(){},
    body:{appendChild(){}},createElement(){return {click(){downloads.set(this.download,this.href);},remove(){}};}};
  const appURL={createObjectURL:blob=>blob,revokeObjectURL(){}};
  const marker='<script id="glyphbeat-app">',start=appHtml.indexOf(marker)+marker.length;
  Function('window','document','URL','requestAnimationFrame','cancelAnimationFrame','setTimeout',
    appHtml.slice(start,appHtml.indexOf('</script>',start)))(browser,doc,appURL,()=>1,()=>{},()=>1);
  const fire=(id,event='click')=>element(id).events[event]();
  t.after(()=>fire('stop'));
  const scoreJson=async()=>{fire('jsonExport');return JSON.parse(await downloads.get('glyphbeat.json').text());};
  const original=await scoreJson();
  const custom={melody:'square',chords:'sawtooth',bass:'sine'};
  for(const [track,wave] of Object.entries(custom)){
    const id=track+'Voice';
    assert.match(appHtml,new RegExp('<label for="'+id+'">[^<]+</label><select id="'+id+'">'));
    assert.match(appHtml,new RegExp('id="'+id+'">(?:<option[^>]*>[^<]*</option>){5}</select>'));
    element(id).value=wave;fire(id,'change');
  }
  assert.match(appHtml,/<details class="instrumentOptions">\s*<summary>Advanced instruments<\/summary>/);
  assert.doesNotMatch(appHtml,/id="drumsVoice"/);
  const score=await scoreJson();
  assert.deepEqual(score.instruments,custom);
  assert.deepEqual(score.tracks,original.tracks);
  const tonal=Object.entries(custom).flatMap(([track,wave])=>{
    assert.ok(score.tracks[track].length>0);return score.tracks[track].map(()=>wave);
  });
  const waves=ctx=>ctx.nodes.filter(node=>node.kind==='oscillator').map(node=>node.type);
  const expected=tonal.concat(score.tracks.drums.filter(n=>n.kind==='kick').map(()=> 'sine'));
  await fire('play');assert.deepEqual(waves(contexts[0]),expected);fire('stop');
  const beforeRaw=waves(contexts[0]).length;
  await fire('rawPreview');assert.deepEqual(waves(contexts[0]).slice(beforeRaw),score.tracks.melody.map(()=>custom.melody));
  fire('stop');
  await fire('wavExport');assert.deepEqual(waves(offline[0]),expected);
  assert.equal(downloads.get('glyphbeat.wav').type,'audio/wav');
  fire('midiExport');assert.deepEqual(midiScore.instruments,custom);
  assert.equal(downloads.get('glyphbeat.mid').type,'audio/midi');
  element('style').value='classical';fire('style','change');
  assert.deepEqual((await scoreJson()).instruments,custom,'explicit choices persist across styles');
  fire('resetInstrumentVoices');
  assert.deepEqual((await scoreJson()).instruments,{melody:'triangle',chords:'sine',bass:'triangle'});
  assert.ok(Object.keys(custom).every(track=>element(track+'Voice').value===''));
  element('melodyVoice').value='invalid';fire('melodyVoice','change');
  assert.equal((await scoreJson()).instruments.melody,'triangle');
});

test('WAV encoder preserves silence, stereo layout and signed amplitude limits',async()=>{
  const b=buffer(2,4,44100);b.getChannelData(0).set([0,-1,1,Infinity]);b.getChannelData(1).set([0,.5,-.5,NaN]);
  const bytes=await encodeWav(b).arrayBuffer(), view=new DataView(bytes);
  assert.equal(view.getUint16(22,true),2);assert.equal(view.getUint32(24,true),44100);assert.equal(view.getUint32(40,true),16);
  assert.deepEqual(Array.from({length:8},(_,i)=>view.getInt16(44+i*2,true)),[0,0,-32768,16384,32767,-16384,0,0]);
});

}

// Exercise actual UI event handlers with a deferred audio player and minimal DOM.
function transportHarness({ canvasUnavailable=false,settingsCodec={},useRealPlayer=false,arranger=false } = {}) {
  const elements=new Map(), pending=[], wavPending=[], mp3Pending=[], midiArgs=[], downloads=[];
  const values={sourceText:'abc',filter:'65',complexity:'50',style:'cinematic',key:'auto',bpm:'100',bars:'4'};
  const element=id=>{
    if (!elements.has(id)) elements.set(id,{value:values[id]??'',checked:true,style:{setProperty(){}},
      attrs:{},events:{},setAttribute(k,v){this.attrs[k]=v;},addEventListener(k,fn){this.events[k]=fn;},
      getBoundingClientRect(){return canvasUnavailable?{width:300,height:200}:{width:0,height:0};},
      getContext(){return null;},classList:{add(){},remove(){}}});
    return elements.get(id);
  };
  let player;
  class FakePlayer {
    constructor(){player=this;this.playing=false;this.generation=0;}
    setVolume(){}
    stop(){this.playing=false;this.generation++;}
    play(...args){const generation=this.generation;return new Promise((resolve,reject)=>pending.push({args,
      finish:()=>{const active=generation===this.generation; if(active)this.playing=true;resolve(active);},failToStart:()=>resolve(false),reject}));}
    getProgress(){return 0;}
  }
  const win={TextMusicEngine:modules['../src/engine.js'],TextMusicMidi:{
      exportMidi(score){midiArgs.push(score);return modules['../src/midi.js'].exportMidi(score);}
    },
    TextMusicAudio:{...modules['../src/audio.js'],
      Player:useRealPlayer?class extends modules['../src/audio.js'].Player {constructor(){super();player=this;}}:FakePlayer,
      renderWav(...args){return new Promise(resolve=>wavPending.push({args,finish:()=>resolve(new Blob(['test']))}));},
      renderMp3(...args){return new Promise(resolve=>mp3Pending.push({args,finish:()=>resolve(new Blob(['mp3'],{type:'audio/mpeg'}))}));}},
    GlyphbeatExport:{...modules['../src/score-export.js'],...settingsCodec},addEventListener(){}};
  const dynamic=()=>({children:[],events:{},style:{},classList:{add(){},remove(){}},
    append(...items){this.children.push(...items);},appendChild(item){this.children.push(item);},
    setAttribute(){},addEventListener(name,fn){this.events[name]=fn;},click(){this.events.click?.();},remove(){}});
  if(arranger){
    const list=element('barArrangerList');list.children=[];
    list.appendChild=item=>list.children.push(item);
    Object.defineProperty(list,'innerHTML',{set(){list.children=[];}});
  }
  const doc={getElementById:element,querySelector:element,hidden:false,events:{},
    body:{appendChild(){}},createElement(){return arranger?dynamic():{click(){},remove(){}};},
    addEventListener(k,fn){this.events[k]=fn;}};
  const mockUrl={createObjectURL(blob){downloads.push(blob);return 'blob:mock';},revokeObjectURL(){}};
  const opening='<script id="glyphbeat-app">',start=appHtml.indexOf(opening)+opening.length;
  Function('window','document','requestAnimationFrame','cancelAnimationFrame','URL',appHtml.slice(start,appHtml.indexOf('</script>',start)))(win,doc,()=>1,()=>{},mockUrl);
  return {element,pending,wavPending,mp3Pending,midiArgs,downloads,player,click:id=>element(id).events.click(),
    focus:id=>{doc.activeElement=element(id);}, focused:()=>doc.activeElement,
    setHidden(value){doc.hidden=value;doc.events.visibilitychange?.();}};
}
function assertTransport(ui,mode) {
  assert.equal(ui.element('playIcon').textContent,mode==='composition'?'■':'▶');
  assert.equal(ui.element('play').attrs['aria-label'],mode==='composition'?'Stop composition':'Play composition');
  assert.equal(ui.element('rawIcon').textContent,mode==='raw'?'■':'▶');
  assert.equal(ui.element('rawPreview').attrs['aria-pressed'],String(mode==='raw'));
}
test('roll seeking preserves Raw and Composition without autoplay or stale starts',async()=>{
  for (const [button,mode] of [['play','composition'],['rawPreview','raw']]) {
    const ui=transportHarness(), roll=ui.element('pianoRoll');
    roll.getBoundingClientRect=()=>({left:0,width:800,height:0});
    roll.events.click({clientX:224});
    assert.equal(ui.pending.length,0);
    const first=ui.click(button);
    assert.equal(ui.pending[0].args[4],4);
    roll.events.click({clientX:412});
    assert.equal(ui.pending.length,2);
    assert.equal(ui.pending[1].args[4],8);
    ui.pending[1].finish();await Promise.resolve();
    ui.pending[0].finish();await first;
    assertTransport(ui,mode);
    assert.equal(ui.player.playing,true);
    roll.events.click({clientX:600});
    assert.equal(ui.pending.length,3);
    assert.equal(ui.pending[2].args[4],12);
    ui.pending[2].finish();await Promise.resolve();
    roll.events.click({clientX:600,detail:2});
    assert.equal(ui.pending.length,3);
    roll.events.dblclick();
    assert.equal(ui.pending.length,4);
    assert.equal(ui.pending[3].args[4],0);
    ui.pending[3].finish();await Promise.resolve();
    assertTransport(ui,mode);
    assert.equal(ui.player.playing,true);
    await ui.click(button);
    assertTransport(ui,null);
    assert.equal(ui.pending.length,4);
  }
});
test('source tracing is explicit, follows the score clock, and selects whole Unicode characters',async()=>{
  const ui=transportHarness(),editor=ui.element('sourceText'), selections=[];
  const show=()=>ui.click('showSourceNote'), message=()=>ui.element('sourceTraceMessage').textContent;
  const glyph=()=>ui.element('sourceTraceGlyph').textContent;
  editor.focus=()=>assert.fail('Tracing must not move focus.');
  editor.setSelectionRange=(...range)=>selections.push(range);
  assert.match(appHtml,/<details class="sourceTrace">\s*<summary>Source note<\/summary>/);
  // Browser textareas normalize both CRLF and lone CR before generation.
  editor.value='A👩🏽‍🔧e\u0301\r\nZ\rb'.replace(/\r\n?/gu,'\n');
  for(const id of ['filter','complexity'])ui.element(id).value='100';
  ui.click('generate');
  show();assert.match(message(),/Start a preview/);assert.deepEqual(selections,[]);
  const composition=ui.click('play');
  const score=ui.pending.at(-1).args[0], clock={state:'running',currentTime:9.99};
  ui.player.context=clock;ui.player.startedAt=10;
  show();assert.match(message(),/Preview is starting/);assert.deepEqual(selections,[]);
  ui.pending.at(-1).finish();await composition;
  show();assert.match(message(),/No active source note/);assert.deepEqual(selections,[]);
  const spanCases=[[0,0,1,'A',1],[1,1,8,'👩🏽‍🔧',1],[2,1,8,'👩🏽‍🔧',1],
    [3,1,8,'👩🏽‍🔧',1],[4,1,8,'👩🏽‍🔧',1],[5,8,10,'e\u0301',1],
    [6,8,10,'e\u0301',1],[8,11,12,'Z',2],[10,13,14,'b',3]];
  for(const [index,from,to,symbol,line] of spanCases){
    const note=score.tracks.melody.find(n=>n.sourceIndex===index);
    clock.currentTime=10+note.beat*60/score.bpm+.00001;
    show();assert.deepEqual(selections.at(-1),[from,to]);
    assert.equal(glyph(),symbol);assert.match(message(),new RegExp('Line '+line+' '));
  }
  assert.equal(selections.length,9);
  const before=editor.value;editor.value=before+'x';
  show();assert.match(message(),/out of date/);assert.equal(glyph(),'');assert.equal(selections.length,9);
  editor.value=before;
  ui.element('bpm').value='101';
  show();assert.match(message(),/out of date/);assert.equal(selections.length,9);
  ui.element('bpm').value='100';
  ui.click('jsonExport');const snapshot=await ui.downloads.at(-1).text();
  assert.doesNotMatch(snapshot,/"source(?:Index)?":/);
  const raw=ui.click('rawPreview');
  assert.equal(glyph(),'');assert.equal(message(),'');assert.equal(selections.length,9);
  show();assert.match(message(),/Preview is starting/);assert.equal(selections.length,9);
  const rawInput=ui.pending.at(-1).args[0];assert.ok(rawInput.tracks.melody.every(n=>!('sourceIndex'in n)));
  ui.pending.at(-1).finish();await raw;
  const accent=score.raw.find(n=>n.sourceIndex===6);
  clock.currentTime=10+accent.beat*60/score.bpm+.00001;show();
  assert.deepEqual(selections.at(-1),[8,10]);assert.equal(glyph(),'e\u0301');
  assert.equal(ui.player.playing,true);
  ui.click('stop');assert.equal(message(),'');assert.equal(glyph(),'');
  assert.equal(selections.length,10,'transports do not move editor selection');
});

test('backing-only composition cannot claim a source character, while raw still can',async()=>{
  const ui=transportHarness(),editor=ui.element('sourceText'), selections=[];
  editor.setSelectionRange=(...range)=>selections.push(range);
  ui.element('melodyMixMute').checked=true;ui.element('melodyMixMute').events.change();
  const composition=ui.click('play'), score=ui.pending.at(-1).args[0];
  ui.player.startedAt=1;
  ui.player.context={state:'running',currentTime:1+score.raw[0].beat*60/score.bpm+.00001};
  ui.pending.at(-1).finish();await composition;
  ui.click('showSourceNote');assert.match(ui.element('sourceTraceMessage').textContent,/Backing notes have no single source character/);
  assert.deepEqual(selections,[]);
  const raw=ui.click('rawPreview');ui.pending.at(-1).finish();await raw;
  ui.click('showSourceNote');assert.deepEqual(selections,[[0,1]]);
  ui.setHidden(true);
  assert.equal(ui.element('sourceTraceGlyph').textContent,'');
  assert.equal(ui.player.playing,false);
});

test('range controls expose percentage values and filter meaning to assistive technology',()=>{
  const ui=transportHarness();
  assert.match(appHtml, /<input id="filter"[^>]*aria-describedby="filterDescription"/);
  assert.equal(ui.element('filter').attrs['aria-valuetext'],'65 percent, balanced interpretation');
  assert.equal(ui.element('complexity').attrs['aria-valuetext'],'50 percent');
  assert.equal(ui.element('volume').attrs['aria-valuetext'],'20 percent');
  for (const [value,meaning] of [[0,'raw mapping'],[1,'light correction'],[30,'light correction'],[31,'balanced interpretation'],[70,'balanced interpretation'],[71,'structured composition'],[99,'structured composition'],[100,'maximum musical filtering']]) {
    ui.element('filter').value=String(value);ui.element('filter').events.input();
    assert.equal(ui.element('filter').attrs['aria-valuetext'],`${value} percent, ${meaning}`);
  }
  for (const value of [0,100]) {
    ui.element('complexity').value=String(value);ui.element('complexity').events.input();
    assert.equal(ui.element('complexity').attrs['aria-valuetext'],`${value} percent`);
  }
  ui.element('volumeNumber').events.input({target:{value:'47'}});
  assert.equal(ui.element('volume').attrs['aria-valuetext'],'47 percent');
  assert.equal(ui.element('volume').value,47);
  ui.element('volume').events.input({target:{value:'101'}});
  assert.equal(ui.element('volume').attrs['aria-valuetext'],'100 percent');
  assert.equal(ui.element('volumeNumber').value,100);
});
test('raw and composition transport buttons show their own active mode during startup and playback',async()=>{
  const ui=transportHarness();
  const raw=ui.click('rawPreview');
  assert.equal(ui.element('rawPreview').attrs['aria-pressed'],'true');
  ui.pending[0].finish();await raw;assertTransport(ui,'raw');
  const composition=ui.click('play');assertTransport(ui,'composition');
  ui.pending[1].finish();await composition;assertTransport(ui,'composition');
  await ui.click('play');assertTransport(ui,null);
  assert.equal(ui.player.playing,false);
});
test('cancelled and failed audio startup cannot leave either preview button active',async()=>{
  const ui=transportHarness();
  const raw=ui.click('rawPreview');await ui.click('rawPreview');assertTransport(ui,null);
  const composition=ui.click('play');ui.pending[0].finish();await raw;assertTransport(ui,'composition');
  ui.pending[1].reject(new Error('Synthetic startup failure'));await composition;assertTransport(ui,null);
  const again=ui.click('rawPreview');ui.pending[2].finish();await again;
  ui.player.onend();assertTransport(ui,null);
});

test('a current preview that returns false resets its controls and permits one-click retry',async()=>{
  const ui=transportHarness();
  for (const [button,mode] of [['rawPreview','raw'],['play','composition']]) {
    const pending=ui.click(button);assertTransport(ui,mode);
    ui.pending.at(-1).failToStart();await pending;
    assertTransport(ui,null);assert.equal(ui.player.playing,false);
    assert.equal(ui.element('transportStatus').textContent,'Ready to play');
    assert.match(ui.element('message').textContent,/Audio playback failed/);
    assert.equal(ui.element('scoreTitle').textContent,'GENERATIVE SCORE');
    const retry=ui.click(button);ui.pending.at(-1).finish();await retry;
    assertTransport(ui,mode);assert.equal(ui.player.playing,true);
    ui.click('stop');assertTransport(ui,null);
  }
});

test('raw comparison uses its own score view and is unaffected by composition mix changes',async()=>{
  const ui=transportHarness();
  assert.equal(ui.element('scoreTitle').textContent,'GENERATIVE SCORE');
  ui.element('melodyEnabled').checked=false;
  ui.element('melodyEnabled').events.change();
  const raw=ui.click('rawPreview');
  assert.equal(ui.element('scoreTitle').textContent,'RAW SOURCE SCORE');
  assert.equal(ui.element('compositionLegend').hidden,true);
  assert.equal(ui.element('rawLegend').hidden,false);
  assert.match(ui.element('pianoRoll').attrs['aria-label'],/Raw source notes/);
  ui.element('chordsEnabled').checked=false;
  ui.element('chordsEnabled').events.change();
  assertTransport(ui,'raw');
  ui.pending[0].finish();await raw;
  assert.equal(ui.player.playing,true);
  ui.element('bassEnabled').checked=false;
  ui.element('bassEnabled').events.change();
  assert.equal(ui.player.playing,true);
  const composition=ui.click('play');
  assert.equal(ui.element('scoreTitle').textContent,'GENERATIVE SCORE');
  assert.equal(ui.element('compositionLegend').hidden,false);
  assert.equal(ui.element('rawLegend').hidden,true);
  ui.pending[1].finish();await composition;
  ui.element('drumsEnabled').events.change();
  assertTransport(ui,null);
  assert.equal(ui.player.playing,false);
});

test('backgrounding cancels pending and active previews and requires explicit restart',async()=>{
  const ui=transportHarness();
  const pending=ui.click('rawPreview');
  ui.setHidden(true);assertTransport(ui,null);
  ui.pending[0].finish();await pending;
  assert.equal(ui.player.playing,false);
  await ui.click('play');assert.equal(ui.pending.length,1);
  ui.setHidden(false);assertTransport(ui,null);
  assert.equal(ui.pending.length,1);
  for (const [button,mode] of [['play','composition'],['rawPreview','raw']]) {
    const next=ui.click(button);ui.pending.at(-1).finish();await next;
    assertTransport(ui,mode);assert.equal(ui.player.playing,true);
    const requests=ui.pending.length;
    ui.setHidden(true);assertTransport(ui,null);
    assert.equal(ui.player.playing,false);
    ui.setHidden(false);assertTransport(ui,null);
    assert.equal(ui.pending.length,requests);
    assert.equal(ui.player.playing,false);
  }
});

test('composition transport requires an enabled nonempty track but raw remains available',async()=>{
  const ui=transportHarness();
  const toggle=(name,checked)=>{const el=ui.element(name+'Enabled');el.checked=checked;el.events.change();};
  ui.element('filter').value='0';ui.click('generate');
  assert.equal(ui.element('play').disabled,false);
  toggle('melody',false); // All remaining tracks are empty at zero filtering.
  assert.equal(ui.element('play').disabled,true);
  assert.equal(ui.element('rawPreview').disabled,false);
  assert.equal(ui.element('transportStatus').textContent,'Enable a track with notes to play the composition');
  await ui.click('play');assert.equal(ui.pending.length,0);
  const raw=ui.click('rawPreview');ui.pending[0].finish();await raw;
  toggle('melody',true);
  assert.equal(ui.element('play').disabled,false);
  assert.equal(ui.element('transportStatus').textContent,'Playing raw source');
  toggle('melody',false);
  assert.equal(ui.element('play').disabled,true);
  assert.equal(ui.player.playing,true);
  await ui.click('rawPreview');
  assert.equal(ui.element('transportStatus').textContent,'Enable a track with notes to play the composition');
  toggle('melody',true);
  assert.equal(ui.element('transportStatus').textContent,'Ready to play');
  const composition=ui.click('play');ui.pending[1].finish();await composition;
  toggle('melody',false);
  assert.equal(ui.player.playing,false);
  assert.equal(ui.element('play').disabled,true);
  ui.element('sourceText').value='  ';ui.click('generate');
  assert.equal(ui.element('transportStatus').textContent,'Enter some text to compose');
  assert.equal(ui.element('rawPreview').disabled,true);
});

test('one mixer disclosure reveals four native accessible controls without replacing track switches',()=>{
  const ui=transportHarness();
  const btn=ui.element('mixToggle'), names=['melody','chords','bass','drums'];
  assert.match(appHtml,/<button id="mixToggle"[^>]*type="button"[^>]*aria-expanded="false"/);
  for (const name of names) {
    const count=id=>(appHtml.match(new RegExp('id="'+id+'"','g'))||[]).length;
    assert.equal(count(name+'Enabled'),1);assert.equal(count(name+'Mix'),1);
    assert.match(appHtml,new RegExp('<input id="'+name+'MixLevel" type="range"[^>]*aria-label="[^"]+ level"'));
    for (const control of ['Mute','Solo']) assert.match(appHtml,new RegExp('<input id="'+name+'Mix'+control+'" type="checkbox"[^>]*aria-label="'+control+' '));
    assert.equal(ui.element(name+'Mix').hidden,true);
    assert.equal(ui.element(name+'MixLevel').attrs['aria-valuetext'],'100 percent');
    assert.equal(ui.element(name+'MixMute').checked,false);assert.equal(ui.element(name+'MixSolo').checked,false);
  }
  assert.equal(btn.attrs['aria-expanded'],'false');
  ui.click('mixToggle');assert.equal(btn.attrs['aria-expanded'],'true');assert.equal(ui.element('mixNote').hidden,false);
  assert.ok(names.every(name=>!ui.element(name+'Mix').hidden));
  ui.element('melodyMixLevel').value='32';ui.element('melodyMixLevel').events.input();
  assert.equal(ui.element('melodyMixPercent').textContent,'32%');
  assert.equal(ui.element('melodyMixLevel').attrs['aria-valuetext'],'32 percent');
  assert.match(btn.textContent,/adjusted/);
  ui.click('mixToggle');assert.equal(btn.attrs['aria-expanded'],'false');
  assert.ok(names.every(name=>ui.element(name+'Mix').hidden));
  assert.equal(ui.element('melodyMixLevel').value,'32','closing controls preserves the session mix');
});

const settingsTracks=['melody','chords','bass','drums'];
function settingsFixture(overrides={}){
  return {style:'jazz',key:'auto',bpm:133,bars:16,filter:0,complexity:0,master:0,variation:271,
    voices:{melody:'sine',chords:'',bass:'square'},tracks:Object.fromEntries(settingsTracks.map((name,i)=>
      [name,{enabled:i!==1,level:i===0?0:31,mute:i===2,solo:i===3}])),...overrides};
}
function settingsCodecCopy(){
  return {...modules['../src/score-export.js']};
}
function settingsFile(text){
  const bytes=new TextEncoder().encode(text);
  return {size:bytes.byteLength,arrayBuffer:async()=>bytes.buffer};
}
function pickSettings(ui,file){
  const picker=ui.element('settingsFile');picker.files=[file];picker.value='synthetic';
  return picker.events.change();
}
test('explicit settings file applies all controls without starting playback or carrying text or notes',async()=>{
  const settingsCodec=settingsCodecCopy(),ui=transportHarness({settingsCodec});
  assert.match(appHtml,/<input id="settingsFile" type="file"[^>]*hidden>/);
  assert.match(appHtml,/<p [^>]*id="settingsFileStatus" role="status"/);
  assert.equal(ui.element('settingsFiles').hidden,false);
  const source='SYNTHETIC SOURCE SENTINEL';
  ui.element('sourceText').value=source;
  const oldPreview=ui.click('rawPreview');
  ui.pending[0].finish();await oldPreview;assert.equal(ui.player.playing,true);
  const state=settingsFixture();
  await pickSettings(ui,settingsFile(settingsCodec.encodeSettings(state)));
  assert.equal(ui.element('settingsFile').value,'');
  assert.equal(ui.player.playing,false);assert.equal(ui.pending.length,1);
  for(const field of ['style','key','bpm','bars','filter','complexity','variation'])
    assert.equal(ui.element(field).value,String(state[field]));
  assert.equal(ui.element('volume').value,0);assert.equal(ui.element('volumeNumber').value,0);
  assert.equal(ui.element('melodyMixLevel').attrs['aria-valuetext'],'0 percent');
  assert.equal(ui.element('sourceText').value,source);
  assert.match(ui.element('settingsFileStatus').textContent,/Settings loaded/);
  ui.click('saveSettings');
  assert.equal(ui.downloads.length,1);assert.equal(ui.downloads[0].type,'application/json');
  const saved=await ui.downloads[0].text();
  assert.deepEqual(settingsCodec.decodeSettings(saved),state);
  assert.ok(!saved.includes(source));assert.ok(!saved.includes('"duration"'));
  const inC=settingsFixture({key:0});await pickSettings(ui,settingsFile(settingsCodec.encodeSettings(inC)));
  ui.click('saveSettings');assert.deepEqual(settingsCodec.decodeSettings(await ui.downloads[1].text()),inC);
});

test('settings v2 restores the exact seeded music and v1 leaves the current seed alone',async()=>{
  const ui=transportHarness(), source='Lluvia suave. La lluvia vuelve.';
  ui.element('sourceText').value=source;
  for(const [id,value] of Object.entries({style:'ambient',key:'auto',bpm:'82',variation:'271'}))
    ui.element(id).value=value;
  ui.focus('sourceText');
  const first=ui.click('play'), before=ui.pending.at(-1).args[0];
  ui.pending.at(-1).finish();await first;
  ui.click('saveSettings');const saved=await ui.downloads.at(-1).text();
  const {variation,...legacy}=JSON.parse(saved);
  assert.equal(variation,271);
  assert.equal(legacy.version,2);
  assert.ok(!saved.includes(source));assert.ok(!saved.includes('"duration"'));
  ui.element('variation').value='0';
  const render=async()=>{
    const run=ui.click('play'), score=ui.pending.at(-1).args[0];
    ui.pending.at(-1).finish();await run;
    return score;
  };
  ui.click('stop');
  const zero=await render();
  assert.notDeepEqual(zero.tracks.melody,before.tracks.melody);
  const calls=ui.pending.length;
  await pickSettings(ui,settingsFile(saved));
  assert.equal(ui.element('variation').value,'271');
  assert.equal(ui.player.playing,false);
  assert.equal(ui.pending.length,calls);
  assert.equal(ui.element('sourceText').value,source);
  assert.equal(ui.focused(),ui.element('sourceText'));
  assert.deepEqual(await render(),before);
  ui.element('variation').value='999';
  await pickSettings(ui,settingsFile(JSON.stringify({...legacy,version:1})));
  assert.equal(ui.element('variation').value,'999');
  assert.equal(ui.player.playing,false);
  assert.equal(ui.downloads.length,1);
});

test('invalid settings files never change controls, the source, or active playback',async()=>{
  const settingsCodec=settingsCodecCopy();let decodes=0,oversizeReads=0;
  const read=settingsCodec.decodeSettings;settingsCodec.decodeSettings=s=>{decodes++;return read(s);};
  const ui=transportHarness({settingsCodec}),preview=ui.click('rawPreview');
  ui.pending[0].finish();await preview;
  ui.element('variation').value='271';
  const fields=['bpm','style','key','sourceText','volume','melodyMixLevel','variation'];
  const before=fields.map(k=>ui.element(k).value);
  for (const file of [
    {size:4097,arrayBuffer(){oversizeReads++;throw new Error('Should not read');}},
    {size:1,arrayBuffer:async()=>Uint8Array.of(0xff).buffer},
    settingsFile('{"not":"settings"}'),
    settingsFile(JSON.stringify({...JSON.parse(settingsCodec.encodeSettings(settingsFixture())),variation:1000})),
    {size:1,arrayBuffer:async()=>{throw new Error('File unavailable');}},
  ]){
    await pickSettings(ui,file);
    assert.deepEqual(fields.map(k=>ui.element(k).value),before);
    assert.match(ui.element('settingsFileStatus').textContent,/Choose|Could not load/);
    assert.equal(ui.player.playing,true);assert.equal(ui.pending.length,1);
  }
  assert.equal(oversizeReads,0);assert.equal(decodes,2);
});

test('older settings reads cannot replace the latest selection or warn after a new picker opens',async()=>{
  const settingsCodec=settingsCodecCopy(),ui=transportHarness({settingsCodec});
  const old=settingsFile(settingsCodec.encodeSettings(settingsFixture({bpm:122})));
  let settle;
  const first=pickSettings(ui,{size:old.size,arrayBuffer:()=>new Promise(resolve=>{settle=resolve;})});
  const current=settingsFixture({bpm:176});
  await pickSettings(ui,settingsFile(settingsCodec.encodeSettings(current)));
  settle(await old.arrayBuffer());await first;
  assert.equal(ui.element('bpm').value,'176');
  let reject;
  const again=pickSettings(ui,{size:1,arrayBuffer:()=>new Promise((_,fail)=>{reject=fail;})});
  let pickCount=0;ui.element('settingsFile').click=()=>{pickCount++;};
  ui.click('loadSettings');
  reject(new Error('Stale read'));await again;
  assert.equal(pickCount,1);assert.equal(ui.element('bpm').value,'176');
  assert.equal(ui.element('settingsFileStatus').textContent,'');
});

test('muting the only audible track disables composition without disabling raw or changing track switches', async()=>{
  const ui=transportHarness();
  ui.element('filter').value='0';ui.click('generate');
  const mute=ui.element('melodyMixMute');
  const inFlight=ui.click('play');assertTransport(ui,'composition');
  mute.checked=true;mute.events.change();assertTransport(ui,null);
  ui.pending[0].finish();await inFlight;
  assert.equal(ui.player.playing,false);
  assert.equal(ui.element('play').disabled,true);
  assert.equal(ui.element('melodyEnabled').checked,true);
  assert.match(ui.element('transportStatus').textContent,/No audible tracks/);
  const raw=ui.click('rawPreview');
  assert.equal(ui.pending.at(-1).args[3],undefined,'raw must not receive the mix');
  mute.checked=false;mute.events.change();ui.pending.at(-1).finish();await raw;assertTransport(ui,'raw');
  mute.checked=true;mute.events.change();assert.equal(ui.player.playing,true);assertTransport(ui,'raw');
  await ui.click('rawPreview');
  mute.checked=false;mute.events.change();
  const composition=ui.click('play');ui.pending.at(-1).finish();await composition;
  assert.equal(ui.pending.at(-1).args[3].melody.mute,false);assert.equal(ui.player.playing,true);
  const level=ui.element('melodyMixLevel');level.value='0';level.events.input();
  assert.equal(ui.element('play').disabled,true);assert.equal(ui.player.playing,false);
});

test('WAV captures a fresh mix while MIDI and score snapshots retain arrangement semantics',async()=>{
  const ui=transportHarness();
  ui.click('midiExport');ui.click('jsonExport');
  const baselineMidi=ui.midiArgs[0].tracks;
  const baselineJson=await ui.downloads[1].text();
  const level=ui.element('melodyMixLevel'), mute=ui.element('melodyMixMute'), solo=ui.element('chordsMixSolo');
  level.value='23';level.events.input();
  mute.checked=true;mute.events.change();solo.checked=true;solo.events.change();
  const render=ui.click('wavExport'), [score,enabled,sampleRate,master,mix]=ui.wavPending[0].args;
  assert.equal(enabled.melody,true);assert.ok(score.tracks.melody.length>0);
  assert.deepEqual(mix.melody,{volume:.23,mute:true,solo:false});
  assert.deepEqual(mix.chords,{volume:1,mute:false,solo:true});
  assert.equal(sampleRate,44100);assert.equal(master,.2);
  assert.equal(ui.element('wavExport').disabled,true);
  level.value='55';level.events.input();assert.equal(mix.melody.volume,.23);
  ui.wavPending[0].finish();await render;assert.equal(ui.element('wavExport').disabled,false);
  ui.click('midiExport');ui.click('jsonExport');
  assert.deepEqual(ui.midiArgs[1].tracks,baselineMidi);
  assert.equal(await ui.downloads[4].text(),baselineJson);
});

test('privacy rules reject known metadata and source leaks',()=>{ assert.equal(selfTest().ok,true); });
function sampleSettings() {
  const standard={enabled:true,level:100,mute:false,solo:false};
  return {style:'ambient',key:'auto',bpm:50,bars:4,filter:0,complexity:0,master:0,variation:0,
    voices:{melody:'',chords:'square',bass:''},tracks:{melody:{...standard,level:0},
      chords:{...standard,mute:true,solo:true},bass:{...standard,enabled:false},
      drums:{...standard,level:0,solo:true}}};
}
test('settings preserve defaults, zero values and a silent mix without carrying source',()=>{
  const {encodeSettings,decodeSettings}=modules['../src/score-export.js'];
  const {resolveTrackMix}=modules['../src/audio.js'];
  const before=sampleSettings();
  const text=encodeSettings(before), restored=decodeSettings(text);
  assert.deepEqual(restored,before);
  assert.equal(encodeSettings(restored),text);
  assert.deepEqual(Object.keys(JSON.parse(text)),
    ['format','version','style','key','bpm','bars','filter','complexity','master','voices','tracks','variation']);
  const enabled=Object.fromEntries(Object.entries(restored.tracks).map(([name,track])=>[name,track.enabled]));
  const mixer=Object.fromEntries(Object.entries(restored.tracks).map(([name,track])=>[name,{...track,volume:track.level/100}]));
  assert.deepEqual(resolveTrackMix(enabled,mixer),{melody:0,chords:0,bass:0,drums:0});
  restored.tracks.melody.level=25;
  assert.equal(before.tracks.melody.level,0);
  assert.deepEqual(decodeSettings(encodeSettings({...before,key:0,bpm:200,bars:16})),
    {...before,key:0,bpm:200,bars:16});
});
test('settings decoder accepts only a bounded strict versioned document',()=>{
  const {SETTINGS_MAX_BYTES,encodeSettings,decodeSettings}=modules['../src/score-export.js'];
  const state=sampleSettings(), text=encodeSettings(state), value=JSON.parse(text);
  const literal='x'.repeat(11);
  const invalidEnvelopes=[{format:'glyphbeat.score'},{version:3},{version:1},{version:'2'},{key:'0'},
    ...[-1,1000,271.5,'271',null].map(variation=>({variation})),
    {master:'0'},{master:101},{bpm:50.1},{bars:7},{style:'not-a-style'},
    {voices:{...value.voices,melody:'wave'}},{tracks:{...value.tracks,drums:{...value.tracks.drums,mute:0}}},
    {tracks:{...value.tracks,drums:{...value.tracks.drums,level:-1}}},{sourceText:literal}];
  for (const delta of invalidEnvelopes) assert.throws(()=>decodeSettings(JSON.stringify({...value,...delta})));
  for (const invalid of [
    text.replace('"variation": 0','"variation": 0, "\\u0076ariation": 1'),
    text.replace('"master": 0','"master": 0, "master": 0'),
    text.replace('"master": 0','"master": 0, "\\u006daster": 0'),
    text.replace('"level": 0','"level": 0, "level": 5'),
    text.replace('"level": 0','"level": 0, "__proto__": {}'),
    text+' '.repeat(SETTINGS_MAX_BYTES+1-text.length),'{','[]',null
  ]) assert.throws(()=>decodeSettings(invalid));
  assert.deepEqual(decodeSettings(text+' '.repeat(SETTINGS_MAX_BYTES-text.length)),state);
  assert.throws(()=>encodeSettings({...state,sourceText:literal}));
  assert.equal(encodeSettings(state),text);
  assert.equal(decodeSettings(encodeSettings({...state,variation:999})).variation,999);
  const {variation,...legacy}=state;
  const v1={format:'glyphbeat.settings',version:1,...legacy};
  assert.deepEqual(decodeSettings(JSON.stringify(v1)),legacy);
  assert.throws(()=>decodeSettings(JSON.stringify({...v1,version:2})));
  assert.throws(()=>decodeSettings(JSON.stringify({...v1,variation})));
});
test('default score export allowlists musical data and never carries input metadata',()=>{
  const sentinel='PRIVATE_SYNTHETIC_SENTINEL_9';
  const score=modules['../src/engine.js'].generate(sentinel+' '+sentinel,{complexity:100});
  const original=structuredClone(score);
  const snapshot=modules['../src/score-export.js'].snapshot(score,{bass:false},.01);
  assert.deepEqual(inspectDefaultExport(snapshot,{sourceText:sentinel}),[]);
  assert.deepEqual(snapshot.tracks.bass,[]);
  assert.equal(snapshot.volume,.01);
  assert.equal(snapshot.tracks.melody.length,score.tracks.melody.length);
  assert.deepEqual(score,original);
  score.tracks.melody[0].pitch=1;
  assert.notEqual(snapshot.tracks.melody[0].pitch,1);
  for (const track of Object.values(snapshot.tracks)) for (const note of track) {
    assert.ok(Object.keys(note).every(key=>['pitch','beat','duration','velocity','track','kind'].includes(key)));
  }
});
test('repository layout, runtime network policy, and reachable identities are private',()=>{
  const report=inspectRepository(root);
  assert.equal(report.ok,true,JSON.stringify(report.findings));
  assert.match(appHtml,/connect-src 'none'/);
  assert.doesNotMatch(appHtml,/\b(?:localStorage|sessionStorage|indexedDB)\b/);
});

test('index exposes the core composition controls and runtime sections',()=>{
  assert.match(appHtml,/^\s*<!doctype html>/i);
  for (const id of ['sourceText','generate','pianoRoll','play','midiExport','wavExport','mp3Export','jsonExport']) {
    assert.match(appHtml,new RegExp(`id=["']${id}["']`),`missing #${id}`);
  }
  for (const id of ['glyphbeat-engine','glyphbeat-midi','glyphbeat-audio','glyphbeat-export']) {
    assert.match(appHtml,new RegExp(`<script id=["']${id}["']>`),`missing ${id}`);
  }
});

// Reflow is verified in a real browser; retain the CSS constraints in CI.
test('narrow viewport reflow does not impose a fixed root minimum or four-column stats',()=>{
  const css=appHtml.slice(appHtml.indexOf('<style>'),appHtml.indexOf('</style>'));
  assert.match(css, /html\s*\{min-width:0\}/);
  assert.doesNotMatch(css, /html\s*\{[^}]*min-width:\s*[1-9]\d*px/);
  assert.match(css, /@media\(max-width:360px\)\s*\{\s*\.panelHeading\{white-space:normal;flex-wrap:wrap/);
  assert.match(css, /\.stats\{grid-template-columns:repeat\(2,minmax\(0,1fr\)\)/);
});

// Native checkboxes remain visible when the browser overrides the custom switch palette.
test('forced colors mode restores native arrangement checkboxes',()=>{
  const css=appHtml.slice(appHtml.indexOf('<style>'),appHtml.indexOf('</style>'));
  assert.match(css, /@media\s*\(forced-colors:\s*active\)\s*\{\s*\.track input\s*\{position:static;opacity:1;width:20px;height:20px;appearance:auto\}\s*\.track \.switch\s*\{display:none\}/);
});

// A missing 2D context must not prevent generating, previewing or exporting a score.
test('unavailable canvas displays a fallback without disabling the score',async()=>{
  const ui=transportHarness({canvasUnavailable:true});
  assert.equal(ui.element('outputStatus').textContent,'READY');
  assert.equal(ui.element('visualFallback').hidden,false);
  assert.equal(ui.element('pianoRoll').attrs['aria-hidden'],'true');
  for (const id of ['play','rawPreview','midiExport','wavExport','mp3Export','jsonExport'])
    assert.equal(ui.element(id).disabled,false,id);
  for (const [id,mode] of [['play','composition'],['rawPreview','raw']]) {
    const pending=ui.click(id);ui.pending.at(-1).finish();await pending;
    assertTransport(ui,mode);assert.equal(ui.player.playing,true);
    ui.click('stop');assert.equal(ui.player.playing,false);
  }
});

test('source-to-playback jump focuses a usable control without starting or stopping audio',async()=>{
  const ui=transportHarness();let focused='';
  for(const id of ['play','rawPreview','transportStatus']){
    ui.element(id).focus=()=>{focused=id;};
  }
  const jump=()=>{focused='';ui.click('goPlayback');return focused;};
  assert.equal(jump(),'play');assert.equal(ui.pending.length,0);
  const raw=ui.click('rawPreview');
  assert.equal(jump(),'rawPreview');assertTransport(ui,'raw');
  ui.pending[0].finish();await raw;
  assert.equal(jump(),'rawPreview');assert.equal(ui.player.playing,true);
  ui.click('stop');
  for(const name of ['melody','chords','bass','drums']){
    const checkbox=ui.element(name+'Enabled');checkbox.checked=false;checkbox.events.change();
  }
  assert.equal(jump(),'rawPreview');assert.equal(ui.pending.length,1);
  ui.element('sourceText').value=' ';ui.element('sourceText').events.input();
  assert.equal(jump(),'transportStatus');
  assert.equal(ui.element('transportStatus').textContent,'Enter some text to compose');
  assert.equal(ui.pending.length,1);assert.equal(ui.player.playing,false);
});

test('source advertises local generation shortcut without interrupting IME composition',()=>{
  const ui=transportHarness(),events=ui.element('sourceText').events;
  assert.match(appHtml,/<textarea id="sourceText"[^>]*aria-keyshortcuts="Control\+Enter Meta\+Enter"/);
  assert.match(appHtml,/id="sourceKeys">Generate: Ctrl\+Enter or ⌘\+Enter/);
  assert.match(appHtml,/id="transportStatus" tabindex="-1"/);
  for(const options of [{},{ctrlKey:true,isComposing:true},{metaKey:true,repeat:true}]){
    let handled=false;events.keydown({key:'Enter',preventDefault(){handled=true;},...options});
    assert.equal(handled,false);
  }
  for(const key of ['ctrlKey','metaKey']){
    let handled=false;events.keydown({key:'Enter',[key]:true,preventDefault(){handled=true;}});
    assert.equal(handled,true);
  }
});

test('closing the mixer only returns focus from a hidden row, without changing playback',async()=>{
  const ui=transportHarness(), button=ui.element('mixToggle');
  const names=['melody','chords','bass','drums'];
  for (const name of names) ui.element(name+'Mix').contains=target=>
    ['Level','Mute','Solo'].some(control=>ui.element(name+'Mix'+control)===target);
  const bass=ui.element('bassMix');let returns=0;
  button.focus=()=>{
    assert.equal(button.attrs['aria-expanded'],'false');
    assert.equal(bass.hidden,false,'focus is moved before hiding its row');
    returns++;ui.focus('mixToggle');
  };
  const playing=ui.click('play');ui.pending[0].finish();await playing;
  ui.click('mixToggle');assert.equal(returns,0);
  ui.focus('bassMixLevel');
  ui.click('mixToggle'); // activation may not itself move focus
  assert.equal(returns,1);assert.equal(ui.focused(),button);
  assert.ok(names.every(name=>ui.element(name+'Mix').hidden));
  ui.click('mixToggle');ui.focus('sourceText');ui.click('mixToggle');
  assert.equal(returns,1);assert.equal(ui.focused(),ui.element('sourceText'));
  assert.equal(ui.player.playing,true);assert.equal(ui.pending.length,1);
  assert.equal(ui.element('bassMixLevel').value,'100');
});

test('per-bar melody mute preserves backing playback and exports',async()=>{
  const ui=transportHarness({arranger:true}),list=ui.element('barArrangerList');
  for(let i=0;i<4;i++)list.children[i].children[2].children[0].click();
  assert.equal(ui.element('play').disabled,false);
  assert.equal(ui.element('rawPreview').disabled,true);
  assert.equal(ui.element('transportStatus').textContent,'Ready to play');
  const playing=ui.click('play');
  const score=ui.pending[0].args[0];
  assert.equal(score.raw.length,0);
  assert.ok(score.tracks.chords.length+score.tracks.bass.length+score.tracks.drums.length>0);
  ui.pending[0].finish();await playing;
  ui.click('midiExport');
  assert.equal(ui.midiArgs.length,1);
  assert.ok(ui.midiArgs[0].tracks.chords.length+ui.midiArgs[0].tracks.bass.length+ui.midiArgs[0].tracks.drums.length>0);
});

test('default genre is Chiptune 8-Bit at 136 BPM in both engine and HTML',()=>{
  const {generate}=modules['../src/engine.js'];
  const score=generate('hello world');
  assert.equal(score.style,'chiptune');
  assert.equal(score.bpm,136);
  assert.match(appHtml,/<option value="chiptune" selected>Chiptune 8-Bit<\/option>/);
  assert.match(appHtml,/<input type="number" id="bpm"[^>]*value="136"/);
});

test('chiptune uses broken-chord arpeggios, GM square/synth-bass presets, and hardware PeriodicWaves when available',async t=>{
  const {generate}=modules['../src/engine.js'];
  const {exportMidi}=modules['../src/midi.js'];
  const {Player}=modules['../src/audio.js'];
  const score=generate('player jump coin star level clear',{style:'chiptune',filter:100,complexity:85,bars:4,key:0});
  assert.ok(score.tracks.chords.length>=score.bars*8);
  for(let i=1;i<score.tracks.chords.length;i++){
    const prev=score.tracks.chords[i-1], cur=score.tracks.chords[i];
    assert.ok(prev.beat+prev.duration<=cur.beat+1e-6,'chiptune arpeggio must stay monophonic');
  }
  const midiBytes=exportMidi(score);
  const programs=[];
  let cursor=14;
  for(let tr=0;tr<5;tr++){
    const size=(midiBytes[cursor+4]*2**24+midiBytes[cursor+5]*2**16+midiBytes[cursor+6]*2**8+midiBytes[cursor+7])>>>0;
    const end=cursor+8+size;cursor+=8;
    while(cursor<end){
      let d=0,b;do{b=midiBytes[cursor++];d=(d<<7)|(b&0x7f);}while(b&0x80);
      const st=midiBytes[cursor++];
      if(st===0xff){cursor++;let l=0;do{b=midiBytes[cursor++];l=(l<<7)|(b&0x7f);}while(b&0x80);cursor+=l;}
      else if((st&0xf0)===0xc0){programs.push(midiBytes[cursor++]);}
      else cursor+=2;
    }
  }
  assert.deepEqual(programs,[80,80,38]);

  const previous=globalThis.window;
  let periodicCalls=0, setWaveCalls=0;
  class Param{constructor(){this.value=0;}setValueAtTime(v){this.value=v;}linearRampToValueAtTime(v){this.value=v;}exponentialRampToValueAtTime(v){this.value=v;}cancelScheduledValues(){}}
  class Node{constructor(kind){this.kind=kind;for(const k of ['gain','frequency','Q','pan','threshold','knee','ratio','attack','release'])this[k]=new Param();}connect(){return this;}disconnect(){}start(){}stop(){}setPeriodicWave(){setWaveCalls++;}}
  class WaveCtx{
    constructor(){this.state='running';this.currentTime=0;this.sampleRate=44100;this.destination={};}
    createGain(){return new Node('gain');}
    createDynamicsCompressor(){return new Node('compressor');}
    createOscillator(){return new Node('oscillator');}
    createBufferSource(){return new Node('buffer-source');}
    createBiquadFilter(){return new Node('filter');}
    createStereoPanner(){return new Node('panner');}
    createBuffer(c,l,sr){const data=Array.from({length:c},()=>new Float32Array(l));return {length:l,numberOfChannels:c,sampleRate:sr,getChannelData:i=>data[i]};}
    createPeriodicWave(re,im){periodicCalls++;return {re,im};}
    resume(){return Promise.resolve();}
  }
  globalThis.window={AudioContext:WaveCtx};
  t.after(()=>{if(previous===undefined)delete globalThis.window;else globalThis.window=previous;});
  const player=new Player();t.after(()=>player.stop());
  await player.play(score,{},.2);
  assert.equal(periodicCalls,3,'cached pulse25, pulse12, and NES triangle waves created once');
  assert.ok(setWaveCalls>score.tracks.chords.length);
});

test('euclideanRhythm handles tresillo, boundaries, and rotation',()=>{
  const {euclideanRhythm}=modules['../src/engine.js'];
  assert.deepEqual(euclideanRhythm(0,8),Array(8).fill(false));
  assert.deepEqual(euclideanRhythm(8,8),Array(8).fill(true));
  const tresillo=euclideanRhythm(3,8);
  assert.equal(tresillo.length,8);
  assert.equal(tresillo.filter(Boolean).length,3);
  const rotated=euclideanRhythm(3,8,1);
  assert.equal(rotated.filter(Boolean).length,3);
  assert.notDeepEqual(rotated,tresillo);
});

test('syntax phrasing articulates breath boundaries without altering raw, and final note resolves to tonic triad',()=>{
  const {generate}=modules['../src/engine.js'];
  const src='alpha. beta. gamma. delta. epsilon. zeta. eta. theta.';
  const raw=generate(src,{filter:0,complexity:0,key:0,bars:8});
  const phrased=generate(src,{filter:100,complexity:100,key:0,bars:8,style:'classical'});
  assert.deepEqual(phrased.raw,raw.raw);
  const last=phrased.tracks.melody.at(-1);
  const triad=new Set([phrased.scale[0],phrased.scale[2%phrased.scale.length],phrased.scale[4%phrased.scale.length]]);
  assert.ok(triad.has(((last.pitch-phrased.key)%12+12)%12),'final non-motif melody note must resolve to tonic triad');
  const breathNotes=phrased.tracks.melody.filter(n=>src[n.sourceIndex+1]==='.');
  const normalNotes=phrased.tracks.melody.filter(n=>src[n.sourceIndex+1]!=='.' && n!==last);
  assert.ok(breathNotes.length>0 && normalNotes.length>0);
  const avg=arr=>arr.reduce((s,n)=>s+n.duration,0)/arr.length;
  assert.ok(avg(breathNotes)<avg(normalNotes),'punctuation boundaries should articulate shorter durations');
});

test('MP3 encoder validates input, handles silence/non-finite values, emits valid MPEG-1 Layer III frames, and decodes cleanly',async()=>{
  const {encodeMp3,renderMp3}=modules['../src/audio.js'];
  assert.throws(()=>encodeMp3({length:10,numberOfChannels:2,sampleRate:44100.5,getChannelData:()=>new Float32Array(10)}),/positive whole number/);
  await assert.rejects(renderMp3({beats:4,bpm:120,tracks:{}},{},44100.5),/whole-number MP3 sample rate/);

  const bad={length:1152,numberOfChannels:2,sampleRate:44100,getChannelData:()=>{const a=new Float32Array(1152);a[0]=NaN;a[1]=Infinity;a[2]=-Infinity;return a;}};
  const silentBlob=encodeMp3(bad,192);
  assert.equal(silentBlob.type,'audio/mpeg');
  const sb=new Uint8Array(await silentBlob.arrayBuffer());
  assert.equal(sb[0],0xff);assert.equal(sb[1]&0xfe,0xfa);

  const sr=44100, N=44100;
  const L=new Float32Array(N), R=new Float32Array(N);
  for(let i=0;i<N;i++){L[i]=0.5*Math.sin(2*Math.PI*440*i/sr);R[i]=0.45*Math.sin(2*Math.PI*660*i/sr);}
  const toneBlob=encodeMp3({length:N,numberOfChannels:2,sampleRate:sr,getChannelData:c=>c===0?L:R},192);
  const mp3Bytes=new Uint8Array(await toneBlob.arrayBuffer());
  assert.equal(mp3Bytes[0],0xff);assert.equal(mp3Bytes[1]&0xfe,0xfa);
  assert.ok(mp3Bytes.length>15000);

  let hasFfmpeg=false;
  try{execFileSync('ffmpeg',['-version'],{stdio:'ignore'});hasFfmpeg=true;}catch{}
  if(hasFfmpeg){
    const decodedBuf=execFileSync('ffmpeg',['-v','error','-i','pipe:0','-f','f32le','pipe:1'],{input:mp3Bytes,maxBuffer:8*1024*1024});
    const dec=new Float32Array(decodedBuf.buffer,decodedBuf.byteOffset,decodedBuf.byteLength/4);
    let sig=0,err=0;
    for(let i=10000;i<30000;i++){sig+=L[i]**2;err+=(L[i]-dec[(i+1057)*2])**2;}
    const snr=10*Math.log10(sig/err);
    assert.ok(snr>45,`expected >45 dB tonal SNR, got ${snr.toFixed(2)} dB`);
  }
});

test('MP3 export button snapshots the mix and locks both audio export buttons while encoding',async()=>{
  const ui=transportHarness();
  ui.element('melodyMixLevel').value='42';ui.element('melodyMixLevel').events.input();
  const pending=ui.click('mp3Export');
  assert.equal(ui.mp3Pending.length,1);
  const [score,enabled,sr,master,mix]=ui.mp3Pending[0].args;
  assert.equal(enabled.melody,true);assert.ok(score.tracks.melody.length>0);
  assert.equal(sr,44100);assert.equal(master,.2);assert.equal(mix.melody.volume,.42);
  assert.equal(ui.element('mp3Export').disabled,true);
  assert.equal(ui.element('wavExport').disabled,true);
  ui.mp3Pending[0].finish();await pending;
  assert.equal(ui.element('mp3Export').disabled,false);
  assert.equal(ui.element('wavExport').disabled,false);
  assert.equal(ui.downloads.at(-1).type,'audio/mpeg');
});

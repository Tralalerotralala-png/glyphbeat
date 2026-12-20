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
  'README.md', 'LICENSE', 'index.html',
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
    const events=[], controls=[];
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
        if(command!==0xc0) {
          const velocity=bytes[cursor++];assert.ok(velocity<128);
          if(command===0xb0) controls.push({tick,channel:status&15,controller:first,value:velocity,beforeNotes:events.length===0});
          else events.push({tick,command,channel:status&15,pitch:first,velocity});
        }
      }
    }
    assert.equal(cursor,end);
    assert.notEqual(endTick,null);
    tracks.push({events,controls,endTick});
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
test('WAV encoder preserves silence, stereo layout and signed amplitude limits',async()=>{
  const b=buffer(2,4,44100);b.getChannelData(0).set([0,-1,1,Infinity]);b.getChannelData(1).set([0,.5,-.5,NaN]);
  const bytes=await encodeWav(b).arrayBuffer(), view=new DataView(bytes);
  assert.equal(view.getUint16(22,true),2);assert.equal(view.getUint32(24,true),44100);assert.equal(view.getUint32(40,true),16);
  assert.deepEqual(Array.from({length:8},(_,i)=>view.getInt16(44+i*2,true)),[0,0,-32768,16384,32767,-16384,0,0]);
});

}

// Exercise actual UI event handlers with a deferred audio player and minimal DOM.
function transportHarness({ canvasUnavailable=false } = {}) {
  const elements=new Map(), pending=[];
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
    play(){const generation=this.generation;return new Promise((resolve,reject)=>pending.push({
      finish:()=>{const active=generation===this.generation; if(active)this.playing=true;resolve(active);},failToStart:()=>resolve(false),reject}));}
    getProgress(){return 0;}
  }
  const win={TextMusicEngine:modules['../src/engine.js'],TextMusicMidi:modules['../src/midi.js'],
    TextMusicAudio:{Player:FakePlayer},GlyphbeatExport:modules['../src/score-export.js'],addEventListener(){}};
  const doc={getElementById:element,querySelector:element,hidden:false,events:{},
    addEventListener(k,fn){this.events[k]=fn;}};
  const opening='<script id="glyphbeat-app">',start=appHtml.indexOf(opening)+opening.length;
  Function('window','document','requestAnimationFrame','cancelAnimationFrame',appHtml.slice(start,appHtml.indexOf('</script>',start)))(win,doc,()=>1,()=>{});
  return {element,pending,player,click:id=>element(id).events.click(),
    setHidden(value){doc.hidden=value;doc.events.visibilitychange?.();}};
}
function assertTransport(ui,mode) {
  assert.equal(ui.element('playIcon').textContent,mode==='composition'?'■':'▶');
  assert.equal(ui.element('play').attrs['aria-label'],mode==='composition'?'Stop composition':'Play composition');
  assert.equal(ui.element('rawIcon').textContent,mode==='raw'?'■':'▶');
  assert.equal(ui.element('rawPreview').attrs['aria-pressed'],String(mode==='raw'));
}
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

test('privacy rules reject known metadata and source leaks',()=>{ assert.equal(selfTest().ok,true); });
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
  for (const id of ['sourceText','generate','pianoRoll','play','midiExport','jsonExport']) {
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
  for (const id of ['play','rawPreview','midiExport','wavExport','jsonExport'])
    assert.equal(ui.element(id).disabled,false,id);
  for (const [id,mode] of [['play','composition'],['rawPreview','raw']]) {
    const pending=ui.click(id);ui.pending.at(-1).finish();await pending;
    assertTransport(ui,mode);assert.equal(ui.player.playing,true);
    ui.click('stop');assert.equal(ui.player.playing,false);
  }
});

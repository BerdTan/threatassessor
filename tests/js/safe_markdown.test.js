// Run: node tests/js/safe_markdown.test.js <path-to-marked.min.js>   (marked 9.1.6)
const assert = require('assert');
// marked.min.js is a browser UMD build: load it the way the page does (global scope, no module).
const vm = require('vm'), fs = require('fs');
const sandbox = { console }; sandbox.window = sandbox; sandbox.self = sandbox; vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), sandbox);
const marked = sandbox.marked;
const safe = require('../../chatbot/api/static/js/safe-markdown.js');
const cases = [
  ['<img src=x onerror=alert(1)>', /<img/, /&lt;img/],
  ['Web App\n<script>alert(1)</script>', /<script/, /&lt;script/],
  ['[x](javascript:alert(1))', /href="javascript:/i, /x/],
  ['![a](javascript:alert(1))', /src="javascript:/i, /a/],
  ['text <svg onload=alert(1)> more', /<svg/, /&lt;svg/],
];
for (const [inp, bad, good] of cases) {
  const out = safe(inp, marked);
  assert(!bad.test(out), `unsafe output for ${inp}: ${out}`);
  assert(good.test(out), `lost content for ${inp}: ${out}`);
}
const ok = safe('# T\n\n**b** [l](https://attack.mitre.org/x) `c`\n\n| a | b |\n|---|---|\n| 1 | 2 |', marked);
assert(/<h1/.test(ok) && /<strong>b/.test(ok) && /href="https:\/\/attack\.mitre\.org\/x"/.test(ok) && /<table/.test(ok) && /<code>c/.test(ok));
console.log('safe_markdown: ok');

// Screenshots of every dashboard tab, from a real (Windows Edge, headless) browser, for the documentation.
//   node dash_screenshots.js <url> <out folder> [user password-file]
// Writes dashboard-<tab>.png for the seven tabs (full page, 1500 px wide). With a user and a password file it answers the login of the
// HTTPS dashboard (SQ_DASH_TLS=1) the way a browser does. Words listed in SQ_REDACT ("word=replacement,word=replacement": the Wi-Fi's name, user names) are replaced in the
// page before each picture, so the pictures can be published; nothing else is touched.
// Needs node 22+ (built-in WebSocket) and Edge. Run it once the tests are done and the dashboard shows what they did.
const { spawn } = require('child_process'), fs = require('fs'), os = require('os'), path = require('path');
const [url, outDir, user, pwFile] = process.argv.slice(2);
if (!url || !outDir) { console.error('usage: node dash_screenshots.js <url> <out folder> [user password-file]'); process.exit(2); }
const pass = pwFile ? fs.readFileSync(pwFile, 'utf8').trim() : '';
const edge = ['C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe', 'C:/Program Files/Microsoft/Edge/Application/msedge.exe'].find(fs.existsSync);
if (!edge) { console.error('no Edge found'); process.exit(2); }
fs.mkdirSync(outDir, { recursive: true });
const prof = fs.mkdtempSync(path.join(os.tmpdir(), 'sqshot-'));
const proc = spawn(edge, ['--headless=new', '--remote-debugging-port=9334', '--remote-allow-origins=*', '--user-data-dir=' + prof,
  '--window-size=1500,1000', '--no-first-run', '--disable-gpu', 'about:blank'], { stdio: 'ignore' });
const sleep = ms => new Promise(r => setTimeout(r, ms));
const TABS = [['ids', 'overview'], ['pf', 'pf-bans'], ['mem', 'memory'], ['ota', 'ota'], ['hsm', 'hsm-keys'], ['adv', 'advisor'], ['ai', 'ai-pipeline']];
// words to replace: [pattern, replacement]
// SQ_REDACT="word=replacement,word=replacement" (case-insensitive): the Wi-Fi name, user names, host names of the machine the pictures are taken from
const REDACT = (process.env.SQ_REDACT || '').split(',').filter(Boolean).map(x => x.split('='));
(async () => {
  let tab; for (let i = 0; i < 40 && !tab; i++) { await sleep(500); try { tab = (await (await fetch('http://127.0.0.1:9334/json/list')).json()).find(t => t.type === 'page'); } catch (e) {} }
  if (!tab) throw new Error('Edge did not open a debugging port');
  const ws = new WebSocket(tab.webSocketDebuggerUrl); await new Promise(r => ws.onopen = r);
  let id = 0; const pending = new Map(), tries = { n: 0 };
  const send = (method, params = {}) => new Promise(r => { const n = ++id; pending.set(n, r); ws.send(JSON.stringify({ id: n, method, params })); });
  ws.onmessage = ev => {
    const m = JSON.parse(ev.data);
    if (m.id && pending.has(m.id)) { pending.get(m.id)(m.result || m.error); pending.delete(m.id); return; }
    if (m.method === 'Fetch.authRequired') { tries.n++; send('Fetch.continueWithAuth', { requestId: m.params.requestId, authChallengeResponse: tries.n > 3 ? { response: 'CancelAuth' } : { response: 'ProvideCredentials', username: user || '', password: pass } }); }
    else if (m.method === 'Fetch.requestPaused') send('Fetch.continueRequest', { requestId: m.params.requestId });
  };
  const ev = async e => ((await send('Runtime.evaluate', { expression: e, returnByValue: true })).result || {}).value;
  await send('Security.setIgnoreCertificateErrors', { ignore: true });
  await send('Page.enable'); await send('Network.enable');
  await send('Fetch.enable', { handleAuthRequests: true, patterns: [{ urlPattern: '*' }] });
  await send('Emulation.setDeviceMetricsOverride', { width: 1500, height: 1000, deviceScaleFactor: 1, mobile: false });
  await send('Page.navigate', { url });
  await sleep(12000);
  // keep replacing the words while the page refreshes itself every second
  await ev(`(function(){const R=${JSON.stringify(REDACT)};function walk(n){if(n.nodeType===3){let t=n.nodeValue,o=t;for(const [a,b] of R)t=t.replace(new RegExp(a,'gi'),b);if(t!==o)n.nodeValue=t}else for(const c of n.childNodes)walk(c)}
    window.__sqr=setInterval(()=>walk(document.body),150);walk(document.body)})()`);
  const report = [];
  for (const [t, name] of TABS) {
    await ev(`document.querySelector('#tabs button[data-tab="${t}"]').click()`);
    await sleep(2500);
    const h = Math.min(Math.max(await ev('document.documentElement.scrollHeight') || 1000, 700), 2600);
    await send('Emulation.setDeviceMetricsOverride', { width: 1500, height: h, deviceScaleFactor: 1, mobile: false });
    await sleep(800);
    const shot = await send('Page.captureScreenshot', { format: 'png' });
    fs.writeFileSync(path.join(outDir, `dashboard-${name}.png`), Buffer.from(shot.data, 'base64'));
    const text = (await ev('document.body.innerText')) || '';
    report.push(`${name}: ${h} px high, ${text.length} characters, leaks: ${REDACT.some(([a]) => new RegExp(a, 'i').test(text.replace(new RegExp(a, 'gi'), '')) ) ? 'YES' : 'none'}`);
  }
  console.log(report.join('\n'));
  send('Browser.close');      // Edge starts itself again under another process id: killing the one we started would leave it running
  await sleep(1500);
  ws.close();
})().catch(e => { console.error('ERROR', e.message); process.exitCode = 1; }).finally(() => { try { require('child_process').execSync('taskkill /PID ' + proc.pid + ' /T /F', { stdio: 'ignore' }); } catch (e) {} try { fs.rmSync(prof, { recursive: true, force: true }); } catch (e) {} setTimeout(() => process.exit(), 500); });

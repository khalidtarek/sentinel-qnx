// Open the dashboard in a real (Windows Edge, headless) browser, answer its Basic-auth challenge the way a user would,
// accept the self-signed certificate, and report what the page shows. Needs node 22+ (built-in WebSocket) and Edge.
//   node dash_browser_check.js https://10.0.0.2:8088/ <user> <password-file> <out.png>
const { spawn } = require('child_process'), fs = require('fs'), os = require('os'), path = require('path');
const [url, user, pwFile, out] = process.argv.slice(2);
const pass = fs.readFileSync(pwFile, 'utf8').trim();
const edge = ['C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe', 'C:/Program Files/Microsoft/Edge/Application/msedge.exe'].find(fs.existsSync);
if (!edge) { console.error('no Edge found'); process.exit(2); }
const prof = fs.mkdtempSync(path.join(os.tmpdir(), 'sqedge-'));
const proc = spawn(edge, ['--headless=new', '--remote-debugging-port=9333', '--remote-allow-origins=*', '--user-data-dir=' + prof,
  '--window-size=1500,1100', '--no-first-run', '--disable-gpu', 'about:blank'], { stdio: 'ignore' });
const sleep = ms => new Promise(r => setTimeout(r, ms));
(async () => {
  let tab; for (let i = 0; i < 40 && !tab; i++) { await sleep(500); try { tab = (await (await fetch('http://127.0.0.1:9333/json/list')).json()).find(t => t.type === 'page'); } catch (e) {} }
  if (!tab) throw new Error('Edge did not open a debugging port');
  const ws = new WebSocket(tab.webSocketDebuggerUrl); await new Promise(r => ws.onopen = r);
  let id = 0; const pending = new Map(); const log = { auth: 0, status: {} };
  const send = (method, params = {}) => new Promise(r => { const n = ++id; pending.set(n, r); ws.send(JSON.stringify({ id: n, method, params })); });
  ws.onmessage = async ev => {
    const m = JSON.parse(ev.data);
    if (m.id && pending.has(m.id)) { pending.get(m.id)(m.result || m.error); pending.delete(m.id); return; }
    if (m.method === 'Fetch.authRequired') { log.auth++; send('Fetch.continueWithAuth', { requestId: m.params.requestId, authChallengeResponse: { response: log.auth > 3 ? 'CancelAuth' : 'ProvideCredentials', username: user, password: pass } }); }
    else if (m.method === 'Fetch.requestPaused') { if (m.params.responseStatusCode) log.status[m.params.responseStatusCode] = (log.status[m.params.responseStatusCode] || 0) + 1; send('Fetch.continueRequest', { requestId: m.params.requestId }); }
  };
  await send('Security.setIgnoreCertificateErrors', { ignore: true });
  await send('Page.enable'); await send('Network.enable');
  await send('Fetch.enable', { handleAuthRequests: true, patterns: [{ urlPattern: '*' }] });
  await send('Page.navigate', { url });
  await sleep(12000);
  const ev = async e => ((await send('Runtime.evaluate', { expression: e, returnByValue: true })).result || {}).value;
  const res = {
    location: await ev('location.href'), title: await ev('document.title'),
    text_chars: await ev('document.body.innerText.length'),
    first_text: (await ev('document.body.innerText.slice(0, 300)') || '').replace(/\s+/g, ' '),
    cookie_names: ((await send('Network.getCookies')).cookies || []).map(c => c.name + (c.secure ? ' (Secure' : ' (') + (c.httpOnly ? ', HttpOnly)' : ')')),
    secure_context: await ev('window.isSecureContext'), protocol: await ev('performance.getEntriesByType("navigation")[0].nextHopProtocol'),
    auth_prompts_answered: log.auth, statuses: log.status,
  };
  const shot = await send('Page.captureScreenshot', { format: 'png' }); fs.writeFileSync(out, Buffer.from(shot.data, 'base64'));
  console.log(JSON.stringify(res, null, 1));
  ws.close();
})().catch(e => { console.error('ERROR', e.message); process.exitCode = 1; }).finally(() => { try { proc.kill(); } catch (e) {} setTimeout(() => process.exit(), 500); });

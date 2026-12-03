// 用法：node scripts/e2e/e2e.js http://127.0.0.1:PORT（由 run.sh 调用）
const { chromium } = require('playwright');
const base = process.argv[2];
const results = [];
// 在 Node 侧轮询（page.waitForFunction 不能等待 async 条件：Promise 本身为真值会立即通过）
const waitFor = async (fn, ms = 10000) => { const t = Date.now(); while (Date.now() - t < ms) { if (await fn().catch(() => false)) return true; await new Promise(r => setTimeout(r, 100)); } throw new Error('等待超时'); };
const check = (name, ok, extra = '') => { results.push(`${ok ? 'PASS' : 'FAIL'} ${name} ${extra}`); };
(async () => {
  const browser = await chromium.launch({ args: ['--use-fake-ui-for-media-stream'] });
  const page = await browser.newPage({ ignoreHTTPSErrors: true });
  // 未登录访问首页应跳转登录页；接口返回 401
  await page.goto(base + '/');
  check('未登录跳转登录页', page.url().endsWith('/login.html'));
  const r401 = await page.request.get(base + '/api/devices');
  check('未登录接口 401', r401.status() === 401);
  // 错误密码
  await page.fill('#u', 'admin'); await page.fill('#p', 'wrong'); await page.click('#b');
  await page.waitForFunction(() => document.getElementById('err').textContent.length > 0);
  check('错误密码提示', (await page.textContent('#err')).includes('用户名或密码错误'));
  await page.fill('#p', 'pw'); await page.click('#b');
  await page.waitForURL(base + '/');
  check('登录成功', true);
  if (process.env.TLS) { // Agent 不信任自签证书，HTTPS 模式只验证网页、登录与 Secure Cookie
    const ck = (await page.context().cookies()).find(c => c.name === 'rdesk_session');
    check('HTTPS Cookie 带 Secure', !!ck && ck.secure && ck.httpOnly);
    check('HTTPS 设备列表接口', (await page.request.get(base + '/api/devices')).status() === 200);
    await browser.close(); console.log(results.join('\n'));
    process.exit(results.some(r => r.startsWith('FAIL')) ? 1 : 0);
  }
  const devs = await (await page.request.get(base + '/api/devices')).json();
  check('设备列表', devs.length === 1 && devs[0].online && devs[0].desktop && devs[0].shell, JSON.stringify(devs[0]));
  const rust = process.env.E2E_SERVER !== 'go';
  const devId = devs[0].id;
  if (rust) {
    check('数字设备 ID', /^[1-9]\d{8}$/.test(devId) && devs[0].host === 'test1', devId);
    // 快速连接：输入带空格的数字 ID 打开终端，再关闭
    await page.fill('#qcId', `${devId.slice(0, 3)} ${devId.slice(3, 6)} ${devId.slice(6)}`);
    await page.click('#qcShell');
    try {
      await page.waitForSelector('.xterm-helper-textarea', { timeout: 8000 });
      check('按设备 ID 快速连接', (await page.textContent('#title')).includes('测试机'));
    } catch (e) { check('按设备 ID 快速连接', false, String(e).split('\n')[0]); }
    await page.click('#close');
    await waitFor(async () => (await (await page.request.get(base + '/api/devices')).json())[0].viewers === 0);
  }
  // WebRTC 桌面
  await page.click('button[data-k="desktop"]');
  try {
    await page.waitForFunction(() => document.querySelector('video').videoWidth > 0, null, { timeout: 15000 });
    check('WebRTC 画面', await page.evaluate(() => mode) === 'webrtc', await page.evaluate(() => document.querySelector('video').videoWidth + 'x' + document.querySelector('video').videoHeight));
  } catch (e) { check('WebRTC 画面', false, 'mode=' + await page.evaluate(() => mode)); }
  const devs2 = await (await page.request.get(base + '/api/devices')).json();
  check('查看人数', devs2[0].viewers === 1);
  // 远程状态面板：getStats + Agent 上报 + 服务端 session_info；活动会话接口；Agent 本机状态页
  try {
    await page.click('#netBtn');
    await waitFor(async () => /\d+ ms/.test(await page.textContent('#netPanel .nh')) && /丢包率\d/.test(await page.textContent('#netPanel')) && (await page.textContent('#netPanel')).includes('测试图案'), 12000);
    const txt = await page.textContent('#netPanel');
    check('状态面板', /帧率\d+ fps/.test(txt) && /丢包率\d+\.\d%/.test(txt) && txt.includes('P2P 直连') && txt.includes('软编（OpenH264）'), txt.replace(/\s+/g, ' ').slice(0, 160));
    if (process.env.E2E_SERVER !== 'go') {
      check('状态面板 IP', /被控端 IP127\.0\.0\.1/.test(txt) && /控制端 IP127\.0\.0\.1/.test(txt));
      await waitFor(async () => { const l = await (await page.request.get(base + '/api/sessions')).json(); return l.length === 1 && l[0].stats && l[0].stats.mode === 'webrtc'; });
      const ss = await (await page.request.get(base + '/api/sessions')).json();
      check('活动会话接口', ss[0].device_id === devId && ss[0].user === 'admin' && ss[0].viewer_ip === '127.0.0.1' && ss[0].stats.fps > 0, JSON.stringify(ss[0]).slice(0, 200));
    }
    const st = await (await page.request.get(`http://127.0.0.1:${process.env.STATUS_PORT || 47811}/status.json`)).json();
    if (rust) check('本机状态页显示设备 ID', st.id === devId && st.host === 'test1', `${st.id} ${st.host}`);
    check('Agent 本机状态页', st.online && st.streams.length === 1 && st.streams[0].agent.fps > 0 && st.info.capture === '测试图案' && (process.env.E2E_SERVER === 'go' || st.viewers.length === 1),
      `viewers=${st.viewers.length} fps=${st.streams[0] && st.streams[0].agent.fps}`);
    if (process.env.SHOTS) {
      await page.screenshot({ path: process.env.SHOTS + '/session-panel.png' });
    }
  } catch (e) { check('状态面板', false, String(e).split('\n')[0]); }
  // 被控端本机“断开所有控制”：没有 X-Rdesk 头的跨站请求被拒绝；带头的请求断开当前控制端并提示原因
  if (rust && process.env.STATUS_PORT) {
    const sp = `http://127.0.0.1:${process.env.STATUS_PORT}`;
    const bad = await page.request.post(sp + '/disconnect');
    check('本机断开需自定义头', bad.status() === 403, String(bad.status()));
    const ok = await page.request.post(sp + '/disconnect', { headers: { 'X-Rdesk': '1' } });
    try {
      await page.waitForFunction(() => document.getElementById('emptyTxt').textContent.includes('被控端已断开'), null, { timeout: 8000 });
      await waitFor(async () => (await (await page.request.get(base + '/api/devices')).json())[0].viewers === 0);
      check('本机断开所有控制', ok.status() === 200);
    } catch (e) { check('本机断开所有控制', false, await page.textContent('#emptyTxt')); }
    await page.goto(base + '/');
    await page.click('button[data-k="desktop"]');
    await page.waitForFunction(() => document.querySelector('video').videoWidth > 0, null, { timeout: 15000 }).catch(() => {});
  }
  // JPEG 兜底：先断开并等服务端处理完（否则旧查看者离开触发的 stop 可能晚于新的 start）
  await page.click('#close');
  await waitFor(async () => (await (await page.request.get(base + '/api/devices')).json())[0].viewers === 0);
  await page.goto(base + '/?jpeg');
  await page.click('button[data-k="desktop"]');
  try {
    // frames 每秒被状态面板清零，用累计计数 jpegFrames
    await page.waitForFunction(() => jpegFrames >= 5, null, { timeout: 15000 });
    check('JPEG 兜底帧', true, 'frames=' + await page.evaluate(() => jpegFrames));
  } catch (e) { check('JPEG 兜底帧', false, 'frames=' + await page.evaluate(() => jpegFrames)); }
  // TURN 中继（?relay 强制只用 relay 候选）
  if (process.env.RELAY) {
    await page.click('#close');
    await waitFor(async () => (await (await page.request.get(base + '/api/devices')).json())[0].viewers === 0);
    const ice = await (await page.request.get(base + '/api/ice')).json();
    check('ICE 含 TURN 凭证', ice.iceServers.length === 2 && !!ice.iceServers[1].credential, JSON.stringify(ice.iceServers[1].urls));
    await page.goto(base + '/?relay');
    await page.click('button[data-k="desktop"]');
    try {
      await page.waitForFunction(() => document.querySelector('video').videoWidth > 0, null, { timeout: 20000 });
      const st = await page.evaluate(async () => { for (const r of (await pc.getStats()).values()) if (r.type === 'local-candidate' && r.candidateType === 'relay') return 'relay'; return 'none'; });
      check('TURN 中继画面', await page.evaluate(() => mode) === 'webrtc' && st === 'relay', 'candidate=' + st);
    } catch (e) { check('TURN 中继画面', false, 'mode=' + await page.evaluate(() => mode)); }
    // 走过 TURN 中继的 WebRTC 后再切 JPEG 兜底，仍应收到画面
    await page.click('#close');
    await waitFor(async () => (await (await page.request.get(base + '/api/devices')).json())[0].viewers === 0);
    await page.goto(base + '/?jpeg&relay');
    await page.click('button[data-k="desktop"]');
    try {
      await page.waitForFunction(() => jpegFrames >= 5, null, { timeout: 15000 });
      check('中继后切 JPEG', true, 'frames=' + await page.evaluate(() => jpegFrames));
    } catch (e) { check('中继后切 JPEG', false, 'frames=' + await page.evaluate(() => jpegFrames)); }
  }
  // 远程终端
  await page.goto(base + '/');
  await page.click('button[data-k="shell"]');
  await page.waitForSelector('.xterm-helper-textarea');
  await page.waitForTimeout(800);
  await page.keyboard.type('echo rdesk-$((40+2))\n');
  try {
    await page.waitForFunction(() => document.querySelector('.xterm-rows').textContent.includes('rdesk-42'), null, { timeout: 8000 });
    check('远程终端', true);
  } catch (e) { check('远程终端', false); }
  // Shift+字母：模拟 Safari/WKWebView 的事件顺序（Shift 按下未松开、不发 keypress、只发 input），
  // xterm 自身会丢掉这个字符（xterm.js #5374），网页要补发；Chromium 正常输入也不能重复
  await page.keyboard.type('echo case-');
  await page.evaluate(() => {
    const ta = document.querySelector('.xterm-helper-textarea');
    const key = (type, k, code, kc) => { const e = new KeyboardEvent(type, { key: k, code, shiftKey: true, bubbles: true, cancelable: true }); Object.defineProperty(e, 'keyCode', { get: () => kc }); ta.dispatchEvent(e); };
    const input = d => ta.dispatchEvent(new InputEvent('input', { data: d, inputType: 'insertText', bubbles: true, composed: true }));
    key('keydown', 'Shift', 'ShiftLeft', 16);
    input('Q');                                   // input 先于字母的 keydown 到达
    key('keydown', 'Q', 'KeyQ', 81); key('keyup', 'Q', 'KeyQ', 81);
    key('keydown', 'W', 'KeyW', 87); input('W');  // 有 keydown、无 keypress
    key('keyup', 'W', 'KeyW', 87); key('keyup', 'Shift', 'ShiftLeft', 16);
  });
  await page.keyboard.type('Ok-');
  await page.keyboard.press('Shift+KeyZ');
  await page.keyboard.type('\n');
  try {
    await page.waitForFunction(() => /case-QWOk-Z\s*\n?.*case-QWOk-Z/s.test(document.querySelector('.xterm-rows').innerText), null, { timeout: 8000 });
    check('终端 Shift 大写（Safari 事件顺序）', true);
  } catch (e) { check('终端 Shift 大写（Safari 事件顺序）', false, (await page.innerText('.xterm-rows')).split('\n').filter(l => l.includes('case-')).join(' | ')); }
  // 文件传输（终端会话里也可用）：浏览远端目录 → 上传 600KB 文件（多块 + 流控）→ 下载回来比对
  if (rust && process.env.E2E_TMP) {
    const fs = require('fs'), dir = process.env.E2E_TMP + '/files';
    fs.mkdirSync(dir, { recursive: true });
    const data = Buffer.alloc(600 * 1024 + 7); for (let i = 0; i < data.length; i++) data[i] = (i * 31 + 7) & 255;
    try {
      await page.click('#fileBtn');
      await page.waitForFunction(() => document.getElementById('fsPath').value.length > 0, null, { timeout: 8000 });
      await page.fill('#fsPath', dir); await page.press('#fsPath', 'Enter');
      await page.waitForFunction(d => document.getElementById('fsPath').value === d && document.getElementById('fsList').textContent.includes('空文件夹'), dir, { timeout: 8000 });
      await page.setInputFiles('#fsFile', { name: '上传 测试.bin', mimeType: 'application/octet-stream', buffer: data });
      await page.waitForFunction(() => document.getElementById('xfers').textContent.includes('完成'), null, { timeout: 20000 });
      const up = fs.readFileSync(dir + '/上传 测试.bin');
      check('文件上传', up.equals(data), `${up.length} 字节`);
      await page.waitForSelector('#fsList .it[data-file="上传 测试.bin"] button', { timeout: 8000 });
      const [dl] = await Promise.all([page.waitForEvent('download', { timeout: 20000 }), page.click('#fsList .it[data-file="上传 测试.bin"] button')]);
      const got = fs.readFileSync(await dl.path());
      // 无头 Chromium 对非 ASCII 的 a.download 文件名会改成 download，这里只比对内容
      check('文件下载', got.equals(data), `${got.length} 字节 ${dl.suggestedFilename()}`);
    } catch (e) { check('文件传输', false, String(e).split('\n')[0]); }
  }
  // 域：网页注册新域 → 用设备注册令牌接入 Agent → 域内只见本域设备并可开终端 → 邀请成员加入
  if (process.env.AGENT_BIN) {
    const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
    const dp = await ctx.newPage();
    await dp.goto(base + '/login.html?register');
    await dp.fill('#d', 'acme'); await dp.fill('#n', 'Acme 公司'); await dp.fill('#u', 'boss'); await dp.fill('#p', 'password1');
    await dp.click('#b');
    await dp.waitForURL(base + '/');
    check('网页注册域', true);
    const info = await (await dp.request.get(base + '/api/domain')).json();
    check('设备注册令牌', /^d\.acme\./.test(info.enroll_token || ''));
    const { spawn } = require('child_process');
    const agent = spawn(process.env.AGENT_BIN, ['run', '--server', base.replace(/^http/, 'ws'), '--token', info.enroll_token, '--id', 'pc-acme', '--name', '域设备'],
      { env: { ...process.env, RDESK_TEST_PATTERN: '1', RDESK_STATE: (process.env.E2E_TMP || '/tmp') + '/domain-agent-state.json' }, stdio: ['ignore', require('fs').openSync('/tmp/e2e-domain-agent.log', 'w'), 'inherit'] });
    try {
      await waitFor(async () => { const d = await (await dp.request.get(base + '/api/devices')).json(); return d.length === 1 && d[0].online; });
      const devs = await (await dp.request.get(base + '/api/devices')).json();
      check('域内只见本域设备', devs.length === 1 && devs[0].host === 'pc-acme' && /^\d{9}$/.test(devs[0].id) && devs[0].domain === 'acme', JSON.stringify(devs));
      const all = await (await page.request.get(base + '/api/devices')).json();
      check('系统管理员看到全部设备', all.length === 2, all.map(d => d.domain + '/' + d.id).join(','));
      // 域隔离：域用户按数字 ID 连接全局设备（不属于本域）→ 设备离线
      const iso = await dp.evaluate(id => new Promise(res => { const w = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ws/view?id=${id}`); w.onmessage = e => { res(e.data); w.close(); }; w.onerror = () => res('error'); }), devId);
      check('数字 ID 域隔离', iso.includes('device offline'), iso);
      await dp.reload();
      await dp.click('button[data-k="shell"]');
      await dp.waitForSelector('.xterm-helper-textarea');
      await dp.waitForTimeout(800);
      await dp.keyboard.type('echo dom-$((40+2))\n');
      await dp.waitForFunction(() => document.querySelector('.xterm-rows').textContent.includes('dom-42'), null, { timeout: 8000 });
      check('域设备远程终端', true);
      // 客户端页：一键安装命令带本域设备注册令牌；概览页统计
      await dp.goto(base + '/#clients');
      await dp.waitForFunction(t => document.getElementById('instCmd').textContent.includes(t), info.enroll_token, { timeout: 5000 });
      check('客户端页安装命令', true);
      await dp.goto(base + '/#overview');
      await dp.waitForFunction(() => document.getElementById('stOn').textContent === '1', null, { timeout: 5000 });
      check('概览页统计', true);
      const inv = await (await dp.request.post(base + '/api/domain/invites', { data: { role: 'member', hours: 24, uses: 1 } })).json();
      const ctx2 = await browser.newContext({ ignoreHTTPSErrors: true });
      const mp = await ctx2.newPage();
      await mp.goto(base + `/login.html?join&domain=acme&invite=${encodeURIComponent(inv.code)}`);
      await mp.fill('#u', 'alice'); await mp.fill('#p', 'password1');
      await mp.click('#b');
      await mp.waitForURL(base + '/');
      const me = await (await mp.request.get(base + '/api/me')).json();
      check('邀请链接加入域', me.domain === 'acme' && me.role === 'member', JSON.stringify(me));
      await ctx2.close();
    } catch (e) { check('域流程', false, String(e).split('\n')[0]); }
    agent.kill();
    await ctx.close();
  }
  // 被控策略：--access ask（测试用 RDESK_ASK_ANSWER 代替弹窗）与 --access deny
  if (rust && process.env.AGENT_BIN) {
    const { spawn } = require('child_process');
    const run = (id, access, answer) => spawn(process.env.AGENT_BIN, ['run', '--server', base.replace(/^http/, 'ws'), '--token', 't', '--id', id, '--name', id, '--access', access, '--status-port', '0'],
      { env: { ...process.env, RDESK_TEST_PATTERN: '1', RDESK_ASK_ANSWER: answer, RDESK_STATE: (process.env.E2E_TMP || '/tmp') + `/${id}-state.json` }, stdio: 'ignore' });
    const agents = [run('ask-yes', 'ask', 'yes'), run('ask-no', 'ask', 'no'), run('deny-pc', 'deny', '')];
    const open = async (name, kind) => {
      await page.goto(base + '/');
      await waitFor(async () => (await (await page.request.get(base + '/api/devices')).json()).some(d => d.name === name && d.online));
      await page.reload();
      await page.fill('#qcId', name);
      kind === 'shell' ? await page.click('#qcShell') : await page.click('#qcForm button[type=submit]');
    };
    try {
      await open('ask-yes', 'desktop');
      await page.waitForFunction(() => document.querySelector('video').videoWidth > 0, null, { timeout: 20000 });
      check('需确认：允许后出画面', await page.evaluate(() => mode) === 'webrtc');
    } catch (e) { check('需确认：允许后出画面', false, await page.textContent('#emptyTxt')); }
    try {
      await open('ask-no', 'desktop');
      await page.waitForFunction(() => document.getElementById('emptyTxt').textContent.includes('拒绝'), null, { timeout: 10000 });
      check('需确认：拒绝后断开', true);
    } catch (e) { check('需确认：拒绝后断开', false, await page.textContent('#emptyTxt')); }
    try {
      await open('deny-pc', 'shell');
      await waitFor(async () => (await page.textContent('#title')).includes('已断开'), 10000);
      check('禁止远程：终端也被拒绝', (await page.textContent('.xterm-rows')).includes('禁止远程控制'));
    } catch (e) { check('禁止远程：终端也被拒绝', false, String(e).split('\n')[0]); }
    for (const a of agents) a.kill();
  }
  // 登出
  await page.goto(base + '/');
  await page.click('#logout');
  await page.waitForURL(/login\.html/);
  check('登出', (await page.request.get(base + '/api/devices')).status() === 401);
  await browser.close();
  console.log(results.join('\n'));
  process.exit(results.some(r => r.startsWith('FAIL')) ? 1 : 0);
})().catch(e => { console.log(results.join('\n')); console.error(e); process.exit(1); });

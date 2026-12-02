// 用法：node scripts/e2e/e2e.js http://127.0.0.1:PORT（由 run.sh 调用）
const { chromium } = require('playwright');
const base = process.argv[2];
const results = [];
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
  // WebRTC 桌面
  await page.click('button[data-k="desktop"]');
  try {
    await page.waitForFunction(() => document.querySelector('video').videoWidth > 0, null, { timeout: 15000 });
    check('WebRTC 画面', await page.evaluate(() => mode) === 'webrtc', await page.evaluate(() => document.querySelector('video').videoWidth + 'x' + document.querySelector('video').videoHeight));
  } catch (e) { check('WebRTC 画面', false, 'mode=' + await page.evaluate(() => mode)); }
  const devs2 = await (await page.request.get(base + '/api/devices')).json();
  check('查看人数', devs2[0].viewers === 1);
  // JPEG 兜底：先断开并等服务端处理完（否则旧查看者离开触发的 stop 可能晚于新的 start）
  await page.click('#close');
  await page.waitForFunction(async b => (await (await fetch(b + '/api/devices')).json())[0].viewers === 0, base);
  await page.goto(base + '/?jpeg');
  await page.click('button[data-k="desktop"]');
  try {
    await page.waitForFunction(() => frames >= 5, null, { timeout: 15000 });
    check('JPEG 兜底帧', true, 'frames=' + await page.evaluate(() => frames));
  } catch (e) { check('JPEG 兜底帧', false, 'frames=' + await page.evaluate(() => frames)); }
  // TURN 中继（?relay 强制只用 relay 候选）
  if (process.env.RELAY) {
    await page.click('#close');
    await page.waitForFunction(async b => (await (await fetch(b + '/api/devices')).json())[0].viewers === 0, base);
    const ice = await (await page.request.get(base + '/api/ice')).json();
    check('ICE 含 TURN 凭证', ice.iceServers.length === 2 && !!ice.iceServers[1].credential, JSON.stringify(ice.iceServers[1].urls));
    await page.goto(base + '/?relay');
    await page.click('button[data-k="desktop"]');
    try {
      await page.waitForFunction(() => document.querySelector('video').videoWidth > 0, null, { timeout: 20000 });
      const st = await page.evaluate(async () => { for (const r of (await pc.getStats()).values()) if (r.type === 'local-candidate' && r.candidateType === 'relay') return 'relay'; return 'none'; });
      check('TURN 中继画面', await page.evaluate(() => mode) === 'webrtc' && st === 'relay', 'candidate=' + st);
    } catch (e) { check('TURN 中继画面', false, 'mode=' + await page.evaluate(() => mode)); }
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
  // 登出
  await page.goto(base + '/');
  await page.click('#logout');
  await page.waitForURL(/login\.html/);
  check('登出', (await page.request.get(base + '/api/devices')).status() === 401);
  await browser.close();
  console.log(results.join('\n'));
  process.exit(results.some(r => r.startsWith('FAIL')) ? 1 : 0);
})().catch(e => { console.log(results.join('\n')); console.error(e); process.exit(1); });

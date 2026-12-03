// 设备 ID + 访问密码（由 pw.sh 调用）：node pw.js 被控端本机页端口 控制端本机页端口
const { chromium } = require('playwright');
const [tp, vp] = process.argv.slice(2);
const results = [];
const check = (name, ok, extra = '') => results.push(`${ok ? 'PASS' : 'FAIL'} ${name} ${extra}`);
const shots = process.env.SHOTS;
(async () => {
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 820 }, deviceScaleFactor: shots ? 2 : 1 });
  const status = async () => (await (await ctx.request.get(`http://127.0.0.1:${tp}/status.json`)).json());
  let st = await status();
  check('被控端有设备 ID 与临时密码', /^\d{9}$/.test(st.id) && st.pw?.temp?.length === 6, `${st.id} ${st.pw?.temp}`);
  const target = await ctx.newPage();
  await target.goto(`http://127.0.0.1:${tp}/`);
  await target.waitForSelector('.pwd');
  check('本机页显示临时密码', (await target.textContent('.pwd')) === st.pw.temp);
  if (shots) await target.screenshot({ path: `${shots}/1-target-local.png` });

  const page = await ctx.newPage();
  const connect = async (id, pw, kind = 'desktop') => {
    await page.goto(`http://127.0.0.1:${vp}/`);
    await page.fill('#pc-id', id); await page.fill('#pc-pw', pw);
    await page.click(`#pcForm button[data-kind="${kind}"]`);
  };
  // 错误密码
  await connect(st.id, 'WRONG9');
  await page.waitForFunction(() => document.querySelector('#emptyTxt')?.textContent.includes('错误'), null, { timeout: 15000 });
  check('错误密码提示', (await page.textContent('#emptyTxt')).includes('ID 或密码错误'), await page.textContent('#emptyTxt'));
  // 临时密码（小写也行）→ 远程画面
  await connect(st.id, st.pw.temp.toLowerCase());
  if (shots) { await page.waitForTimeout(150); }
  await page.waitForFunction(() => document.querySelector('video').videoWidth > 0 || (typeof jpegFrames !== 'undefined' && jpegFrames > 0), null, { timeout: 20000 });
  check('临时密码 → 远程画面', true, await page.evaluate(() => mode));
  check('地址栏不留票据', !page.url().includes('t='), page.url());
  await page.waitForTimeout(1500);
  st = await status();
  check('被控端看到控制端（临时密码）', st.viewers.some(v => v.user.includes('控制机') && v.user.includes('临时密码')), JSON.stringify(st.viewers));
  if (shots) { await target.reload(); await target.waitForSelector('.pwd'); await target.screenshot({ path: `${shots}/3-target-being-controlled.png` }); await page.screenshot({ path: `${shots}/2-viewer-session.png` }); }
  const old = st.pw.temp;
  await page.click('#back');
  await page.waitForTimeout(1500);
  st = await status();
  check('会话结束后临时密码换新', st.pw.temp !== old, `${old} → ${st.pw.temp}`);
  // 永久密码 + 远程终端
  await target.goto(`http://127.0.0.1:${tp}/`);
  await target.fill('#pw-perm', 'long-term-pass');
  await target.click('#permForm button[type=submit]');
  await target.waitForFunction(() => document.querySelector('#pw-perm-st').textContent === '已设置');
  check('设置永久密码', true);
  await connect(st.id, 'long-term-pass', 'shell');
  await page.waitForFunction(() => typeof term !== 'undefined' && term && shellSid, null, { timeout: 15000 });
  await page.waitForTimeout(800);
  await page.keyboard.type('echo pw-ok-$((40+2))\n');
  await page.waitForFunction(() => document.querySelector('.xterm-rows')?.textContent.includes('pw-ok-42'), null, { timeout: 10000 });
  check('永久密码 → 远程终端', true);
  if (shots) await page.screenshot({ path: `${shots}/4-viewer-shell.png` });
  const before = st.pw.temp;
  await page.click('#back');
  await page.waitForTimeout(1000);
  st = await status();
  check('永久密码会话结束不换临时密码', st.pw.temp === before, `${before} ${st.pw.temp}`);
  // 关闭临时密码后，用临时密码连不上
  await target.goto(`http://127.0.0.1:${tp}/`);
  await target.uncheck('#pw-temp-on');
  await target.waitForTimeout(300);
  st = await status();
  await connect(st.id, st.pw.temp);
  await page.waitForFunction(() => document.querySelector('#emptyTxt')?.textContent.includes('错误'), null, { timeout: 15000 });
  check('关闭临时密码后不能用临时密码连接', st.pw.temp_on === false);
  await browser.close();
  console.log(results.join('\n'));
  process.exit(results.some(r => r.startsWith('FAIL')) ? 1 : 0);
})().catch(e => { console.log(results.join('\n')); console.error(e); process.exit(1); });

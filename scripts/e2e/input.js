// 用法：node scripts/e2e/input.js http://127.0.0.1:PORT（由 input.sh 调用）
const { chromium } = require('playwright');
const fs = require('fs');
const base = process.argv[2], T = process.env.E2E_TMP;
const results = [];
const check = (name, ok, extra = '') => results.push(`${ok ? 'PASS' : 'FAIL'} ${name} ${extra}`);
const waitFile = async (f, want, ms = 8000) => {
  const t = Date.now();
  while (Date.now() - t < ms) { try { const s = fs.readFileSync(f, 'utf8'); if (s.includes(want)) return s; } catch {} await new Promise(r => setTimeout(r, 200)); }
  try { return fs.readFileSync(f, 'utf8'); } catch { return '(无文件)'; }
};
// 像真人一样打字：大写字母、符号按住 Shift + 物理键（Playwright 的 keyboard.type 不会按 Shift）
const SHIFTED = { '~': 'Backquote', '!': 'Digit1', '@': 'Digit2', '#': 'Digit3', '$': 'Digit4', '%': 'Digit5', '^': 'Digit6', '&': 'Digit7', '*': 'Digit8', '(': 'Digit9', ')': 'Digit0',
  '_': 'Minus', '+': 'Equal', '{': 'BracketLeft', '}': 'BracketRight', '|': 'Backslash', ':': 'Semicolon', '"': 'Quote', '<': 'Comma', '>': 'Period', '?': 'Slash' };
const PLAIN = { '`': 'Backquote', '-': 'Minus', '=': 'Equal', '[': 'BracketLeft', ']': 'BracketRight', '\\': 'Backslash', ';': 'Semicolon', "'": 'Quote', ',': 'Comma', '.': 'Period', '/': 'Slash', ' ': 'Space' };
async function typeKeys(page, text) {
  for (const ch of text) {
    if (SHIFTED[ch]) await page.keyboard.press('Shift+' + SHIFTED[ch]);
    else if (/[A-Z]/.test(ch)) await page.keyboard.press('Shift+Key' + ch);
    else if (/[a-z]/.test(ch)) await page.keyboard.press('Key' + ch.toUpperCase());
    else if (/[0-9]/.test(ch)) await page.keyboard.press('Digit' + ch);
    else if (PLAIN[ch]) await page.keyboard.press(PLAIN[ch]);
    else throw new Error('typeKeys 不支持的字符 ' + ch);
  }
}
(async () => {
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ permissions: ['clipboard-read', 'clipboard-write'] });
  const page = await ctx.newPage();
  await page.goto(base + '/login.html');
  await page.fill('#u', 'admin'); await page.fill('#p', 'pw'); await page.click('#b');
  await page.waitForURL(base + '/');
  await page.goto(base + '/?jpeg');
  await page.click('button[data-k="desktop"]');
  await page.waitForFunction(() => jpegFrames >= 2, null, { timeout: 20000 });
  const cv = page.locator('#cv');
  // 多显示器：收到两块显示器的列表，切到第 2 块（xterm 所在），画面换成该显示器
  try {
    await page.waitForFunction(() => displays.list.length === 2 && !document.getElementById('dispSel').hidden, null, { timeout: 8000 });
    await page.selectOption('#dispSel', '1');
    await page.waitForTimeout(1500);
    const n0 = await page.evaluate(() => jpegFrames);
    await page.waitForFunction(n => jpegFrames > n + 1, n0, { timeout: 8000 });
    // 第 2 块显示器上是白底 xterm，第 1 块是黑色根窗口：取画面中心像素判断
    const px = await page.evaluate(() => Array.from(ctx.getImageData(cv.width / 2, cv.height / 2, 1, 1).data));
    check('多显示器切换', px[0] > 200 && px[1] > 200 && px[2] > 200 && (await page.evaluate(() => cv.width)) === 1280, JSON.stringify(px));
  } catch (e) { check('多显示器切换', false, String(e).split('\n')[0]); }
  await cv.click({ position: { x: 300, y: 200 } });   // 点一下（指针移到 xterm 上，键盘焦点跟随指针）
  await page.waitForTimeout(500);

  // 1) 物理键位：小写、Shift 组合（> _ "）、数字
  await typeKeys(page, `echo "Ab_9" > ${T}/k1`);
  await page.keyboard.press('Enter');
  const k1 = await waitFile(`${T}/k1`, 'Ab_9');
  if (process.env.SHOTS) await page.screenshot({ path: process.env.SHOTS + '/input-1.png' });
  check('键盘输入（含 Shift 组合）', k1.trim() === 'Ab_9', JSON.stringify(k1));

  // 2) 文字直接输入（中文）
  await page.click('#clipBtn');
  await page.fill('#clipText', `echo 中文输入 > ${T}/k2`);
  await page.click('#clipType');
  await cv.focus();
  await page.waitForTimeout(800);
  await page.keyboard.press('Enter');
  const k2 = await waitFile(`${T}/k2`, '中文输入');
  check('输入中文文字', k2.trim() === '中文输入', JSON.stringify(k2));

  // 3) 远端剪贴板 → 本机：xterm 用 OSC 52 写剪贴板
  await typeKeys(page, `printf '\\033]52;c;%s\\a' $(printf 'remote-clip-' | base64)`);
  await page.keyboard.press('Enter');
  try {
    await page.waitForFunction(() => remoteClip === 'remote-clip-', null, { timeout: 8000 });
    check('远端剪贴板同步到控制端', (await page.textContent('#clipRemote')) === 'remote-clip-');
  } catch { check('远端剪贴板同步到控制端', false, await page.evaluate(() => remoteClip)); }

  // 4) 本机剪贴板 → 远端：Ctrl+V 粘贴
  await page.click('#clipX');
  await page.evaluate(t => navigator.clipboard.writeText(t), `echo 粘贴ok > ${T}/k3`);
  await cv.focus();
  await page.keyboard.press('Control+V');
  await page.waitForTimeout(800);
  await page.keyboard.press('Enter');
  const k3 = await waitFile(`${T}/k3`, '粘贴ok');
  check('Ctrl+V 粘贴本机剪贴板到远端', k3.trim() === '粘贴ok', JSON.stringify(k3));

  // 5) 失焦松开按键：按住 Shift 时失焦，之后输入应为小写
  await page.keyboard.down('Shift');
  await page.evaluate(() => document.activeElement.blur());
  await page.keyboard.up('Shift');
  await cv.focus();
  await typeKeys(page, `echo low > ${T}/k4`);
  await page.keyboard.press('Enter');
  const k4 = await waitFile(`${T}/k4`, 'low');
  if (process.env.SHOTS) await page.screenshot({ path: process.env.SHOTS + '/input-5.png' });
  check('失焦后松开修饰键', k4.trim() === 'low', JSON.stringify(k4));

  await browser.close();
  console.log(results.join('\n'));
  process.exit(results.some(r => r.startsWith('FAIL')) ? 1 : 0);
})().catch(e => { console.log(results.join('\n')); console.error(e); process.exit(1); });

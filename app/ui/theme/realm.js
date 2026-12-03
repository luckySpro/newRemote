/* rdesk 色境切换：按设置给 <html> 写 data-realm（八套色境见 realms.css）。
 * 设置 = { mode: 'follow' | 'fixed', fixed, light, dark }：固定一套，或跟随系统（浅色、深色各选一套）。
 * 设置的唯一来源是本机 rdesk-agent（desktop.json）：本机页直接读写；App 在侧边栏与管理后台加载完成后
 * 调用 rdeskTheme.set(...) 同步过去。各页面另把上次的设置存在自己的 localStorage，下次打开首屏不闪。
 * 放在 <head> 里同步执行。带 data-only-app 属性时只在 rdesk 桌面 App 内生效（管理后台浏览器版保持原样）。
 * 本文件同时存在于 server/web/theme/ 与 app/ui/theme/，内容必须一致（agent 测试会检查）。 */
(() => {
  const REALMS = [
    { key: 'xuanzhi', name: '宣纸', dark: false, desc: '汉白玉底 · 苍筤' },
    { key: 'tianqing', name: '天青', dark: false, desc: '汝窑冷釉 · 铁足暖点' },
    { key: 'qiuxiang', name: '秋香', dark: false, desc: '古籍纸色 · 朱印' },
    { key: 'zhuyue', name: '竹月', dark: false, desc: '竹林月色 · 藕丝' },
    { key: 'ouhe', name: '藕荷', dark: false, desc: '杏粉绛紫 · 青矾' },
    { key: 'daiye', name: '黛夜', dark: true, desc: '夜读青灯 · 缃绮' },
    { key: 'mozhu', name: '墨竹', dark: true, desc: '夜竹 · 樱粉' },
    { key: 'jiangye', name: '绛夜', dark: true, desc: '深绛如酒 · 天水碧' },
  ];
  const DEFAULT = { mode: 'follow', fixed: 'tianqing', light: 'tianqing', dark: 'daiye' };
  const KEY = 'rdesk.realm';
  const find = (k, dark) => REALMS.find(r => r.key === k && (dark === undefined || r.dark === dark));
  const listeners = [];
  const script = document.currentScript;
  const off = script && script.hasAttribute('data-only-app') && !/ rdesk-app$/.test(navigator.userAgent);
  const media = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;

  function norm(c) {
    c = c || {};
    return {
      mode: c.mode === 'fixed' ? 'fixed' : 'follow',
      fixed: find(c.fixed) ? c.fixed : DEFAULT.fixed,
      light: find(c.light, false) ? c.light : DEFAULT.light,
      dark: find(c.dark, true) ? c.dark : DEFAULT.dark,
    };
  }
  let cfg = DEFAULT;
  try { cfg = norm(JSON.parse(localStorage.getItem(KEY) || 'null') || DEFAULT); } catch {}
  const current = () => cfg.mode === 'fixed' ? cfg.fixed : (media && media.matches ? cfg.dark : cfg.light);
  function apply() {
    if (off) return;
    const r = find(current()) || find(DEFAULT.light);
    document.documentElement.dataset.realm = r.key;
    document.documentElement.dataset.theme = r.dark ? 'dark' : 'light';
    listeners.forEach(fn => { try { fn(get()); } catch {} });
  }
  function get() { return { ...cfg, current: current() }; }
  function set(c) {
    cfg = norm({ ...cfg, ...c });
    try { localStorage.setItem(KEY, JSON.stringify(cfg)); } catch {}
    apply();
  }
  if (media && media.addEventListener) media.addEventListener('change', () => { if (cfg.mode === 'follow') apply(); });
  apply();
  window.rdeskTheme = { REALMS, DEFAULT, get, set, norm, find, onChange: fn => listeners.push(fn), enabled: !off };
})();

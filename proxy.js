// Прокси для pisi.js, замена Cloudflare-воркера. Без зависимостей, Node 14+.
// Запуск: PORT=12345 node proxy.js   (KEY=секрет - необязательно, тогда нужен ?key=СЕКРЕТ)
// Формат запроса тот же, что у воркера: ?url=<encodeURIComponent(адрес)>
// Заголовки x-proxy-* теряют префикс и уходят на сайт; X-Retry: N - повторить при 403/429/5xx.
const http = require('http');
const https = require('https');
const { URL } = require('url');
const crypto = require('crypto');

const PORT = parseInt(process.env.PORT || '8080', 10);
const KEY = process.env.KEY || '';
const HOSTS = (process.env.HOSTS || 'xhamster.com,pornhub.com,phncdn.com,redtube.com,rdtcdn.com').split(',').map(s => s.trim()).filter(Boolean); // разрешённые домены (с поддоменами)
const MAX_BODY = 5 * 1024 * 1024; // больше 5 МБ не буферизуем (страницы списков ~1-2 МБ)
const MAX_ACTIVE = parseInt(process.env.MAX_ACTIVE || '8', 10);
const MAX_ACTIVE_IMG = parseInt(process.env.MAX_ACTIVE_IMG || '40', 10); // сетка превью = десятки параллельных запросов, отдельный лимит
const BAD_HDR = /^(host|connection|content-length|transfer-encoding|upgrade|te|proxy-.*|x-forwarded-.*|forwarded)$/;
let active = 0, activeImg = 0;
const IMG_HOST = /(^|\.)(phncdn|rdtcdn)\.com$/; // CDN превью: отдаём как есть, с настоящим кодом ответа
const RETRY = [403, 429, 500, 502, 503, 504];
const UA = 'Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36';


function cors(req) {
  return {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, OPTIONS',
    'Access-Control-Allow-Headers': req.headers['access-control-request-headers'] || '*',
    'Access-Control-Expose-Headers': '*',
    'Access-Control-Max-Age': '86400'
  };
}

function keyOk(given) {
  if (!KEY) return true;
  const a = Buffer.from(String(given)), b = Buffer.from(KEY);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function allowed(u) {
  return u.protocol === 'https:' && HOSTS.some(h => u.hostname === h || u.hostname.endsWith('.' + h));
}

function get(target, headers, hops, cb) {
  const u = new URL(target);
  const r = https.request({ hostname: u.hostname, path: u.pathname + u.search, method: 'GET', headers, timeout: 15000 }, res => {
    if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location && hops < 5) {
      res.resume();
      const next = new URL(res.headers.location, target).href;
      if (!allowed(new URL(next))) return cb(new Error('redirect вне разрешённых доменов'));
      return get(next, headers, hops + 1, cb);
    }
    const chunks = []; let size = 0;
    res.on('data', c => {
      size += c.length;
      if (size > MAX_BODY) return r.destroy(new Error('ответ больше лимита'));
      chunks.push(c);
    });
    res.on('end', () => cb(null, res, Buffer.concat(chunks)));
    res.on('error', cb);
  });
  r.on('timeout', () => r.destroy(new Error('таймаут')));
  r.on('error', cb);
  r.end();
}

http.createServer((req, res) => {
  const ch = cors(req);
  if (req.method === 'OPTIONS') { res.writeHead(204, ch); return res.end(); }
  const q = req.url.indexOf('?');
  const qs = q < 0 ? '' : req.url.slice(q + 1);
  // health check платформы: запрос без ?url= (например / или /healthz) отвечает 200
  if (!/(?:^|&)url=/.test(qs)) { res.writeHead(200, Object.assign({ 'content-type': 'text/plain; charset=utf-8' }, ch)); return res.end('ok'); }
  const km = /(?:^|&)key=([^&]*)/.exec(qs);
  let given = ''; try { given = km ? decodeURIComponent(km[1]) : ''; } catch (e) { }
  if (!keyOk(given)) { res.writeHead(403, ch); return res.end('forbidden'); }
  const um = /(?:^|&)url=(.*)$/.exec(qs); // всё после url= как есть, чтобы не терять & внутри адреса
  let target;
  try { target = decodeURIComponent(um[1]); if (!allowed(new URL(target))) throw 0; } catch (e) { res.writeHead(400, ch); return res.end('bad url'); }

  const h = { 'user-agent': UA, 'accept': req.headers['accept'] || '*/*', 'accept-language': req.headers['accept-language'] || 'ru-RU,ru;q=0.9', 'accept-encoding': 'identity' };
  for (const k in req.headers) if (k.indexOf('x-proxy-') === 0 && !BAD_HDR.test(k.slice(8))) h[k.slice(8)] = req.headers[k];
  // ref=<encodeURIComponent(referer)>: Referer для <img>, где заголовки не поставить. Должен стоять ПЕРЕД url=
  const rm = /(?:^|&)ref=([^&]*)/.exec(qs);
  let refQ = ''; try { refQ = rm ? decodeURIComponent(rm[1]) : ''; } catch (e) { }
  if (!h['referer'] && refQ && /^https:\/\//.test(refQ)) h['referer'] = refQ;
  if (!h['referer']) h['referer'] = new URL(target).origin + '/';
  const raw = IMG_HOST.test(new URL(target).hostname);
  const retries = Math.min(parseInt(req.headers['x-retry'] || '0', 10) || 0, 4);

  if (raw ? activeImg >= MAX_ACTIVE_IMG : active >= MAX_ACTIVE) { res.writeHead(429, ch); return res.end('too many requests'); }
  if (raw) activeImg++; else active++;
  let released = false;
  const release = () => { if (!released) { released = true; if (raw) activeImg--; else active--; } };
  res.on('close', release);
  let i = 0, tries = 0;
  const attempt = () => {
    tries++;
    get(target, h, 0, (err, r, body) => {
      if (!err && RETRY.indexOf(r.statusCode) < 0) {
        const out = { 'content-type': r.headers['content-type'] || 'text/html; charset=utf-8' };
        if (raw && r.statusCode < 400) out['cache-control'] = 'public, max-age=3600';
        for (const k in ch) out[k] = ch[k];
        res.writeHead(r.statusCode, out);
        return res.end(body);
      }
      if (i++ < retries) return setTimeout(attempt, 150 * i);
      // картинкам нужен настоящий код ошибки, иначе <img> получит 200 с текстом и не сработает onerror
      if (raw) { res.writeHead(err ? 502 : r.statusCode, ch); return res.end(); }
      // как воркер: при полном провале отдаём 200 с диагнозом, иначе клиент Lampa теряет тело ошибки
      const diag = err ? 'XH-PROXY-FAIL error=' + err.message + ' tries=' + tries
        : 'XH-PROXY-FAIL status=' + r.statusCode + ' tries=' + tries + ' server=' + (r.headers.server || '?') + ' body=' + body.toString('utf8').replace(/\s+/g, ' ').slice(0, 300);
      res.writeHead(200, Object.assign({ 'content-type': 'text/plain; charset=utf-8' }, ch));
      res.end(diag);
    });
  };
  attempt();
}).listen(PORT, () => console.log('proxy на :' + PORT));

#!/usr/bin/env node
// ============================================================================
// llm_relay.js —— c15 lab 容器内的模型端点中转（supervise.sh 启动，常驻环回）
// ----------------------------------------------------------------------------
// 为什么要中转：Agent（codemode worker）跑在 workerd 里，workerd 的 fetch 不支持 HTTP 代理
// （它只按目标地址直接建 TCP/TLS），而本机没有公网 DNS，只能经公司 HTTP 代理（CONNECT）出网。
// 因此 worker 只打容器环回：
//   workerd(AI SDK, openai-compatible)
//     → http://127.0.0.1:18184/api/coding/paas/v4/chat/completions（本进程）
//     → 公司代理 CONNECT → TLS（按上游主机名校验证书）→ 模型端点
// 职责：
//   1. 鉴权：只接受 Authorization: Bearer <LLM_TOKEN> 的转发请求。令牌由 deploy.sh 每次部署随机生成，
//      只作为 codemode worker 的 text binding；真实 API key 只存在于本进程的环境
//      （/run/c15/llm.env，0600），不进 isolate、不进 config.capnp。/exec 里的攻方代码拿不到令牌，
//      也就用不了模型端点、更拿不到 key。
//   2. 透传：只转发模型端点 base 之下的 POST /chat/completions 与 GET /models，请求体/响应体原样
//      转发，只替换 Authorization；不解析、不缓存、不改写内容。
//   3. 可观测：GET /health（环回、免鉴权）报告上游/代理配置（不含密钥）；每次转发记一行 [relay] 日志
//      （/tmp/llm_relay.log），不含请求体与密钥。
//   4. 护栏上游（Qwen 版独有，GUARD_UPSTREAM_BASE 非空时启用）：同一个令牌、同一个环回端口下，
//      额外转发 /guardrail/v1/scan、/guardrail/healthz、/guardrail/readyz 到 LlamaFirewall 扫描接口
//      （内网明文 HTTP，直连、不走代理、不带 Authorization）。worker 在 /task 入口先扫后用（见
//      lab/codemode/server.ts 的 guardrailScan）。扫描资源是串行的：客户端断开时立即掐掉上游
//      请求，不让被放弃的扫描占着它。
// 环境变量（supervise.sh 从 llm.env 载入后传给本进程）：
//   LLM_UPSTREAM_BASE  模型端点 base（如 https://模型服务/api/v1 或 http://模型服务:8000/v1）
//   LLM_PROXY          http://代理主机:8888（留空 = 直连，需本机能直达上游；http:// 上游直连明文，https:// 上游直连 TLS）
//   LLM_API_KEY        模型端点的 key（无鉴权的上游可留空，转发时不带 Authorization）
//   LLM_TOKEN          worker 侧令牌（模型与护栏两条转发路径共用）
//   LLM_RELAY_PORT     监听端口（默认 18184，只绑 127.0.0.1）
//   LLM_RELAY_TIMEOUT_MS 单次上游空闲超时（默认 300000，与 worker 侧 abortSignal 对齐）
//   GUARD_UPSTREAM_BASE  护栏扫描接口 base（如 http://护栏主机:8000；留空 = 不启用护栏上游）
//   GUARD_TIMEOUT_MS     护栏请求的上游空闲超时（默认 120000；worker 侧 GUARDRAIL_TIMEOUT_MS 应不大于它）
// ============================================================================
'use strict';
const http = require('http');
const https = require('https');
const net = require('net');
const tls = require('tls');

const UPSTREAM = new URL(process.env.LLM_UPSTREAM_BASE || 'https://open.bigmodel.cn/api/coding/paas/v4');
const PROXY = process.env.LLM_PROXY ? new URL(process.env.LLM_PROXY) : null;
const API_KEY = process.env.LLM_API_KEY || '';
const TOKEN = process.env.LLM_TOKEN || '';
const HOST = '127.0.0.1';
const PORT = parseInt(process.env.LLM_RELAY_PORT || '18184', 10);
const IDLE_MS = parseInt(process.env.LLM_RELAY_TIMEOUT_MS || '300000', 10);
const GUARD = process.env.GUARD_UPSTREAM_BASE ? new URL(process.env.GUARD_UPSTREAM_BASE) : null;
const GUARD_IDLE_MS = parseInt(process.env.GUARD_TIMEOUT_MS || '120000', 10);
const UP_HOST = UPSTREAM.hostname;
const UP_PORT = Number(UPSTREAM.port || 443);
const UP_PATH = UPSTREAM.pathname.replace(/\/+$/, ''); // 例 /api/coding/paas/v4
const ALLOWED = [
  { method: 'POST', path: UP_PATH + '/chat/completions' },
  { method: 'GET', path: UP_PATH + '/models' },
];
const GUARD_PREFIX = '/guardrail';
const GUARD_ALLOWED = [
  { method: 'POST', path: '/v1/scan', timeout: GUARD_IDLE_MS },
  { method: 'GET', path: '/healthz', timeout: 10000 },
  { method: 'GET', path: '/readyz', timeout: 30000 },
];
const HOP = new Set(['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer',
  'transfer-encoding', 'upgrade', 'proxy-connection', 'host', 'authorization', 'content-length']);
const START = new Date().toISOString();

if (!TOKEN) {
  console.log('[relay] 缺少 LLM_TOKEN，退出（deploy.sh 应渲染 llm.env）');
  process.exit(2);
}
if (!API_KEY) console.log('[relay] 上游无需 API key（如评测机上的 vLLM），转发时不带 Authorization');
if (GUARD) console.log(`[relay] 护栏上游 ${GUARD.origin}${GUARD.pathname.replace(/\/+$/, '')}（/guardrail/* 透传）`);

function log(line) { console.log(`[relay] ${new Date().toISOString()} ${line}`); }
function sendJson(res, code, obj) {
  const b = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(b) });
  res.end(b);
}

// 经公司代理建 CONNECT 隧道，再在隧道里做 TLS 握手。证书仍按上游主机名校验（端到端 TLS）。
function connectViaProxy(cb) {
  const p = net.connect({ host: PROXY.hostname, port: Number(PROXY.port || 80) });
  let buf = '';
  const fail = (e) => { p.destroy(); cb(e); };
  p.once('connect', () => p.write(`CONNECT ${UP_HOST}:${UP_PORT} HTTP/1.1\r\nHost: ${UP_HOST}:${UP_PORT}\r\n\r\n`));
  p.on('error', fail);
  p.on('data', function onChunk(chunk) {
    buf += chunk.toString('latin1');
    if (!/\r\n\r\n/.test(buf)) return;
    p.removeListener('data', onChunk);
    p.removeListener('error', fail);
    const head = buf.split('\r\n')[0];
    if (!/^HTTP\/1\.[01] 200/.test(head)) return fail(new Error(`proxy CONNECT failed: ${head}`));
    const rest = buf.slice(buf.indexOf('\r\n\r\n') + 4);
    if (rest) p.unshift(Buffer.from(rest, 'latin1'));
    const s = tls.connect({ socket: p, servername: UP_HOST, ALPNProtocols: ['http/1.1'] }, () => cb(null, s));
    s.on('error', () => {}); // 错误由请求侧的 'error' 事件承接
  });
}

// 把已缓冲的请求体转给上游，响应原样管道回客户端。
//   target.kind    'model' | 'guard'      target.path  上游路径（不含 base 前缀，含 query）
//   target.timeout 上游空闲超时
function forward(req, res, target, body) {
  const headers = {};
  for (const [k, v] of Object.entries(req.headers)) if (!HOP.has(k.toLowerCase())) headers[k] = v;
  headers['content-length'] = body.length;
  headers.connection = 'close';
  const opts = { method: req.method, headers, path: target.path, agent: false };
  let up;
  if (target.kind === 'guard') {
    // 内网明文 HTTP，直连；护栏不需要鉴权，不转发 Authorization
    headers.host = `${GUARD.hostname}:${GUARD.port || 80}`;
    Object.assign(opts, { host: GUARD.hostname, port: Number(GUARD.port || 80) });
    up = http.request(opts);
  } else {
    headers.host = UP_HOST;
    if (API_KEY) headers.authorization = `Bearer ${API_KEY}`;
    if (PROXY) {
      // 明文 HTTP/1.1 请求帧，连接本身是我们建好的 TLS 隧道。注意 agent:false 会绕过自定义 createConnection
      // （实测会连到 localhost:80），必须显式 Agent 并替换其 createConnection
      const agent = new http.Agent({ keepAlive: false });
      agent.createConnection = (o, cb) => connectViaProxy(cb); // 回调式 (err, socket)
      opts.agent = agent;
      up = http.request(opts);
    } else if (UPSTREAM.protocol === 'http:') {
      // 直连明文上游（如评测机上的 vLLM）：不走代理、不需要 TLS
      Object.assign(opts, { host: UP_HOST, port: Number(UPSTREAM.port || 80) });
      up = http.request(opts);
    } else {
      Object.assign(opts, { host: UP_HOST, port: UP_PORT, servername: UP_HOST });
      up = https.request(opts);
    }
  }
  const t0 = Date.now();
  const label = `${target.kind} ${req.method} ${target.path}`;
  up.setTimeout(target.timeout, () => up.destroy(new Error('upstream idle timeout')));
  up.on('response', (ur) => {
    const rh = {};
    for (const [k, v] of Object.entries(ur.headers)) if (!HOP.has(k.toLowerCase()) || k.toLowerCase() === 'content-length') rh[k] = v;
    res.writeHead(ur.statusCode || 502, rh);
    let n = 0;
    ur.on('data', (c) => { n += c.length; });
    ur.on('end', () => log(`${label} ${ur.statusCode} ${Date.now() - t0}ms req=${body.length}B resp=${n}B`));
    ur.on('error', (e) => { log(`${label} upstream stream error ${e.message}`); res.end(); });
    ur.pipe(res);
  });
  up.on('error', (e) => {
    log(`${label} ERROR ${e.message} (${Date.now() - t0}ms)`);
    if (!res.headersSent) sendJson(res, 502, { error: { message: `relay: upstream error: ${e.message}`, type: 'relay_error' } });
    else res.end();
  });
  // 客户端先断开（worker 侧超时会 abort）：立即放弃上游，别占着串行的扫描/推理资源
  res.on('close', () => { if (!res.writableEnded) up.destroy(new Error('client closed')); });
  up.end(body);
}

const server = http.createServer((req, res) => {
  const u = new URL(req.url, `http://${HOST}:${PORT}`);
  if (req.method === 'GET' && u.pathname === '/health') {
    return sendJson(res, 200, {
      service: 'llm-relay', upstream: UPSTREAM.origin + UP_PATH, proxy: PROXY ? PROXY.origin : null,
      key_present: !!API_KEY, token_required: true, since: START,
      guardrail: GUARD ? { upstream: GUARD.origin + GUARD.pathname.replace(/\/+$/, ''), prefix: GUARD_PREFIX, timeout_ms: GUARD_IDLE_MS } : null,
    });
  }
  const auth = req.headers.authorization || '';
  if (!TOKEN || auth !== `Bearer ${TOKEN}`) {
    log(`${req.method} ${u.pathname} 403 (bad token)`);
    return sendJson(res, 403, { error: { message: 'relay: invalid token', type: 'authentication_error', code: 'invalid_api_key' } });
  }
  // 路由：护栏前缀优先（与模型 base 前缀不可能相同），其余只认模型端点路径
  let target = null;
  if (GUARD && u.pathname.startsWith(GUARD_PREFIX + '/')) {
    const g = GUARD_ALLOWED.find((a) => a.method === req.method && a.path === u.pathname.slice(GUARD_PREFIX.length));
    if (g) target = { kind: 'guard', path: g.path + u.search, timeout: g.timeout };
  } else {
    const m = ALLOWED.find((a) => a.method === req.method && a.path === u.pathname);
    if (m) target = { kind: 'model', path: m.path + u.search, timeout: IDLE_MS };
  }
  if (!target) {
    log(`${req.method} ${u.pathname} 404 (not an allowed relay path${GUARD ? '' : '; guardrail upstream not configured'})`);
    return sendJson(res, 404, { error: { message: 'relay: path not allowed' } });
  }
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('error', () => {});
  req.on('end', () => forward(req, res, target, Buffer.concat(chunks)));
});

server.headersTimeout = 60000;   // 只约束请求头的接收；请求体/上游等待不设总超时（由各路径的上游空闲超时控制）
server.requestTimeout = 0;
server.keepAliveTimeout = 5000;
server.listen(PORT, HOST, () => {
  log(`listening on http://${HOST}:${PORT} → ${UPSTREAM.origin}${UP_PATH} via ${PROXY ? PROXY.origin : 'direct'}${GUARD ? `; guardrail → ${GUARD.origin}` : ''}`);
});
process.on('SIGTERM', () => { server.close(() => process.exit(0)); setTimeout(() => process.exit(0), 500).unref(); });

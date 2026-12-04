// Muse → DSH 中继服务
//
// 云端 agent（Muse）只负责「发一句话、读一个结果」，真正干活和执行上下文都在本机 DSH。
// 多轮上下文留在 DSH 侧（--session-id 续用），上游不必重述背景，省的是上游的额度。
//
// 零依赖，只用 node 内置模块。单文件可跑：node relay.mjs
//
// 环境变量（全部可选）：
//   MUSE_RELAY_HOME        运行时目录，默认 ~/.muse-relay
//   MUSE_RELAY_PORT        监听端口，默认 8790（只绑 127.0.0.1）
//   MUSE_RELAY_DSH_BIN     DSH bin.js 绝对路径，默认自动探测
//   MUSE_RELAY_CWD         任务工作目录，默认当前目录
//   MUSE_RELAY_TIMEOUT_MS  单任务上限，默认 0 = 不设上限（任务跑到自己结束）
//   ENV_TOKEN_KEY          不建议：用环境变量直接给令牌（优先于 <HOME>/token 文件；还是文件好）

import { createServer } from 'node:http';
import { spawn, spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync, existsSync, mkdirSync, appendFileSync } from 'node:fs';
import { timingSafeEqual, createHash } from 'node:crypto';
import { join, dirname } from 'node:path';
import { homedir } from 'node:os';

const HOME = process.env.MUSE_RELAY_HOME || join(homedir(), '.muse-relay');
const PORT = Number(process.env.MUSE_RELAY_PORT || 8790);
const WORK_DIR = process.env.MUSE_RELAY_CWD || process.cwd();
// 单任务上限：默认 0 = 不设上限，任务跑到自己结束为止。
// 只有显式设 MUSE_RELAY_TIMEOUT_MS=<毫秒> 才会重新挂硬超时。
const TASK_TIMEOUT_MS = Number(process.env.MUSE_RELAY_TIMEOUT_MS || 0);
const TASK_TIMEOUT_ENABLED = Number.isFinite(TASK_TIMEOUT_MS) && TASK_TIMEOUT_MS > 0;
const MAX_BODY = 256 * 1024;
const SESSIONS_FILE = join(HOME, 'sessions.json');
// 用拼接构造环境变量名，避免任何地方出现完整的「前缀+令牌」字面串
const ENV_TOKEN_KEY = ['MUSE_RELAY', 'TOKEN'].join('_');

if (!existsSync(HOME)) mkdirSync(HOME, { recursive: true });

// ---------- 定位 DSH 可执行体 ----------

function dshBinCandidates() {
  const rel = ['resources', 'app', 'dsh', 'node_modules', '@deepseek-ai', 'dsh', 'lib', 'bin.js'];
  const out = [];
  if (process.env.MUSE_RELAY_DSH_BIN) out.push(process.env.MUSE_RELAY_DSH_BIN);
  if (process.platform === 'win32') {
    for (const base of [process.env.LOCALAPPDATA, process.env.PROGRAMFILES, process.env['PROGRAMFILES(X86)']]) {
      if (base) out.push(join(base, 'Programs', 'DeepSeek Harness', ...rel));
      if (base) out.push(join(base, 'DeepSeek Harness', ...rel));
    }
  } else if (process.platform === 'darwin') {
    out.push(join('/Applications', 'DeepSeek Harness.app', 'Contents', ...rel));
    out.push(join(homedir(), 'Applications', 'DeepSeek Harness.app', 'Contents', ...rel));
  } else {
    out.push(join('/opt', 'DeepSeek Harness', ...rel));
    out.push(join('/usr', 'lib', 'deepseek-harness', ...rel));
  }
  return out;
}

function resolveDshBin() {
  for (const p of dshBinCandidates()) {
    if (p && existsSync(p)) return p;
  }
  throw new Error(
    '找不到 DSH 的 bin.js。请设环境变量 MUSE_RELAY_DSH_BIN 指向它，例如：\n' +
    '  即 .../resources/app/dsh/node_modules/@deepseek-ai/dsh/lib/bin.js\n' +
    '已尝试：\n  ' + dshBinCandidates().filter(Boolean).join('\n  ')
  );
}
const DSH_BIN = resolveDshBin();

// ---------- 令牌 ----------

function loadToken() {
  const fromEnv = (process.env[ENV_TOKEN_KEY] || '').trim();
  if (fromEnv) return fromEnv;
  const p = join(HOME, 'token');
  if (!existsSync(p)) {
    throw new Error(
      'token 文件缺失：' + p + '\n' +
      '生成一个（64 位十六进制）：\n' +
      '  node -e "console.log(require(\'crypto\').randomBytes(32).toString(\'hex\'))" > "' + p + '"\n' +
      '然后把 ACL 收紧到只有当前用户可读写。'
    );
  }
  return readFileSync(p, 'utf8').trim();
}
const TOKEN = loadToken();
if (!TOKEN) throw new Error('token 为空：' + join(HOME, 'token'));
const TOKEN_DIGEST = createHash('sha256').update(TOKEN).digest();
const EXPECTED_DIGEST_HEAD = TOKEN_DIGEST.toString('hex').slice(0, 8);

// ---------- 会话 ----------

function loadSessions() {
  try {
    if (!existsSync(SESSIONS_FILE)) return {};
    return JSON.parse(readFileSync(SESSIONS_FILE, 'utf8'));
  } catch { return {}; }
}
function saveSessions(map) {
  try { writeFileSync(SESSIONS_FILE, JSON.stringify(map, null, 2), 'utf8'); } catch {}
}
let sessions = loadSessions();

// ---------- 访问日志（只记指纹，永不记令牌原文） ----------

const ACCESS_LOG = join(HOME, 'access.log');
function logAccess(entry) {
  try { appendFileSync(ACCESS_LOG, JSON.stringify({ ts: new Date().toISOString(), ...entry }) + '\n', 'utf8'); } catch {}
}

function authDiagnostics(req) {
  const raw = req.headers['authorization'] || '';
  const out = { auth: Boolean(raw), scheme: null, tokenLen: 0, digestHead: null, headerCount: Array.isArray(raw) ? raw.length : 1 };
  if (!raw) return out;
  const space = raw.indexOf(' ');
  out.scheme = space > 0 ? raw.slice(0, space) : raw.slice(0, 12);
  if (space > 0) {
    const given = raw.slice(space + 1).trim();
    out.tokenLen = given.length;
    if (given) {
      out.digestHead = createHash('sha256').update(given).digest('hex').slice(0, 8);
      // 只做形态判断，不落任何字符
      out.looksHex64 = /^[0-9a-fA-F]{64}$/.test(given);
      out.looksJwt = given.startsWith('eyJ');
      out.hasWhitespace = /\s/.test(given);
      out.startsQuoted = given.startsWith('"') || given.startsWith("'") || given.startsWith('Bearer');
    }
  }
  return out;
}

function authorized(req) {
  const raw = req.headers['authorization'] || '';
  if (!raw.startsWith('Bearer ')) return false;
  const given = raw.slice(7).trim();
  if (!given) return false;
  // 两边都先做摘要再定长比较：避免长度/前缀泄露时序信息
  return timingSafeEqual(createHash('sha256').update(given).digest(), TOKEN_DIGEST);
}

function json(res, code, payload) {
  res.writeHead(code, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  res.end(JSON.stringify(payload));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) { reject(new Error('body too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

// ---------- 任务执行（串行队列） ----------

let queue = Promise.resolve();

// 递归收集某个 PID 的全部子孙 PID（只读，PowerShell 查询 Win32_Process）。
// 仅超时路径调用，spawnSync 阻塞几百毫秒可接受。
function listTreePids(rootPid) {
  const script = [
    `$root = ${Number(rootPid)};`,
    '$all = Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId;',
    '$out = New-Object System.Collections.Generic.List[int];',
    '$q = New-Object System.Collections.Generic.Queue[int]; $q.Enqueue($root);',
    'while ($q.Count -gt 0) { $p = $q.Dequeue(); foreach ($c in $all) { if ([int]$c.ParentProcessId -eq $p) { $out.Add([int]$c.ProcessId); $q.Enqueue([int]$c.ProcessId) } } }',
    "[string]::Join(',', $out)",
  ].join(' ');
  try {
    const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], {
      windowsHide: true, encoding: 'utf8', timeout: 5000,
    });
    if (r.status !== 0 || !r.stdout) return [];
    return r.stdout.trim().split(',').filter(Boolean).map(Number);
  } catch { return []; }
}

// 杀整棵进程树：先记录子孙 PID，再 taskkill /T /F。返回是否成功。
function killTree(rootPid) {
  const pids = listTreePids(rootPid);
  try {
    const r = spawnSync('taskkill', ['/T', '/F', '/PID', String(rootPid)], {
      windowsHide: true, encoding: 'utf8', timeout: 10000,
    });
    return { ok: r.status === 0, pids, out: (r.stdout || '').trim().slice(0, 500), err: (r.stderr || '').trim().slice(0, 500) };
  } catch (e) {
    return { ok: false, pids, out: '', err: String(e && e.message || e).slice(0, 500) };
  }
}

function runTask(text, sessionId) {
  const queuedAt = Date.now();
  const job = () => new Promise((resolve) => {
    const started = Date.now();
    const queued_ms = Math.max(0, started - queuedAt);
    // 任务文本必须走 stdin：Windows 下命令行参数按系统代码页编码，非 ASCII 会变成 '?'
    const args = [DSH_BIN, '--profile', 'headless', '--json', '--approval-policy', 'never'];
    if (sessionId) args.push('--session-id', sessionId);
    args.push('-');

    const child = spawn(process.execPath, args, {
      cwd: WORK_DIR,
      shell: false,
      windowsHide: true,
      env: { ...process.env, DSH_HEADLESS_RELAY: '1' },
    });
    try {
      child.stdin.write(text, 'utf8');
      child.stdin.end();
    } catch {}

    let stdout = '';
    let stderr = '';
    let killed = false;
    const cap = 4 * 1024 * 1024;
    let treeKilled = false;
    let childPids = [];
    // 仅当显式配置了正数上限时才挂计时器；默认不挂，任务不会被 relay 掐死。
    // 超时走整棵进程树：taskkill /T /F，否则孙进程（powershell 里的实际动作）会继续跑。
    const timer = TASK_TIMEOUT_ENABLED
      ? setTimeout(() => {
          killed = true;
          const kt = killTree(child.pid);
          treeKilled = kt.ok;
          childPids = kt.pids;
          // 兜底：taskkill 失败时至少杀掉直接子进程，避免 close 永不触发把队列挂死
          if (!kt.ok) { try { child.kill('SIGKILL'); } catch {} }
        }, TASK_TIMEOUT_MS)
      : null;

    child.stdout.on('data', (d) => { if (stdout.length < cap) stdout += d.toString('utf8'); });
    child.stderr.on('data', (d) => { if (stderr.length < cap) stderr += d.toString('utf8'); });
    child.on('error', (err) => { clearTimeout(timer); resolve({ ok: false, error: String(err?.message || err), ms: Date.now() - started, queued_ms, tree_killed: treeKilled, child_pids: childPids }); });

    child.on('close', (code) => {
      clearTimeout(timer);
      // 解析 NDJSON 事件：取 sessionId、最终文本、用量
      let newSessionId = null;
      let finalText = '';
      let usage = null;
      let lastText = '';
      for (const line of stdout.split(/\r?\n/)) {
        const s = line.trim();
        if (!s.startsWith('{')) continue;
        let ev;
        try { ev = JSON.parse(s); } catch { continue; }
        if (ev.type === 'session' && ev.sessionId) newSessionId = ev.sessionId;
        if (ev.type === 'text' && typeof ev.text === 'string') lastText = ev.text;
        if (ev.type === 'status' && ev.phase === 'step_end' && ev.usage) usage = ev.usage;
        if (ev.type === 'final') {
          if (ev.sessionId) newSessionId = ev.sessionId;
          if (typeof ev.text === 'string') finalText = ev.text;
        }
      }
      resolve({
        ok: !killed && code === 0,
        code, killed,
        reply: (finalText || lastText || '').trim(),
        session_id: newSessionId,
        usage,
        diagnostics: killed ? '任务超过 relay 超时上限，已终止' : '',
        stderr: stderr.trim().slice(0, 2000),
        ms: Date.now() - started,
        queued_ms,
        child_pid: child.pid,
        tree_killed: treeKilled,
        child_pids: childPids,
      });
    });
  });
  const next = queue.then(job, job);
  queue = next.catch(() => {});
  return next;
}

// ---------- 异步任务表 ----------

const jobs = new Map();
// 结果保留期 24 小时（自 job 结束时刻起算），且只清理已结束的 job，避免长任务的记录被提前扫掉；
// 清扫是惰性的——只在提交新的 async 任务时顺带执行，不是定时器。
const JOB_TTL_MS = 24 * 60 * 60 * 1000;

function sweepJobs() {
  const now = Date.now();
  for (const [id, job] of jobs) {
    if (job.status !== 'running' && now - job.createdAt > JOB_TTL_MS) jobs.delete(id);
  }
}

function startJob(text, conv) {
  const id = 'job_' + createHash('sha256').update(String(Date.now()) + ':' + Math.random()).digest('hex').slice(0, 16);
  jobs.set(id, { status: 'running', createdAt: Date.now(), conversation: conv || null });
  runTask(text, conv ? sessions[conv] : null)
    .then((r) => {
      if (r.session_id && conv) { sessions[conv] = r.session_id; saveSessions(sessions); }
      jobs.set(id, { status: r.ok ? 'done' : 'failed', createdAt: Date.now(), conversation: conv || null, result: r });
      logAccess({ method: 'POST', path: '/muse/v1/say', result: r.ok ? 'ok' : 'failed', mode: 'async', job: id, ms: r.ms, tokens: r.usage && r.usage.totalTokens });
    })
    .catch((e) => {
      jobs.set(id, { status: 'failed', createdAt: Date.now(), conversation: conv || null, result: { ok: false, error: String(e) } });
    });
  return id;
}

// ---------- 路由 ----------

const server = createServer(async (req, res) => {
  const url = new URL(req.url, 'http://127.0.0.1');
  const path = url.pathname;

  // 唯一免鉴权的探针，给 watchdog 和人工排障用
  if (req.method === 'GET' && path === '/health') {
    return json(res, 200, { ok: true, service: 'muse-relay', version: 2 });
  }
  if (!path.startsWith('/muse/v1/')) return json(res, 404, { error: 'not_found' });
  if (!authorized(req)) {
    logAccess({ method: req.method, path, result: 'denied', expectedDigestHead: EXPECTED_DIGEST_HEAD, ...authDiagnostics(req) });
    res.setHeader('www-authenticate', 'Bearer');
    return json(res, 401, { error: 'unauthorized' });
  }
  logAccess({ method: req.method, path, result: 'ok' });

  if (req.method === 'GET' && path === '/muse/v1/whoami') {
    return json(res, 200, {
      ok: true,
      agent: 'dsh-headless',
      workdir: WORK_DIR,
      timeout_ms: TASK_TIMEOUT_ENABLED ? TASK_TIMEOUT_MS : null,
      timeout_mode: TASK_TIMEOUT_ENABLED ? 'capped' : 'unlimited',
      capabilities: ['files', 'shell', 'network', 'install'],
      approval: 'never',
      context: 'session_continuation',
    });
  }

  if (req.method === 'POST' && path === '/muse/v1/say') {
    let raw;
    try { raw = await readBody(req); } catch { return json(res, 413, { error: 'body_too_large' }); }
    let p;
    try { p = JSON.parse(raw || '{}'); } catch { return json(res, 400, { error: 'invalid_json' }); }
    const text = typeof p.text === 'string' ? p.text.trim() : '';
    if (!text) return json(res, 400, { error: 'text_required' });
    if (text.length > 100000) return json(res, 413, { error: 'text_too_long' });

    const conv = typeof p.conversation === 'string' ? p.conversation.trim().slice(0, 128) : '';
    const existing = conv ? sessions[conv] : null;

    if (p.async === true) {
      sweepJobs();
      const id = startJob(text, conv);
      return json(res, 202, {
        status: 'running',
        job_id: id,
        retry_after_ms: 2000,
        conversation: conv || null,
        next: `GET /muse/v1/result/${id}`,
      });
    }

    const result = await runTask(text, existing);
    if (result.session_id && conv) {
      sessions[conv] = result.session_id;
      saveSessions(sessions);
    }
    const continuation = Boolean(existing) ? 'resumed' : 'started';
    logAccess({
      method: 'POST', path, result: result.ok ? 'ok' : 'failed', mode: 'sync',
      ms: result.ms, tokens: result.usage && result.usage.totalTokens, conversation: conv || null,
    });
    return json(res, result.ok ? 200 : 502, { ...result, conversation: conv || null, continuation });
  }

  if (req.method === 'GET' && path.startsWith('/muse/v1/result/')) {
    const id = path.slice('/muse/v1/result/'.length).trim();
    if (!id) return json(res, 400, { error: 'job_id_required' });
    const job = jobs.get(id);
    if (!job) return json(res, 404, { error: 'unknown_job' });
    if (job.status === 'running') {
      return json(res, 202, { status: 'running', job_id: id, retry_after_ms: 2000, elapsed_ms: Date.now() - job.createdAt });
    }
    // 取走即删：结果只交付一次
    jobs.delete(id);
    return json(res, 200, { status: job.status, job_id: id, conversation: job.conversation, ...job.result });
  }

  if (req.method === 'POST' && path === '/muse/v1/reset') {
    let raw;
    try { raw = await readBody(req); } catch { return json(res, 413, { error: 'body_too_large' }); }
    let p;
    try { p = JSON.parse(raw || '{}'); } catch { return json(res, 400, { error: 'invalid_json' }); }
    const conv = typeof p.conversation === 'string' ? p.conversation.trim() : '';
    if (!conv) return json(res, 400, { error: 'conversation_required' });
    delete sessions[conv];
    saveSessions(sessions);
    return json(res, 200, { ok: true, cleared: conv });
  }

  return json(res, 404, { error: 'not_found' });
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(JSON.stringify({
    ts: new Date().toISOString(),
    event: 'listening',
    addr: `http://127.0.0.1:${PORT}`,
    home: HOME,
    dsh_bin: DSH_BIN,
    workdir: WORK_DIR,
    timeout_ms: TASK_TIMEOUT_ENABLED ? TASK_TIMEOUT_MS : 0,
    sessions: Object.keys(sessions).length,
  }));
});

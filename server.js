'use strict';
/**
 * 音频批量转 MP3 工具 - 服务端
 * 零依赖 Node.js 实现：Web 上传 -> 队列 -> ffmpeg 转 MP3 -> 工作目录/output
 *
 * 启动：node server.js
 * 环境变量（可选）：
 *   PORT       监听端口（默认 8085，占用则自动 +1）
 *   WORK_DIR   工作目录（默认 = 项目所在目录，即 server.js 所在处；数据写入其下 uploads/output/failed）
 *   FFMPEG_PATH ffmpeg 可执行文件路径
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const os = require('os');
const { spawn, spawnSync } = require('child_process');
const crypto = require('crypto');
const qq = require(path.join(__dirname, 'decrypt-qq.js'));

// ---------- 配置 ----------
// 工作目录默认 = 项目所在目录（克隆到哪就用哪），可用 WORK_DIR 环境变量覆盖
const WORK = process.env.WORK_DIR || __dirname;
const UPLOADS = path.join(WORK, 'uploads');   // 原始上传文件
const OUTPUT = path.join(WORK, 'output');     // 转换后的 MP3
const FAILED = path.join(WORK, 'failed');     // 失败文件的错误日志
const PUBLIC = path.join(__dirname, 'public');
const FFMPEG = process.env.FFMPEG_PATH || 'C:\\Users\\a\\Downloads\\ffmpeg-8.0-essentials_build\\ffmpeg-8.0-essentials_build\\bin\\ffmpeg.exe';
const FFPROBE = FFMPEG.replace(/ffmpeg\.exe$/i, 'ffprobe.exe');
const MAX_PARALLEL = Math.max(1, parseInt(process.env.MAX_PARALLEL || '1', 10) || 1); // 并发转换数（可用环境变量调整）
const MP3_BITRATE = process.env.MP3_BITRATE || '192k'; // 输出码率
// QQ音乐登录 cookie 文件（新版 musicex 加密需要；也可放桌面 QQ音乐_登录cookie.txt）
const QQ_COOKIE_PATH = process.env.QQ_COOKIE_PATH || path.join(WORK, 'QQ音乐_登录cookie.txt');

const BASE_EXTS = ['.ogg', '.oga', '.opus', '.mp3', '.wav', '.flac', '.m4a', '.aac', '.wma', '.webm', '.aiff', '.aif', '.ape', '.wv'];
const SUPPORTED = new Set([...BASE_EXTS, ...Array.from(qq.QQ_EXTS).map(e => '.' + e)]);

[UPLOADS, OUTPUT, FAILED].forEach(d => fs.mkdirSync(d, { recursive: true }));

// 优雅退出：清理端口文件，避免下次启动误判服务仍在运行
process.on('SIGINT', () => {
  try { fs.unlinkSync(path.join(WORK, 'server.port')); } catch (e) { /* ignore */ }
  process.exit(0);
});

// ---------- 任务队列 ----------
const jobs = new Map();  // id -> job
const queue = [];
let running = 0;

// 输出文件名：仅去掉 Windows 非法字符，保留中文/空格/括号（NTFS 与播放器均支持）
function sanitizeBase(name) {
  const ext = path.extname(name || '');
  let base = path.basename(name || 'audio', ext);
  base = base.replace(/[<>:"/\\|?*\u0000-\u001f]/g, '_').replace(/\s+/g, ' ').trim();
  if (!base) base = 'audio_' + crypto.randomBytes(4).toString('hex');
  if (base.length > 120) base = base.slice(0, 120);
  return base;
}

// 重名时自动追加 (1)、(2)……
function uniqueOutPath(base, ext) {
  let p = path.join(OUTPUT, base + ext);
  let i = 1;
  while (fs.existsSync(p)) p = path.join(OUTPUT, `${base} (${i++})${ext}`);
  return p;
}

// 读取源文件元数据（ID3 标签），转 MP3 时保留 标题/歌手/专辑
// 注意：部分容器（如 OGG）把标签放在 stream 层，format 层为空，两层都要读
function probeTags(input) {
  try {
    const r = spawnSync(FFPROBE, ['-v', 'error', '-print_format', 'json', '-show_format', '-show_streams', input],
      { encoding: 'utf8', windowsHide: true, timeout: 20000 });
    if (r.status !== 0) return {};
    const j = JSON.parse(r.stdout);
    const fmt = (j.format && j.format.tags) || {};
    const st = (j.streams && j.streams[0] && j.streams[0].tags) || {};
    const out = Object.assign({}, fmt, st); // stream 层标签优先
    // ffprobe 的标签键可能是大写（TITLE/ARTIST/ALBUM），补小写别名
    for (const k of ['TITLE', 'ARTIST', 'ALBUM']) {
      if (out[k] && !out[k.toLowerCase()]) out[k.toLowerCase()] = out[k];
    }
    return out;
  } catch (e) {
    return {};
  }
}

async function run(job) {
  job.status = 'converting';
  job.startedAt = Date.now();
  job.tempFiles = [];
  const ext = path.extname(job.input).toLowerCase();

  try {
    let ffInput = job.input;
    let effExt = ext;

    // QQ音乐加密格式（mgg/mflac/qmc*）：先解密成原生音频
    if (qq.QQ_EXTS.has(ext.slice(1))) {
      const r = await qq.decryptQqMusic(job.input, { cookiePath: QQ_COOKIE_PATH });
      if (!r.ok) {
        job.status = 'failed';
        job.error = r.error;
        job.finishedAt = Date.now();
        return;
      }
      const decPath = path.join(UPLOADS, job.id + '.dec.' + r.ext);
      fs.writeFileSync(decPath, r.buffer);
      job.tempFiles.push(decPath);
      ffInput = decPath;
      effExt = '.' + r.ext;
    }

    // 已是 MP3：直接复制，不重复转码
    if (effExt === '.mp3') {
      try {
        fs.copyFileSync(ffInput, job.output);
        job.status = 'done';
      } catch (e) {
        job.status = 'failed';
        job.error = '复制文件失败: ' + (e && e.message || e);
      }
      job.finishedAt = Date.now();
      return;
    }

    const tags = probeTags(ffInput);
    const args = ['-y', '-v', 'error', '-i', ffInput, '-vn',
      '-c:a', 'libmp3lame', '-b:a', MP3_BITRATE, '-id3v2_version', '3'];
    if (tags.title) args.push('-metadata', 'title=' + tags.title);
    if (tags.artist) args.push('-metadata', 'artist=' + tags.artist);
    if (tags.album) args.push('-metadata', 'album=' + tags.album);
    args.push(job.output);

    await new Promise((resolve) => {
      const p = spawn(FFMPEG, args, { windowsHide: true });
      let err = '';
      p.stderr.on('data', d => { err += d.toString(); });
      p.on('error', e => {
        job.status = 'failed';
        job.error = '启动 ffmpeg 失败: ' + e.message;
        job.finishedAt = Date.now();
        resolve();
      });
      p.on('close', code => {
        if (code === 0 && fs.existsSync(job.output)) {
          job.status = 'done';
        } else {
          job.status = 'failed';
          job.error = (err || '未知错误（exit ' + code + '）').slice(-3000);
          try {
            const logName = job.id + '.err.log';
            fs.writeFileSync(path.join(FAILED, logName),
              '文件: ' + job.originalName + '\n输入: ' + job.input + '\n\n' + err);
            job.errorLog = logName;
          } catch (e) { /* 忽略日志写入失败 */ }
        }
        job.finishedAt = Date.now();
        resolve();
      });
    });
  } catch (e) {
    job.status = 'failed';
    job.error = (e && e.message) || String(e);
    job.finishedAt = Date.now();
  } finally {
    // 清理解密中间文件
    for (const f of job.tempFiles) {
      try { fs.unlinkSync(f); } catch (e) { /* ignore */ }
    }
    running--;
    next();
  }
}

function next() {
  while (running < MAX_PARALLEL && queue.length) {
    const job = queue.shift();
    running++;
    run(job);
  }
}

// ---------- HTTP 服务 ----------
function sendJson(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}

function sendText(res, code, text, type) {
  res.writeHead(code, { 'Content-Type': (type || 'text/plain') + '; charset=utf-8' });
  res.end(text);
}

function serveFile(res, filePath, downloadName) {
  fs.stat(filePath, (err, st) => {
    if (err || !st.isFile()) { sendJson(res, 404, { error: '文件不存在' }); return; }
    res.writeHead(200, {
      'Content-Type': 'audio/mpeg',
      'Content-Length': st.size,
      'Content-Disposition':
        `attachment; filename="download.mp3"; filename*=UTF-8''${encodeURIComponent(downloadName)}`,
    });
    fs.createReadStream(filePath).pipe(res);
  });
}

function jobsList() {
  return Array.from(jobs.values())
    .sort((a, b) => b.createdAt - a.createdAt)
    .map(j => ({
      id: j.id,
      name: j.originalName,
      outputName: path.basename(j.output),
      status: j.status,
      error: j.error,
      errorLog: j.errorLog,
      size: j.size || 0,
      createdAt: j.createdAt,
      finishedAt: j.finishedAt,
    }));
}

function outputList() {
  try {
    return fs.readdirSync(OUTPUT)
      .filter(f => /\.mp3$/i.test(f))
      .map(f => {
        const st = fs.statSync(path.join(OUTPUT, f));
        return { name: f, size: st.size, mtime: st.mtimeMs };
      })
      .sort((a, b) => b.mtime - a.mtime);
  } catch (e) { return []; }
}

function handleUpload(req, res, u) {
  const rawName = (u.searchParams.get('name') || '').trim();
  const name = rawName ? decodeURIComponent(rawName) : 'audio.ogg';
  const ext = path.extname(name).toLowerCase();

  if (!SUPPORTED.has(ext)) {
    sendJson(res, 400, { error: `不支持的文件类型 ${ext || '(无扩展名)'}，支持: ${Array.from(SUPPORTED).join(' ')}` });
    return;
  }

  const id = crypto.randomUUID();
  const input = path.join(UPLOADS, id + ext);
  const job = {
    id,
    originalName: name,
    input,
    output: uniqueOutPath(sanitizeBase(name), '.mp3'),
    status: 'queued',
    error: '',
    errorLog: null,
    createdAt: Date.now(),
    startedAt: null,
    finishedAt: null,
  };
  jobs.set(id, job);

  const ws = fs.createWriteStream(input);
  req.pipe(ws);
  req.on('end', () => {
    ws.end();
    // 等文件完全写入磁盘再入队，避免转换读到未写完的文件
    ws.on('finish', () => {
      try { job.size = fs.statSync(input).size || 0; } catch (e) { job.size = 0; }
      queue.push(job);
      next();
      sendJson(res, 200, { id, name: job.originalName, output: path.basename(job.output), status: job.status });
    });
  });
  ws.on('error', e => {
    job.status = 'failed';
    job.error = '写入失败: ' + e.message;
    sendJson(res, 500, { error: job.error });
  });
  req.on('error', e => {
    job.status = 'failed';
    job.error = '接收失败: ' + e.message;
    ws.destroy();
  });
}

function getFfmpegVersion() {
  try {
    const r = spawnSync(FFMPEG, ['-version'], { encoding: 'utf8', windowsHide: true, timeout: 10000 });
    if (r.status === 0) return (r.stdout || '').split('\n')[0];
  } catch (e) { /* ignore */ }
  return 'ffmpeg 不可用: ' + FFMPEG;
}

const server = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://127.0.0.1');
  const p = u.pathname;

  try {
    if (req.method === 'GET' && (p === '/' || p === '/index.html')) {
      try {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        fs.createReadStream(path.join(PUBLIC, 'index.html')).pipe(res);
      } catch (e) { sendText(res, 500, '页面文件缺失: ' + e.message); }
      return;
    }
    if (req.method === 'GET' && p === '/api/info') {
      sendJson(res, 200, {
        work: WORK, uploads: UPLOADS, output: OUTPUT, failed: FAILED,
        ffmpeg: FFMPEG, ffmpegVersion: getFfmpegVersion(), port: server.address().port,
        qqCookie: fs.existsSync(QQ_COOKIE_PATH) ? QQ_COOKIE_PATH : null,
        qqCookieDesktop: fs.existsSync(path.join(os.homedir(), 'Desktop', 'QQ音乐_登录cookie.txt'))
          ? path.join(os.homedir(), 'Desktop', 'QQ音乐_登录cookie.txt') : null,
      });
      return;
    }
    if (req.method === 'POST' && p === '/api/upload') { handleUpload(req, res, u); return; }
    if (req.method === 'GET' && p === '/api/jobs') { sendJson(res, 200, jobsList()); return; }
    if (req.method === 'GET' && p === '/api/output') { sendJson(res, 200, outputList()); return; }
    if (req.method === 'GET' && p === '/api/download') {
      const id = u.searchParams.get('id');
      const job = jobs.get(id);
      if (!job) { sendJson(res, 404, { error: '任务不存在' }); return; }
      if (job.status !== 'done' || !fs.existsSync(job.output)) { sendJson(res, 400, { error: '文件尚未转换完成' }); return; }
      serveFile(res, job.output, path.basename(job.output));
      return;
    }
    if (req.method === 'GET' && p === '/api/dl') {
      const fname = decodeURIComponent(u.searchParams.get('name') || '');
      if (!fname || fname.includes('..') || path.isAbsolute(fname)) { sendJson(res, 400, { error: '非法文件名' }); return; }
      const fp = path.join(OUTPUT, fname);
      if (!fs.existsSync(fp)) { sendJson(res, 404, { error: '文件不存在' }); return; }
      serveFile(res, fp, fname);
      return;
    }
    if (req.method === 'GET' && p === '/api/error') {
      const id = u.searchParams.get('id');
      const job = jobs.get(id);
      if (!job) { sendJson(res, 404, { error: '任务不存在' }); return; }
      sendText(res, 200, '文件: ' + job.originalName + '\n错误: ' + job.error);
      return;
    }
    if (req.method === 'POST' && p === '/api/open-output') {
      try { spawn('explorer.exe', [OUTPUT], { detached: true, stdio: 'ignore' }).unref(); } catch (e) { /* ignore */ }
      sendJson(res, 200, { ok: true });
      return;
    }
    if (req.method === 'POST' && p === '/api/clear-finished') {
      for (const [id, j] of jobs) {
        if (j.status === 'done' || j.status === 'failed') jobs.delete(id);
      }
      sendJson(res, 200, { ok: true });
      return;
    }
    if (p === '/favicon.ico') { res.writeHead(204); res.end(); return; }
    sendJson(res, 404, { error: '接口不存在: ' + p });
  } catch (e) {
    sendJson(res, 500, { error: '服务器错误: ' + (e && e.message || e) });
  }
});

function listen(port) {
  server.once('error', e => {
    if (e.code === 'EADDRINUSE') { listen(port + 1); return; }
    console.error('启动失败:', e.message);
    process.exit(1);
  });
  server.listen(port, '127.0.0.1', () => {
    // 把实际监听端口写入文件，供启动脚本自动打开浏览器
    try { fs.writeFileSync(path.join(WORK, 'server.port'), String(server.address().port)); } catch (e) { /* ignore */ }
    console.log('==================================================');
    console.log('  音频批量转 MP3 工具已启动');
    console.log('  页面地址:  http://127.0.0.1:' + server.address().port);
    console.log('  工作目录:  ' + WORK);
    console.log('  ffmpeg:    ' + getFfmpegVersion());
    console.log('  输出目录:  ' + OUTPUT);
    console.log('  关闭服务:  按 Ctrl+C');
    console.log('==================================================');
  });
}
listen(parseInt(process.env.PORT || '8085', 10));

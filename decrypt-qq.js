'use strict';
/**
 * QQ音乐 QMC/MGG/MFLAC 加密音频解密器
 *
 * 支持四类变体：
 *   1. v1 旧版（尾部 4 字节 keyLen + key 内嵌）——离线解密
 *      - 新版 EncV2：base64 key 区 → 双 TEA 解密 → 逗号十进制序列 → 派生流密钥
 *      - 旧版：32 字节二进制 ekey → ekeyDecrypt → QMC2 MAP/RC4
 *   2. QTag（尾部 "QTag" 标记 + ekey 内嵌）——离线解密
 *   3. musicex（新版，尾部 "musicex\0" 标记，ekey 不内嵌）——需调 QQ音乐官方
 *      GetEVkey 接口用歌曲 ID 换取密钥（需本机 QQ音乐登录 cookie）
 *   4. 静态密钥 XOR（最老版 mgg）——离线解密（回退到 decrypt-qmc.js）
 *
 * 算法移植自：
 *   - unlock-music（MIT）：https://github.com/kevinstoy/unlock-music
 *   - FlyingMouse（MIT）： https://github.com/LaoFeng-mouse/flyingmouse-format
 *
 * 命令行：node decrypt-qq.js <输入.mgg> [输出目录]
 * 模块：  const qq = require('./decrypt-qq.js');
 *         const r = await qq.decryptQqMusic(inputPath, { cookiePath });
 */
const fs = require('fs');
const os = require('os');
const path = require('path');

const { decryptQmc, QMC_EXTS } = require('./decrypt-qmc.js');

// 支持的全部 QQ音乐加密扩展名（含最老版静态密钥等）
const QQ_EXTS = QMC_EXTS;

// ==================== 常量 ====================
const MUSICEX_MAGIC = Buffer.from('musicex\x00', 'latin1');
const QMC2_ENCV2_PREFIX = 'QQMusic EncV2,Key:';
const EKEY_V2_PREFIX = 'UVFNdXNpYyBFbmNWMixLZXk6'; // base64("QQMusic EncV2,Key:")
const API_URL = 'https://u.y.qq.com/cgi-bin/musicu.fcg';
const API_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36';
const API_PLATFORM = '20';

const QMC_MAP_BOUNDARY = 0x7fff;
const QMC_MAP_INDEX_OFFSET = 71214;
const QMC_MAP_KEY_SIZE = 128;
const QMC_FIRST_SEGMENT = 0x80;
const QMC_OTHER_SEGMENT = 0x1400;
const QMC_RC4_STREAM_SIZE = QMC_OTHER_SEGMENT + 512;

const MIX_KEY1 = Buffer.from([0x33, 0x38, 0x36, 0x5a, 0x4a, 0x59, 0x21, 0x40, 0x23, 0x2a, 0x24, 0x25, 0x5e, 0x26, 0x29, 0x28]);
const MIX_KEY2 = Buffer.from([0x2a, 0x2a, 0x23, 0x21, 0x28, 0x23, 0x24, 0x25, 0x26, 0x5e, 0x61, 0x31, 0x63, 0x5a, 0x2c, 0x54]);
const EKEY_V2_KEY1 = MIX_KEY1;
const EKEY_V2_KEY2 = MIX_KEY2;

// ==================== 腾讯 TEA ====================
const TEA_DELTA = 0x9e3779b9;

class TeaCipher {
  constructor(key, rounds = 64) {
    if (key.length !== 16) throw new Error('incorrect key size');
    const k = new DataView(key.buffer, key.byteOffset, 16);
    this.k0 = k.getUint32(0, false);
    this.k1 = k.getUint32(4, false);
    this.k2 = k.getUint32(8, false);
    this.k3 = k.getUint32(12, false);
    this.rounds = rounds;
  }
  decrypt(dst, src) {
    let v0 = src.getUint32(0, false);
    let v1 = src.getUint32(4, false);
    let sum = (TEA_DELTA * this.rounds) / 2;
    for (let i = 0; i < this.rounds / 2; i += 1) {
      v1 -= ((v0 << 4) + this.k2) ^ (v0 + sum) ^ ((v0 >>> 5) + this.k3);
      v0 -= ((v1 << 4) + this.k0) ^ (v1 + sum) ^ ((v1 >>> 5) + this.k1);
      sum -= TEA_DELTA;
    }
    dst.setUint32(0, v0, false);
    dst.setUint32(4, v1, false);
  }
}

// 腾讯 TEA-CBC：密文格式 PadLen(1)+Padding(0-7)+Salt(2)+Body+Zero(7)
function decryptTencentTea(inBuf, key) {
  if (inBuf.length % 8 !== 0) throw new Error('inBuf size not a multiple of the block size');
  if (inBuf.length < 16) throw new Error('inBuf size too small');
  const blk = new TeaCipher(key, 32);
  const tmpBuf = new Uint8Array(8);
  const tmpView = new DataView(tmpBuf.buffer);
  blk.decrypt(tmpView, new DataView(inBuf.buffer, inBuf.byteOffset, 8));
  const nPadLen = tmpBuf[0] & 0x7;
  const outLen = inBuf.length - 1 - nPadLen - 2 - 7;
  const outBuf = new Uint8Array(outLen);
  let ivPrev = new Uint8Array(8);
  let ivCur = inBuf.slice(0, 8);
  let inBufPos = 8;
  let tmpIdx = 1 + nPadLen;
  const cryptBlock = () => {
    ivPrev = ivCur;
    ivCur = inBuf.slice(inBufPos, inBufPos + 8);
    for (let j = 0; j < 8; j += 1) tmpBuf[j] ^= ivCur[j];
    blk.decrypt(tmpView, tmpView);
    inBufPos += 8;
    tmpIdx = 0;
  };
  for (let i = 1; i <= 2; ) {
    if (tmpIdx < 8) { tmpIdx += 1; i += 1; } else cryptBlock();
  }
  let outBufPos = 0;
  while (outBufPos < outLen) {
    if (tmpIdx < 8) {
      outBuf[outBufPos] = tmpBuf[tmpIdx] ^ ivPrev[tmpIdx];
      outBufPos += 1;
      tmpIdx += 1;
    } else cryptBlock();
  }
  return outBuf;
}

function simpleMakeKey(salt, length) {
  const keyBuf = [];
  for (let i = 0; i < length; i += 1) {
    const tmp = Math.tan(salt + i * 0.1);
    keyBuf[i] = 0xff & (Math.abs(tmp) * 100.0);
  }
  return keyBuf;
}

// ==================== ekey 解密（kgg-format.js 移植） ====================
const TEA_ROUNDS = 16;
const TEA_EXPECTED_SUM = (TEA_ROUNDS * TEA_DELTA) >>> 0;

function teaSingleRound(value, sum, k1, k2) {
  const a = ((value << 4) + k1) >>> 0;
  const b = (value + sum) >>> 0;
  const c = ((value >>> 5) + k2) >>> 0;
  return (a ^ b ^ c) >>> 0;
}

function teaEcbDecrypt(value, key) {
  let y = Number((value >> 32n) & 0xffffffffn) >>> 0;
  let z = Number(value & 0xffffffffn) >>> 0;
  let sum = TEA_EXPECTED_SUM;
  for (let i = 0; i < TEA_ROUNDS; i += 1) {
    z = (z - teaSingleRound(y, sum, key[2], key[3])) >>> 0;
    y = (y - teaSingleRound(z, sum, key[0], key[1])) >>> 0;
    sum = (sum - TEA_DELTA) >>> 0;
  }
  return (BigInt(y) << 32n) | BigInt(z);
}

function teaCbcDecrypt(cipher, key) {
  if (cipher.length % 8 !== 0 || cipher.length < 16) return Buffer.alloc(0);
  let iv1 = 0n;
  let iv2 = 0n;
  const header = Buffer.alloc(16);
  const out = [];
  let pos = 0;
  function decryptRound(dst, src) {
    const iv1Next = (BigInt(src.readUInt32BE(0)) << 32n) | BigInt(src.readUInt32BE(4));
    const iv2Next = teaEcbDecrypt((iv1Next ^ iv2) & ((1n << 64n) - 1n), key);
    const plain = (iv2Next ^ iv1) & ((1n << 64n) - 1n);
    iv1 = iv1Next;
    iv2 = iv2Next;
    dst.writeUInt32BE(Number((plain >> 32n) & 0xffffffffn), 0);
    dst.writeUInt32BE(Number(plain & 0xffffffffn), 4);
  }
  decryptRound(header, cipher.subarray(0, 8));
  decryptRound(header.subarray(8), cipher.subarray(8, 16));
  pos = 16;
  const hdrSkip = 1 + (header[0] & 7) + 2; // Salt len = 2
  const zeroPad = 7;
  const realLen = cipher.length - hdrSkip - zeroPad;
  const result = Buffer.alloc(realLen);
  const copyLen = Math.min(16 - hdrSkip, realLen);
  if (copyLen > 0) header.subarray(hdrSkip, hdrSkip + copyLen).copy(result, 0);
  let outPos = copyLen;
  let remaining = realLen - copyLen;
  while (remaining > 0 && pos + 8 <= cipher.length) {
    const block = Buffer.alloc(8);
    decryptRound(block, cipher.subarray(pos, pos + 8));
    pos += 8;
    const take = Math.min(8, remaining);
    block.subarray(0, take).copy(result, outPos);
    outPos += take;
    remaining -= take;
  }
  return result;
}

function ekeyDecryptV1(ekey) {
  let result = Buffer.from(ekey, 'base64');
  if (result.length < 8) return Buffer.alloc(0);
  const teaKey = [
    (0x69005600 | (result[0] << 16) | result[1]) >>> 0,
    (0x46003800 | (result[2] << 16) | result[3]) >>> 0,
    (0x2b002000 | (result[4] << 16) | result[5]) >>> 0,
    (0x15000b00 | (result[6] << 16) | result[7]) >>> 0,
  ];
  const decrypted = teaCbcDecrypt(result.subarray(8), teaKey);
  return Buffer.concat([result.subarray(0, 8), decrypted]);
}

function ekeyDecrypt(ekey) {
  if (ekey.startsWith(EKEY_V2_PREFIX)) {
    const rest = ekey.slice(EKEY_V2_PREFIX.length);
    let result = teaCbcDecrypt(Buffer.from(rest, 'utf8'), EKEY_V2_KEY1);
    result = teaCbcDecrypt(result, EKEY_V2_KEY2);
    return ekeyDecryptV1(result.toString('utf8'));
  }
  return ekeyDecryptV1(ekey);
}

// ==================== QMC2 密码器（kgg-format.js 移植） ====================
function qmc2Hash(key) {
  let hash = 1;
  for (const b of key) {
    if (b === 0) continue;
    const next = (hash * b) >>> 0;
    if (next <= hash) break;
    hash = next;
  }
  return hash;
}

function qmc2SegmentKey(keyHash, segmentId, seed) {
  if (seed === 0) return 0;
  return Math.floor((keyHash / (seed * (segmentId + 1))) * 100);
}

function rc4Keystream(key, len) {
  const n = key.length;
  const s = new Uint8Array(n);
  for (let i = 0; i < n; i += 1) s[i] = i;
  let j = 0;
  for (let i = 0; i < n; i += 1) {
    j = (j + s[i] + key[i]) % n;
    const t = s[i]; s[i] = s[j]; s[j] = t;
  }
  const out = Buffer.alloc(len);
  let a = 0; let b = 0;
  for (let k = 0; k < len; k += 1) {
    a = (a + 1) % n;
    b = (b + s[a]) % n;
    const t = s[a]; s[a] = s[b]; s[b] = t;
    out[k] = s[(s[a] + s[b]) % n];
  }
  return out;
}

class QMC2RC4 {
  constructor(key) {
    this.key = Buffer.from(key);
    this.hash = qmc2Hash(this.key);
    this.stream = rc4Keystream(this.key, QMC_RC4_STREAM_SIZE);
  }
  decrypt(data, offset) {
    const n = this.key.length;
    let pos = 0;
    if (offset < QMC_FIRST_SEGMENT) {
      const processLen = Math.min(data.length, QMC_FIRST_SEGMENT - offset);
      for (let i = 0; i < processLen; i += 1) {
        const idx = qmc2SegmentKey(this.hash, offset, this.key[offset % n]) % n;
        data[i] ^= this.key[idx];
        offset += 1;
      }
      pos = processLen;
    }
    while (pos < data.length) {
      const segmentIdx = Math.floor(offset / QMC_OTHER_SEGMENT);
      const segmentOffset = offset % QMC_OTHER_SEGMENT;
      const skipLen = qmc2SegmentKey(this.hash, segmentIdx, this.key[segmentIdx % n]) & 0x1ff;
      const processLen = Math.min(data.length - pos, QMC_OTHER_SEGMENT - segmentOffset);
      for (let i = 0; i < processLen; i += 1) {
        data[pos + i] ^= this.stream[skipLen + segmentOffset + i];
      }
      offset += processLen;
      pos += processLen;
    }
  }
}

class QMC2MAP {
  constructor(key) {
    const n = key.length;
    this.keyMap = new Uint8Array(QMC_MAP_KEY_SIZE);
    for (let i = 0; i < QMC_MAP_KEY_SIZE; i += 1) {
      const j = (i * i + QMC_MAP_INDEX_OFFSET) % n;
      const shift = (j + 4) % 8;
      const b = key[j];
      this.keyMap[i] = ((b << shift) | (b >> shift)) & 0xff;
    }
  }
  decrypt(data, offset) {
    for (let i = 0; i < data.length; i += 1) {
      const idx = offset <= QMC_MAP_BOUNDARY ? offset : offset % QMC_MAP_BOUNDARY;
      data[i] ^= this.keyMap[idx % this.keyMap.length];
      offset += 1;
    }
  }
}

function createQMC2(ekey) {
  const key = ekeyDecrypt(ekey);
  if (!key.length) return null;
  if (key.length < 300) return new QMC2MAP(key);
  return new QMC2RC4(key);
}

// ==================== footer 解析 ====================
function readUtf16(meta, offset, maxBytes) {
  if (offset + 2 > meta.length) return '';
  const end = Math.min(meta.length, offset + maxBytes);
  let text = '';
  for (let i = offset; i + 1 < end; i += 2) {
    const code = meta.readUInt16LE(i);
    if (code === 0) break;
    text += String.fromCharCode(code);
  }
  return text;
}

function parseFooter(buffer) {
  // musicex：尾部 "musicex\0" + version(LE32) + footerSize(LE32)
  if (buffer.length >= 16 && buffer.subarray(buffer.length - 8).equals(MUSICEX_MAGIC)) {
    const version = buffer.readUInt32LE(buffer.length - 12);
    const footerSize = buffer.readUInt32LE(buffer.length - 16);
    if (version === 1 && footerSize >= 16 && footerSize <= buffer.length) {
      const metaStart = buffer.length - footerSize;
      const meta = buffer.subarray(metaStart, buffer.length - 16);
      const songId = meta.length > 4 ? meta.readUInt32LE(0) : 0;
      const mediaMid = readUtf16(meta, 0x0c, 60);
      const filename = readUtf16(meta, 0x48, 68);
      return { type: 'musicex', songId, mediaMid, filename, footerSize };
    }
  }
  // QTag：尾部 "QTag" + keySize(BE32) + ekey
  if (buffer.length >= 12 && buffer.readUInt32LE(buffer.length - 4) === 0x67615451) {
    const metaSize = buffer.readUInt32BE(buffer.length - 8);
    const metaEnd = buffer.length - 8;
    const metaStart = metaEnd - metaSize;
    if (metaStart >= 0 && metaSize < 0x10000) {
      const meta = buffer.subarray(metaStart, metaEnd).toString('utf8');
      const parts = meta.split(',');
      if (parts.length >= 2) {
        return { type: 'qtag', ekey: parts[0], songId: parts[1] };
      }
    }
  }
  // v1：尾部 keyLen(LE32) + key
  const keySize = buffer.readUInt32LE(buffer.length - 4);
  if (keySize > 0 && keySize <= 0x400 && keySize < buffer.length - 8) {
    return { type: 'v1', keySize };
  }
  return { type: 'unknown' };
}

// ==================== v1 key 解析 ====================
function parseV1KeyRegion(keyRegion) {
  let decoded;
  try {
    decoded = Buffer.from(keyRegion.toString('utf8'), 'base64');
  } catch {
    return { type: 'legacy' };
  }
  if (
    decoded.length >= QMC2_ENCV2_PREFIX.length &&
    decoded.subarray(0, QMC2_ENCV2_PREFIX.length).toString('latin1') === QMC2_ENCV2_PREFIX
  ) {
    let out = decryptTencentTea(decoded.subarray(QMC2_ENCV2_PREFIX.length), MIX_KEY1);
    out = decryptTencentTea(out, MIX_KEY2);
    // 第二层明文是 ekey 字节的逗号分隔十进制序列（如 "77,70,104,81,..."）
    const nums = out.toString('utf8').split(',').map((s) => parseInt(s, 10));
    const numBuf = Buffer.from(nums);
    const text = numBuf.toString('latin1');
    const ekey = /^[A-Za-z0-9+/=\r\n]+$/.test(text) ? Buffer.from(text, 'base64') : numBuf;
    return { type: 'encv2', ekey };
  }
  return { type: 'legacy' };
}

function deriveQmcKey(ekeyBinary) {
  const simpleKey = simpleMakeKey(106, 8);
  const teaKey = new Uint8Array(16);
  for (let i = 0; i < 8; i += 1) {
    teaKey[i << 1] = simpleKey[i];
    teaKey[(i << 1) + 1] = ekeyBinary[i];
  }
  const sub = decryptTencentTea(ekeyBinary.subarray(8), teaKey);
  return Buffer.concat([ekeyBinary.subarray(0, 8), Buffer.from(sub)]);
}

// ==================== musicex 联网换密钥 ====================
function cookieCandidates(opts) {
  const list = [];
  if (opts && opts.cookiePath) list.push(opts.cookiePath);
  if (process.env.QQ_COOKIE_PATH) list.push(process.env.QQ_COOKIE_PATH);
  if (process.env.WORK_DIR) list.push(path.join(process.env.WORK_DIR, 'QQ音乐_登录cookie.txt'));
  // 工具自身目录（默认 = 脚本所在目录）
  list.push(path.join(__dirname, 'QQ音乐_登录cookie.txt'));
  list.push(path.join(os.homedir(), 'Desktop', 'QQ音乐_登录cookie.txt'));
  return [...new Set(list.filter(Boolean))];
}

function loadQqMusicCredentials(opts) {
  for (const file of cookieCandidates(opts)) {
    try {
      const text = fs.readFileSync(file, 'utf8');
      // uin 兼容多种命名：uin / psrf_qqmusic_uin / qqmusic_uin
      const uinMatch = /(?:^|;\s*)(?:uin|psrf_qqmusic_uin|qqmusic_uin)=(\d+)/.exec(text);
      // 登录令牌兼容多种命名：qm_keyst / qqmusic_key / psrf_qqmusic_key / musickey
      const authstMatch = /(?:^|;\s*)(qm_keyst|qqmusic_key|psrf_qqmusic_key|musickey)=([^;]+)/.exec(text);
      if (uinMatch && authstMatch) {
        return { uin: uinMatch[1], authst: authstMatch[2], source: file };
      }
    } catch { /* try next */ }
  }
  return null;
}

async function fetchEkeyFromApi(creds, filename, songMid) {
  const body = {
    comm: {
      authst: creds.authst,
      ct: '19',
      cv: '1859',
      uin: creds.uin,
      tme_login_type: '3',
    },
    req_1: {
      module: 'music.vkey.GetEVkey',
      method: 'CgiGetEVkey',
      param: {
        filename: [filename],
        guid: '10000',
        songmid: [songMid],
        songtype: [1],
        uin: creds.uin,
        loginflag: 1,
        platform: API_PLATFORM,
        ctx: 1,
      },
    },
  };
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 20000);
  try {
    const response = await fetch(API_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': API_UA,
        Referer: 'https://y.qq.com/',
      },
      body: JSON.stringify(body),
      signal: controller.signal,
    });
    if (!response.ok) throw new Error(`QQ 音乐接口返回 HTTP ${response.status}`);
    const data = await response.json();
    const info = (data && data.req_1 && data.req_1.data && data.req_1.data.midurlinfo && data.req_1.data.midurlinfo[0]) || {};
    const sip = (data && data.req_1 && data.req_1.data && data.req_1.data.sip) || [];
    return { ekey: info.ekey || '', purl: info.purl || '', sip: Array.isArray(sip) ? sip : [] };
  } finally {
    clearTimeout(timer);
  }
}

async function downloadMusicexFile(purl, sip) {
  const bases = [...new Set([...(sip || []).filter(Boolean), 'https://dl.stream.qqmusic.qq.com/'])];
  let lastError = null;
  for (const base of bases) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 120000);
    try {
      const resp = await fetch(base + purl, { signal: controller.signal });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const buf = Buffer.from(await resp.arrayBuffer());
      if (buf.length > 10000) return buf;
      throw new Error('下载内容过小');
    } catch (e) {
      lastError = e;
    } finally {
      clearTimeout(timer);
    }
  }
  throw new Error('下载加密音频失败：' + (lastError ? lastError.message : '未知错误'));
}

// musicex 无权限时的降档候选（同一首歌的较低音质档位）
function musicexFallbackFilenames(mediaMid) {
  return [
    { filename: 'F0M' + mediaMid + '.mflac', label: 'FLAC 无损' },
    { filename: 'O4M' + mediaMid + '.mgg', label: 'OGG 高音质' },
    { filename: 'M500' + mediaMid + '.mp3', label: 'MP3 320k' },
  ];
}

async function resolveMusicex(creds, footer, originalFilename) {
  const first = await fetchEkeyFromApi(creds, originalFilename, footer.mediaMid);
  if (first.ekey) return { type: 'direct', ekey: first.ekey };

  for (const fb of musicexFallbackFilenames(footer.mediaMid)) {
    const info = await fetchEkeyFromApi(creds, fb.filename, footer.mediaMid);
    if (!info.ekey || !info.purl) continue;
    const fileBuf = await downloadMusicexFile(info.purl, info.sip);
    const fbFooter = parseFooter(fileBuf);
    const audioEnd = fbFooter.type === 'musicex' ? fileBuf.length - fbFooter.footerSize : fileBuf.length;
    return { type: 'downloaded', ekey: info.ekey, fileBuf, audioEnd, note: fb.label };
  }
  return null;
}

// ==================== 格式嗅探 ====================
function detectAudioFormat(buf) {
  if (buf.length > 3 && buf.subarray(0, 4).toString('latin1') === 'fLaC') return 'flac';
  if (buf.length > 3 && buf.subarray(0, 4).toString('latin1') === 'OggS') return 'ogg';
  if (buf.length > 2 && buf.subarray(0, 3).toString('latin1') === 'ID3') return 'mp3';
  if (buf.length > 1 && buf[0] === 0xff && (buf[1] & 0xe0) === 0xe0) return 'mp3';
  return 'unknown';
}

// ==================== 主入口 ====================
/**
 * 解密一个 QQ音乐加密音频文件
 * @param {string} inputPath
 * @param {{cookiePath?: string}} opts
 * @returns {Promise<{ok:true, buffer:Buffer, ext:string, note?:string}|{ok:false, error:string, code?:string}>}
 */
async function decryptQqMusic(inputPath, opts = {}) {
  const buf = fs.readFileSync(inputPath);
  if (buf.length < 16) return { ok: false, error: '文件不完整' };

  const footer = parseFooter(buf);
  let ekey = null;
  let qmc2 = null;
  let audioEnd = buf.length;
  let audioSource = buf;
  let note = '';

  try {
    if (footer.type === 'v1') {
      const keyStart = buf.length - 4 - footer.keySize;
      audioEnd = keyStart;
      const keyRegion = buf.subarray(keyStart, buf.length - 4);
      const parsed = parseV1KeyRegion(keyRegion);
      if (parsed.type === 'encv2') {
        const finalKey = deriveQmcKey(parsed.ekey);
        qmc2 = finalKey.length < 300 ? new QMC2MAP(finalKey) : new QMC2RC4(finalKey);
      } else {
        ekey = keyRegion.toString('base64');
      }
    } else if (footer.type === 'qtag') {
      ekey = footer.ekey;
      audioEnd = buf.length - 8 - buf.readUInt32BE(buf.length - 8);
    } else if (footer.type === 'musicex') {
      audioEnd = buf.length - footer.footerSize;
      const apiFilename = /\.(mgg|mflac|mgg0|mgg1|mggl|mflac0|mflach)$/i.test(footer.filename)
        ? footer.filename
        : footer.filename + path.extname(inputPath) || '.mflac';
      const creds = loadQqMusicCredentials(opts);
      if (!creds) {
        const cookiePath = cookieCandidates(opts)[0] || path.join(__dirname, 'QQ音乐_登录cookie.txt');
        return {
          ok: false,
          code: 'NEED_COOKIE',
          error: '这个文件是 QQ 音乐新版加密（musicex），需要 QQ 音乐登录凭据在线换取密钥。'
            + `请把 QQ 音乐的登录 cookie 保存为 ${cookiePath}（内含 uin 与 psrf_qqmusic_key/qm_keyst），然后重试。`,
        };
      }
      const resolved = await resolveMusicex(creds, footer, apiFilename);
      if (!resolved) {
        return {
          ok: false,
          code: 'NO_PERMISSION',
          error: '所有音质档位（FLAC/OGG/MP3）都无在线密钥权限，可能已下架或需单独购买；请确认账号权限后重试。',
        };
      }
      if (resolved.type === 'downloaded') {
        audioSource = resolved.fileBuf;
        audioEnd = resolved.audioEnd;
        note = '（已用 ' + resolved.note + ' 档位降级）';
      }
      ekey = resolved.ekey;
    } else {
      // 最老版静态密钥 XOR / 其他 unlock-music 可处理的情况
      const fallback = decryptQmc(inputPath);
      return { ok: true, buffer: fallback.buffer, ext: fallback.ext, note: '（旧版静态密钥）' };
    }

    if (!qmc2) {
      const q = createQMC2(ekey);
      if (!q) return { ok: false, error: '密钥解析失败' };
      qmc2 = q;
    }

    const audio = Buffer.from(audioSource.subarray(0, audioEnd));
    qmc2.decrypt(audio, 0);
    const format = detectAudioFormat(audio);
    if (format === 'unknown') {
      return { ok: false, error: '解密结果不是可识别的音频格式' };
    }
    return { ok: true, buffer: audio, ext: format, note };
  } catch (e) {
    return { ok: false, error: (e && e.message) || String(e) };
  }
}

module.exports = { decryptQqMusic, parseFooter, loadQqMusicCredentials, fetchEkeyFromApi, ekeyDecrypt, createQMC2, QQ_EXTS };

// ==================== CLI ====================
if (require.main === module) {
  const input = process.argv[2];
  const outDir = process.argv[3] || path.dirname(input);
  if (!input) {
    console.error('用法: node decrypt-qq.js <输入.mgg|mflac> [输出目录]');
    process.exit(1);
  }
  (async () => {
    const r = await decryptQqMusic(input);
    if (!r.ok) {
      console.error('FAIL: ' + r.error + (r.code ? ' [' + r.code + ']' : ''));
      process.exit(1);
    }
    const out = path.join(outDir, path.basename(input, path.extname(input)) + '.' + r.ext);
    fs.writeFileSync(out, r.buffer);
    console.log('OK: ' + out + ' (' + r.buffer.length + ' bytes, ext=' + r.ext + ')' + (r.note || ''));
  })();
}

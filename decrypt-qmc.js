'use strict';
/**
 * QQ音乐 QMC/MGG 加密格式解密器
 * 移植自 unlock-music（MIT License）：https://github.com/kevinstoy/unlock-music
 * 支持：mgg / mgg0 / mggl / mgg1 / mflac / mflac0 / qmc0 / qmc2 / qmc3 / qmcflac / qmcogg / bkc* / tkm 等
 * 三条解密路径：QTag 尾部密钥、内嵌密钥（Map/RC4 派生）、静态密钥 XOR
 *
 * 用法：
 *   const qmc = require('./decrypt-qmc.js');
 *   const r = qmc.decryptQmc(inputPath);  // -> { ok, buffer, ext, error }
 * 命令行：
 *   node decrypt-qmc.js <输入.mgg> [输出目录]
 */
const fs = require('fs');
const path = require('path');

// ==================== TEA 加密器（golang.org/x/crypto/tea 的移植） ====================
class TeaCipher {
  static get delta() { return 0x9e3779b9; }
  constructor(key, rounds = 64) {
    if (key.length !== 16) throw new Error('incorrect key size');
    if (rounds % 2 !== 0) throw new Error('odd number of rounds specified');
    const k = new DataView(key.buffer, key.byteOffset, key.byteLength);
    this.k0 = k.getUint32(0, false);
    this.k1 = k.getUint32(4, false);
    this.k2 = k.getUint32(8, false);
    this.k3 = k.getUint32(12, false);
    this.rounds = rounds;
  }
  decrypt(dst, src) {
    let v0 = src.getUint32(0, false);
    let v1 = src.getUint32(4, false);
    let sum = (TeaCipher.delta * this.rounds) / 2;
    for (let i = 0; i < this.rounds / 2; i++) {
      v1 -= ((v0 << 4) + this.k2) ^ (v0 + sum) ^ ((v0 >>> 5) + this.k3);
      v0 -= ((v1 << 4) + this.k0) ^ (v1 + sum) ^ ((v1 >>> 5) + this.k1);
      sum -= TeaCipher.delta;
    }
    dst.setUint32(0, v0, false);
    dst.setUint32(4, v1, false);
  }
}

// ==================== 密钥派生 ====================
function simpleMakeKey(salt, length) {
  const keyBuf = [];
  for (let i = 0; i < length; i++) {
    const tmp = Math.tan(salt + i * 0.1);
    keyBuf[i] = 0xff & Math.abs(tmp) * 100.0;
  }
  return keyBuf;
}

const MIX_KEY_1 = Uint8Array.from([0x33, 0x38, 0x36, 0x5a, 0x4a, 0x59, 0x21, 0x40, 0x23, 0x2a, 0x24, 0x25, 0x5e, 0x26, 0x29, 0x28]);
const MIX_KEY_2 = Uint8Array.from([0x2a, 0x2a, 0x23, 0x21, 0x28, 0x23, 0x24, 0x25, 0x26, 0x5e, 0x61, 0x31, 0x63, 0x5a, 0x2c, 0x54]);

const SALT_LEN = 2;
const ZERO_LEN = 7;

function decryptTencentTea(inBuf, key) {
  if (inBuf.length % 8 !== 0) throw new Error('inBuf size not a multiple of the block size');
  if (inBuf.length < 16) throw new Error('inBuf size too small');

  const blk = new TeaCipher(key, 32);
  const tmpBuf = new Uint8Array(8);
  const tmpView = new DataView(tmpBuf.buffer);

  blk.decrypt(tmpView, new DataView(inBuf.buffer, inBuf.byteOffset, 8));

  const nPadLen = tmpBuf[0] & 0x7;
  const outLen = inBuf.length - 1 - nPadLen - SALT_LEN - ZERO_LEN;
  const outBuf = new Uint8Array(outLen);

  let ivPrev = new Uint8Array(8);
  let ivCur = inBuf.slice(0, 8);
  let inBufPos = 8;
  let tmpIdx = 1 + nPadLen;

  const cryptBlock = () => {
    ivPrev = ivCur;
    ivCur = inBuf.slice(inBufPos, inBufPos + 8);
    for (let j = 0; j < 8; j++) tmpBuf[j] ^= ivCur[j];
    blk.decrypt(tmpView, tmpView);
    inBufPos += 8;
    tmpIdx = 0;
  };

  for (let i = 1; i <= SALT_LEN; ) {
    if (tmpIdx < 8) { tmpIdx++; i++; } else cryptBlock();
  }

  let outBufPos = 0;
  while (outBufPos < outLen) {
    if (tmpIdx < 8) {
      outBuf[outBufPos] = tmpBuf[tmpIdx] ^ ivPrev[tmpIdx];
      outBufPos++;
      tmpIdx++;
    } else cryptBlock();
  }

  for (let i = 1; i <= ZERO_LEN; i++) {
    if (tmpBuf[tmpIdx] !== ivPrev[tmpIdx]) throw new Error('zero check failed');
  }
  return outBuf;
}

function decryptV2Key(key) {
  if (key.length < 18 || key.slice(0, 18).toString('utf8') !== 'QQMusic EncV2,Key:') return key;
  let out = decryptTencentTea(key.slice(18), MIX_KEY_1);
  out = decryptTencentTea(out, MIX_KEY_2);
  const keyDec = Buffer.from(Buffer.from(out).toString('utf8'), 'base64');
  if (keyDec.length < 16) throw new Error('EncV2 key decode failed');
  return keyDec;
}

function qmcDeriveKey(raw) {
  const rawStr = Buffer.from(raw).toString('utf8');
  let rawDec = Buffer.from(rawStr, 'base64');
  if (rawDec.length < 16) throw new Error('key length is too short');
  rawDec = decryptV2Key(rawDec);

  const simpleKey = simpleMakeKey(106, 8);
  const teaKey = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    teaKey[i << 1] = simpleKey[i];
    teaKey[(i << 1) + 1] = rawDec[i];
  }
  const sub = decryptTencentTea(rawDec.subarray(8), teaKey);
  const out = Buffer.from(rawDec);
  out.set(sub, 8);
  return out.subarray(0, 8 + sub.length);
}

// ==================== 密码器 ====================
class QmcStaticCipher {
  // prettier-ignore
  static get staticCipherBox() { return Uint8Array.from([
    0x77, 0x48, 0x32, 0x73, 0xde, 0xf2, 0xc0, 0xc8,
    0x95, 0xec, 0x30, 0xb2, 0x51, 0xc3, 0xe1, 0xa0,
    0x9e, 0xe6, 0x9d, 0xcf, 0xfa, 0x7f, 0x14, 0xd1,
    0xce, 0xb8, 0xdc, 0xc3, 0x4a, 0x67, 0x93, 0xd6,
    0x28, 0xc2, 0x91, 0x70, 0xca, 0x8d, 0xa2, 0xa4,
    0xf0, 0x08, 0x61, 0x90, 0x7e, 0x6f, 0xa2, 0xe0,
    0xeb, 0xae, 0x3e, 0xb6, 0x67, 0xc7, 0x92, 0xf4,
    0x91, 0xb5, 0xf6, 0x6c, 0x5e, 0x84, 0x40, 0xf7,
    0xf3, 0x1b, 0x02, 0x7f, 0xd5, 0xab, 0x41, 0x89,
    0x28, 0xf4, 0x25, 0xcc, 0x52, 0x11, 0xad, 0x43,
    0x68, 0xa6, 0x41, 0x8b, 0x84, 0xb5, 0xff, 0x2c,
    0x92, 0x4a, 0x26, 0xd8, 0x47, 0x6a, 0x7c, 0x95,
    0x61, 0xcc, 0xe6, 0xcb, 0xbb, 0x3f, 0x47, 0x58,
    0x89, 0x75, 0xc3, 0x75, 0xa1, 0xd9, 0xaf, 0xcc,
    0x08, 0x73, 0x17, 0xdc, 0xaa, 0x9a, 0xa2, 0x16,
    0x41, 0xd8, 0xa2, 0x06, 0xc6, 0x8b, 0xfc, 0x66,
    0x34, 0x9f, 0xcf, 0x18, 0x23, 0xa0, 0x0a, 0x74,
    0xe7, 0x2b, 0x27, 0x70, 0x92, 0xe9, 0xaf, 0x37,
    0xe6, 0x8c, 0xa7, 0xbc, 0x62, 0x65, 0x9c, 0xc2,
    0x08, 0xc9, 0x88, 0xb3, 0xf3, 0x43, 0xac, 0x74,
    0x2c, 0x0f, 0xd4, 0xaf, 0xa1, 0xc3, 0x01, 0x64,
    0x95, 0x4e, 0x48, 0x9f, 0xf4, 0x35, 0x78, 0x95,
    0x7a, 0x39, 0xd6, 0x6a, 0xa0, 0x6d, 0x40, 0xe8,
    0x4f, 0xa8, 0xef, 0x11, 0x1d, 0xf3, 0x1b, 0x3f,
    0x3f, 0x07, 0xdd, 0x6f, 0x5b, 0x19, 0x30, 0x19,
    0xfb, 0xef, 0x0e, 0x37, 0xf0, 0x0e, 0xcd, 0x16,
    0x49, 0xfe, 0x53, 0x47, 0x13, 0x1a, 0xbd, 0xa4,
    0xf1, 0x40, 0x19, 0x60, 0x0e, 0xed, 0x68, 0x09,
    0x06, 0x5f, 0x4d, 0xcf, 0x3d, 0x1a, 0xfe, 0x20,
    0x77, 0xe4, 0xd9, 0xda, 0xf9, 0xa4, 0x2b, 0x76,
    0x1c, 0x71, 0xdb, 0x00, 0xbc, 0xfd, 0x0c, 0x6c,
    0xa5, 0x47, 0xf7, 0xf6, 0x00, 0x79, 0x4a, 0x11,
  ]); }

  getMask(offset) {
    if (offset > 0x7fff) offset %= 0x7fff;
    return QmcStaticCipher.staticCipherBox[(offset * offset + 27) & 0xff];
  }
  decrypt(buf, offset) {
    for (let i = 0; i < buf.length; i++) buf[i] ^= this.getMask(offset + i);
  }
}

class QmcMapCipher {
  constructor(key) {
    if (key.length === 0) throw new Error('qmc/cipher_map: invalid key size');
    this.key = key;
    this.n = key.length;
  }
  static rotate(value, bits) {
    const rotate = (bits + 4) % 8;
    const left = value << rotate;
    const right = value >> rotate;
    return (left | right) & 0xff;
  }
  getMask(offset) {
    if (offset > 0x7fff) offset %= 0x7fff;
    const idx = (offset * offset + 71214) % this.n;
    return QmcMapCipher.rotate(this.key[idx], idx & 0x7);
  }
  decrypt(buf, offset) {
    for (let i = 0; i < buf.length; i++) buf[i] ^= this.getMask(offset + i);
  }
}

class QmcRC4Cipher {
  static get FIRST_SEGMENT_SIZE() { return 0x80; }
  static get SEGMENT_SIZE() { return 5120; }
  constructor(key) {
    if (key.length === 0) throw new Error('invalid key size');
    this.key = key;
    this.N = key.length;
    this.S = new Uint8Array(this.N);
    for (let i = 0; i < this.N; ++i) this.S[i] = i & 0xff;
    let j = 0;
    for (let i = 0; i < this.N; ++i) {
      j = (this.S[i] + j + this.key[i % this.N]) % this.N;
      const t = this.S[i]; this.S[i] = this.S[j]; this.S[j] = t;
    }
    this.hash = 1;
    for (let i = 0; i < this.N; i++) {
      const value = this.key[i];
      if (!value) continue;
      const nextHash = (this.hash * value) >>> 0;
      if (nextHash === 0 || nextHash <= this.hash) break;
      this.hash = nextHash;
    }
  }
  decrypt(buf, offset) {
    let toProcess = buf.length;
    let processed = 0;
    const postProcess = (len) => {
      toProcess -= len;
      processed += len;
      offset += len;
      return toProcess === 0;
    };
    if (offset < QmcRC4Cipher.FIRST_SEGMENT_SIZE) {
      const lenSeg = Math.min(buf.length, QmcRC4Cipher.FIRST_SEGMENT_SIZE - offset);
      this.encFirstSegment(buf.subarray(0, lenSeg), offset);
      if (postProcess(lenSeg)) return;
    }
    if (offset % QmcRC4Cipher.SEGMENT_SIZE !== 0) {
      const lenSeg = Math.min(QmcRC4Cipher.SEGMENT_SIZE - (offset % QmcRC4Cipher.SEGMENT_SIZE), toProcess);
      this.encASegment(buf.subarray(processed, processed + lenSeg), offset);
      if (postProcess(lenSeg)) return;
    }
    while (toProcess > QmcRC4Cipher.SEGMENT_SIZE) {
      this.encASegment(buf.subarray(processed, processed + QmcRC4Cipher.SEGMENT_SIZE), offset);
      postProcess(QmcRC4Cipher.SEGMENT_SIZE);
    }
    if (toProcess > 0) this.encASegment(buf.subarray(processed), offset);
  }
  encFirstSegment(buf, offset) {
    for (let i = 0; i < buf.length; i++) buf[i] ^= this.key[this.getSegmentKey(offset + i)];
  }
  encASegment(buf, offset) {
    const S = this.S.slice(0);
    const skipLen = (offset % QmcRC4Cipher.SEGMENT_SIZE) + this.getSegmentKey(Math.floor(offset / QmcRC4Cipher.SEGMENT_SIZE));
    let j = 0;
    let k = 0;
    for (let i = -skipLen; i < buf.length; i++) {
      j = (j + 1) % this.N;
      k = (S[j] + k) % this.N;
      const t = S[k]; S[k] = S[j]; S[j] = t;
      if (i >= 0) buf[i] ^= S[(S[j] + S[k]) % this.N];
    }
  }
  getSegmentKey(id) {
    const seed = this.key[id % this.N];
    const idx = Math.floor((this.hash / ((id + 1) * seed)) * 100.0);
    return idx % this.N;
  }
}

// ==================== 解码器 ====================
const QMC_HANDLER = {
  mgg: 'ogg', mgg0: 'ogg', mggl: 'ogg', mgg1: 'ogg',
  mflac: 'flac', mflac0: 'flac', mmp4: 'mmp4',
  qmcflac: 'flac', qmcogg: 'ogg',
  qmc0: 'mp3', qmc2: 'ogg', qmc3: 'mp3', qmc4: 'ogg', qmc6: 'ogg', qmc8: 'ogg',
  bkcmp3: 'mp3', bkcm4a: 'm4a', bkcflac: 'flac', bkcwav: 'wav', bkcape: 'ape', bkcogg: 'ogg', bkcwma: 'wma',
  tkm: 'm4a',
  '666c6163': 'flac', '6d7033': 'mp3', '6f6767': 'ogg', '6d3461': 'm4a', '776176': 'wav',
};
const QMC_EXTS = new Set(Object.keys(QMC_HANDLER));

class QmcDecoder {
  constructor(file) {
    this.file = file;
    this.size = file.length;
    this._songID = undefined;
    this.searchKey();
  }
  get songID() { return this._songID; }
  searchKey() {
    const last4 = this.file.slice(-4).toString('latin1');
    if (last4 === 'STag') {
      throw new Error('文件中没有写入密钥，无法解锁，请降级 App 重新下载');
    } else if (last4 === 'QTag') {
      const keySize = this.file.readUInt32BE(this.size - 8);
      this.audioSize = this.size - keySize - 8;
      const rawKey = this.file.subarray(this.audioSize, this.size - 8);
      const keyEnd = rawKey.indexOf(0x2c); // ','
      if (keyEnd < 0) throw new Error('invalid key: search raw key failed');
      this.setCipher(rawKey.subarray(0, keyEnd));
      const idBuf = rawKey.subarray(keyEnd + 1);
      const idEnd = idBuf.indexOf(0x2c);
      if (idEnd < 0) throw new Error('invalid key: search song id failed');
      this._songID = parseInt(Buffer.from(idBuf.subarray(0, idEnd)).toString('utf8'), 10);
    } else {
      const keySize = this.file.readUInt32LE(this.size - 4);
      if (keySize < 0x400) {
        this.audioSize = this.size - keySize - 4;
        this.setCipher(this.file.subarray(this.audioSize, this.size - 4));
      } else {
        this.audioSize = this.size;
        this.cipher = new QmcStaticCipher();
      }
    }
  }
  setCipher(keyRaw) {
    const keyDec = qmcDeriveKey(keyRaw);
    this.cipher = keyDec.length > 300 ? new QmcRC4Cipher(keyDec) : new QmcMapCipher(keyDec);
  }
  decrypt() {
    if (!this.cipher) throw new Error('no cipher found');
    if (!this.audioSize || this.audioSize <= 0) throw new Error('invalid audio size');
    const audioBuf = this.file.subarray(0, this.audioSize);
    this.cipher.decrypt(audioBuf, 0);
    return audioBuf;
  }
}

// ==================== 格式嗅探 ====================
function sniffExt(buf, defaultExt) {
  const s4 = (o) => Buffer.from(buf.subarray(o, o + 4)).toString('latin1');
  const s3 = (o) => Buffer.from(buf.subarray(o, o + 3)).toString('latin1');
  if (s4(0) === 'OggS') return 'ogg';
  if (s4(0) === 'fLaC') return 'flac';
  if (s4(0) === 'RIFF') return 'wav';
  if (s4(4) === 'ftyp') return 'm4a';
  if (s3(0) === 'ID3') return 'mp3';
  if (buf[0] === 0xff && (buf[1] & 0xe0) === 0xe0) return 'mp3'; // MPEG 帧同步
  return defaultExt;
}

// ==================== 对外接口 ====================
function decryptQmc(inputPath) {
  const buf = fs.readFileSync(inputPath);
  const decoder = new QmcDecoder(buf);
  const audio = decoder.decrypt();
  const rawExt = path.extname(inputPath).slice(1).toLowerCase();
  const defaultExt = QMC_HANDLER[rawExt] || 'ogg';
  return { ok: true, buffer: Buffer.from(audio), ext: sniffExt(audio, defaultExt), songID: decoder.songID };
}

module.exports = { decryptQmc, sniffExt, QMC_EXTS, QMC_HANDLER };

// ==================== CLI ====================
if (require.main === module) {
  const input = process.argv[2];
  const outDir = process.argv[3] || path.dirname(input);
  if (!input) {
    console.error('用法: node decrypt-qmc.js <输入.mgg> [输出目录]');
    process.exit(1);
  }
  try {
    const r = decryptQmc(input);
    const out = path.join(outDir, path.basename(input, path.extname(input)) + '.' + r.ext);
    fs.writeFileSync(out, r.buffer);
    console.log('OK: ' + out + ' (' + r.buffer.length + ' bytes, ext=' + r.ext + ')');
  } catch (e) {
    console.error('FAIL: ' + e.message);
    process.exit(1);
  }
}

// Минимальный ustar: только плоские обычные файлы. Чтение — по allowlist имён,
// поэтому архив не может записать что-то вне каталога назначения (path traversal, symlink).
import { openSync, readSync, closeSync, statSync } from 'node:fs';
import path from 'node:path';

const BLOCK = 512;
function header(name, size, mtime) {
  if (!/^[A-Za-z0-9._-]{1,99}$/.test(name)) throw Error(`tar: недопустимое имя ${name}`);
  const h = Buffer.alloc(BLOCK);
  const put = (value, offset, length) => h.write(value, offset, length, 'ascii');
  const oct = (n, len) => n.toString(8).padStart(len - 1, '0') + '\0';
  put(name, 0, 100); put(oct(0o600, 8), 100, 8); put(oct(0, 8), 108, 8); put(oct(0, 8), 116, 8);
  put(oct(size, 12), 124, 12); put(oct(Math.floor(mtime / 1000), 12), 136, 12); put('        ', 148, 8);
  put('0', 156, 1); put('ustar\u000000', 257, 8);
  let sum = 0; for (const b of h) sum += b;
  put(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8);
  return h;
}

// Генератор кусков tar-потока: файлы читаются блоками по 64 КБ, весь архив в память не грузится
export function* tarStream(files) {
  for (const file of files) {
    const st = statSync(file);
    yield header(path.basename(file), st.size, st.mtimeMs);
    const fd = openSync(file, 'r'); const buf = Buffer.alloc(65536); let left = st.size;
    try { while (left > 0) { const n = readSync(fd, buf, 0, Math.min(buf.length, left), null); if (!n) throw Error('tar: файл изменился при чтении'); left -= n; yield Buffer.from(buf.subarray(0, n)); } } finally { closeSync(fd); }
    if (st.size % BLOCK) yield Buffer.alloc(BLOCK - (st.size % BLOCK));
  }
  yield Buffer.alloc(BLOCK * 2);
}

export function untar(buffer, allowed) {
  const out = new Map(); let offset = 0;
  while (offset + BLOCK <= buffer.length) {
    const h = buffer.subarray(offset, offset + BLOCK);
    if (h.every(b => b === 0)) break;
    const name = h.subarray(0, 100).toString('ascii').replace(/\0.*$/s, '');
    const type = String.fromCharCode(h[156] || 48);
    const size = parseInt(h.subarray(124, 136).toString('ascii').replace(/\0.*$/s, '').trim(), 8);
    let sum = 0; for (let i = 0; i < BLOCK; i++) sum += i >= 148 && i < 156 ? 32 : h[i];
    if (sum !== parseInt(h.subarray(148, 156).toString('ascii'), 8)) throw Error('tar: повреждённый заголовок');
    if (type !== '0' || !allowed.includes(name) || out.has(name) || !Number.isSafeInteger(size)) throw Error(`tar: неожиданная запись ${JSON.stringify(name)}`);
    offset += BLOCK;
    if (offset + size > buffer.length) throw Error('tar: архив обрезан');
    out.set(name, buffer.subarray(offset, offset + size));
    offset += Math.ceil(size / BLOCK) * BLOCK;
  }
  return out;
}

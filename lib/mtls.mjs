// mTLS для push-агентов: второй, отдельный TLS-листенер только для /api/ingest/*.
//
// Модель (как античит, который проверяет и подпись пакета, и сертификат клиента):
//  - сертификат агента выпускает СВОЙ CA хаба (deploy/mtls/*.sh), публичные CA не доверяются;
//  - CN сертификата = UUID проверки: сертификат хоста A не подходит для отправки от имени B,
//    поэтому подменить hostname/идентичность чужого хоста больше нельзя;
//  - HMAC-подпись push_key остаётся обязательной: украденный сертификат без ключа бесполезен,
//    и наоборот (два независимых фактора);
//  - отзыв: список отпечатков SHA-256 в настройках + необязательный пин отпечатка на проверку.
// Режимы MTLS_MODE: off (по умолчанию) → optional (оба пути, миграция) → required (только mTLS).
import https from 'node:https';
import { readFileSync } from 'node:fs';
import { X509Certificate } from 'node:crypto';
import { InputError } from './probe.mjs';

export const MTLS_MODES = ['off', 'optional', 'required'];
const FP_RE = /^[A-F\d]{2}(:[A-F\d]{2}){31}$/;

// Отпечаток в формате openssl x509 -fingerprint -sha256 (AA:BB:...)
export function normalizeFingerprint(value) {
  const hex = String(value ?? '').replace(/^sha256 fingerprint=/i, '').replace(/[^a-f\d]/gi, '').toUpperCase();
  if (hex.length !== 64) throw new InputError('Отпечаток: SHA-256 (64 hex-символа).');
  return hex.match(/../g).join(':');
}

export class Mtls {
  constructor(store, { mode = 'off', port, cert, key, ca } = {}) {
    if (!MTLS_MODES.includes(mode)) throw Error('MTLS_MODE must be off, optional or required.');
    this.store = store; this.mode = mode; this.port = Number(port); this.files = { cert, key, ca }; this.server = null;
    if (mode !== 'off') {
      if (!Number.isInteger(this.port) || this.port < 0 || this.port > 65535) throw Error('Set MTLS_PORT for MTLS_MODE optional/required.');
      if (!cert || !key || !ca) throw Error('Set MTLS_CERT, MTLS_KEY and MTLS_CA for mTLS.');
    }
  }
  get enabled() { return this.mode !== 'off'; }
  revoked() { return this.store.setting('mtls_revoked', []); }
  pins() { return this.store.setting('mtls_pins', {}); }
  revoke(fingerprint) {
    const fp = normalizeFingerprint(fingerprint), list = this.revoked();
    if (!list.includes(fp)) {
      // Раньше список обрезался до 10 000 с начала — самые старые отозванные сертификаты молча оживали
      if (list.length >= 10000) throw new InputError('Список отзыва переполнен: выпустите новый CA (deploy/mtls/ca.sh) и перевыпустите сертификаты.', 409);
      list.push(fp); this.store.setSetting('mtls_revoked', list);
    }
    return fp;
  }
  pin(monitorId, fingerprint) {
    const pins = this.pins();
    if (fingerprint == null) delete pins[monitorId]; else pins[monitorId] = normalizeFingerprint(fingerprint);
    this.store.setSetting('mtls_pins', pins);
    return pins[monitorId] ?? null;
  }
  status(monitorId) { return { mode: this.mode, port: this.enabled ? this.server?.address()?.port ?? this.port : null, pinned: this.pins()[monitorId] ?? null }; }

  // Вызывается в обработчике ingest после поиска проверки. socket.swMtls ставит только наш листенер.
  check(socket, monitorId) {
    if (!socket.swMtls) {
      if (this.mode === 'required') throw new InputError('Приём только через mTLS-порт.', 403);
      return null;
    }
    // rejectUnauthorized уже отсёк сертификаты не от нашего CA; здесь — привязка к проверке
    const raw = socket.getPeerCertificate()?.raw;
    if (!socket.authorized || !raw) throw new InputError('Нужен клиентский сертификат.', 401);
    const cert = new X509Certificate(raw);
    const cn = /(?:^|\n)CN=([^\n]+)/.exec(cert.subject)?.[1];
    if (cn !== monitorId) throw new InputError('Сертификат выпущен для другой проверки.', 403);
    // keyUsage в Node — это расширенное назначение (EKU); требуем clientAuth, если EKU задан
    if (cert.keyUsage && !cert.keyUsage.includes('1.3.6.1.5.5.7.3.2')) throw new InputError('Сертификат не для clientAuth.', 403);
    const fp = cert.fingerprint256;
    if (this.revoked().includes(fp)) throw new InputError('Сертификат отозван.', 403);
    const pinned = this.pins()[monitorId];
    if (pinned && pinned !== fp) throw new InputError('Отпечаток сертификата не совпадает с закреплённым.', 403);
    return fp;
  }

  async listen(host, handler) {
    if (!this.enabled) return null;
    const read = f => readFileSync(f);
    this.server = https.createServer({
      cert: read(this.files.cert), key: read(this.files.key), ca: read(this.files.ca),
      // Без клиентского сертификата от нашего CA соединение рвётся ещё на рукопожатии
      requestCert: true, rejectUnauthorized: true, minVersion: 'TLSv1.3'
    }, handler);
    this.server.on('secureConnection', socket => { socket.swMtls = true; });
    this.server.requestTimeout = 15000; this.server.headersTimeout = 10000;
    await new Promise((resolve, reject) => { this.server.once('error', reject); this.server.listen(this.port, host, resolve); });
    return this.server;
  }
  close() { return this.server ? new Promise(r => { this.server.close(r); this.server.closeIdleConnections?.(); }) : Promise.resolve(); }
}

export const isFingerprint = v => FP_RE.test(String(v ?? ''));

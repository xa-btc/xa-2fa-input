/* Local TOTP generation using the browser's built-in cryptography. */
(function (root) {
  'use strict';

  function decodeBase32(value) {
    const text = value.replace(/[\s-]/g, '').toUpperCase();
    if (!/^[A-Z2-7]+={0,6}$/.test(text)) {
      throw new Error('Enter a Base32 2FA secret (letters A-Z and digits 2-7).');
    }
    const unpadded = text.replace(/=+$/, '');
    const remainder = unpadded.length % 8;
    if (![0, 2, 4, 5, 7].includes(remainder) ||
        (text.includes('=') && text.length % 8 !== 0)) {
      throw new Error('The Base32 secret is incomplete or has invalid padding.');
    }
    let buffer = 0;
    let bits = 0;
    const bytes = [];
    for (const char of unpadded) {
      buffer = (buffer << 5) | 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(char);
      bits += 5;
      if (bits >= 8) {
        bits -= 8;
        bytes.push((buffer >>> bits) & 255);
        buffer &= (1 << bits) - 1;
      }
    }
    if (buffer !== 0 || bytes.length === 0) {
      throw new Error('The Base32 secret has invalid trailing bits.');
    }
    return new Uint8Array(bytes);
  }

  function parse(input) {
    let secret = input.trim();
    let algorithm = 'SHA1';
    let digits = 6;
    let period = 30;
    if (/^otpauth:/i.test(secret)) {
      let uri;
      try { uri = new URL(secret); } catch { throw new Error('Invalid authenticator link.'); }
      if (uri.protocol !== 'otpauth:' || uri.hostname !== 'totp') {
        throw new Error('Only time-based (TOTP) authenticator links are supported.');
      }
      for (const name of ['secret', 'algorithm', 'digits', 'period']) {
        if (uri.searchParams.getAll(name).length > 1) throw new Error(`Duplicate ${name} in authenticator link.`);
      }
      secret = uri.searchParams.get('secret') || '';
      algorithm = (uri.searchParams.get('algorithm') ?? 'SHA1').toUpperCase();
      const digitText = uri.searchParams.get('digits') ?? '6';
      const periodText = uri.searchParams.get('period') ?? '30';
      if (!/^[68]$/.test(digitText)) throw new Error('This app supports 6-digit or 8-digit codes.');
      if (!/^\d+$/.test(periodText)) throw new Error('The code interval must be a positive whole number.');
      digits = Number(digitText);
      period = Number(periodText);
    }
    if (!['SHA1', 'SHA256', 'SHA512'].includes(algorithm)) throw new Error('Unsupported algorithm. Use SHA1, SHA256, or SHA512.');
    if (!Number.isSafeInteger(period) || period < 1) throw new Error('The code interval must be a positive whole number.');
    return { bytes: decodeBase32(secret), algorithm: algorithm.replace('SHA', 'SHA-'), digits, period };
  }

  async function generate(config, milliseconds = Date.now()) {
    if (!root.crypto?.subtle) throw new Error('Open this file in a current version of Edge, Chrome, or Firefox.');
    const counter = Math.floor(milliseconds / 1000 / config.period);
    const message = new ArrayBuffer(8);
    new DataView(message).setBigUint64(0, BigInt(counter));
    const key = await root.crypto.subtle.importKey('raw', config.bytes, { name: 'HMAC', hash: config.algorithm }, false, ['sign']);
    const digest = new Uint8Array(await root.crypto.subtle.sign('HMAC', key, message));
    const offset = digest[digest.length - 1] & 15;
    const binary = new DataView(digest.buffer).getUint32(offset) & 0x7fffffff;
    return String(binary % (10 ** config.digits)).padStart(config.digits, '0');
  }

  root.TOTP = { parse, generate };
  if (typeof module !== 'undefined') module.exports = root.TOTP;
})(globalThis);

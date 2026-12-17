// Disposable fixture envelope only; no application imports or deployed backup format.
const fs = require('node:fs');
const crypto = require('node:crypto');

const header = Buffer.from('SIM-PITR-AES256GCM-v1\n');
const limit = 128 * 1024 * 1024; // shortcut: bounded in-memory fixtures; use managed streaming backups for real data.

function read(path, maximum) {
  if (fs.lstatSync(path).isSymbolicLink()) throw new Error('symlink');
  const fd = fs.openSync(path, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size > maximum) throw new Error('size/type');
    return fs.readFileSync(fd);
  } finally { fs.closeSync(fd); }
}

let key;
try {
  if (process.argv.length !== 6) throw new Error('arguments');
  const [mode, keyPath, source, target] = process.argv.slice(2);
  key = read(keyPath, 32);
  if (key.length !== 32) throw new Error('key');
  const input = read(source, limit + header.length + 28);
  let result;
  if (mode === 'encrypt') {
    if (input.length > limit) throw new Error('size');
    const nonce = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
    cipher.setAAD(header);
    const ciphertext = Buffer.concat([cipher.update(input), cipher.final()]);
    result = Buffer.concat([header, nonce, cipher.getAuthTag(), ciphertext]);
  } else if (mode === 'decrypt') {
    const offset = header.length;
    if (input.length < offset + 28 || !input.subarray(0, offset).equals(header)) throw new Error('header');
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, input.subarray(offset, offset + 12), { authTagLength: 16 });
    decipher.setAAD(header);
    decipher.setAuthTag(input.subarray(offset + 12, offset + 28));
    // Do not publish update() bytes until final() authenticates the complete ciphertext.
    result = Buffer.concat([decipher.update(input.subarray(offset + 28)), decipher.final()]);
  } else { throw new Error('mode'); }
  const staged = target + '.' + crypto.randomBytes(12).toString('hex') + '.tmp';
  let created = false;
  try {
    const fd = fs.openSync(staged, 'wx', 0o600);
    created = true;
    try {
      fs.writeFileSync(fd, result);
      fs.fsyncSync(fd);
    } finally { fs.closeSync(fd); }
    fs.linkSync(staged, target); // Never replace an existing destination.
  } finally {
    if (created) fs.unlinkSync(staged);
  }
} catch {
  process.stderr.write('Synthetic encrypted backup refused\n');
  process.exitCode = 1;
} finally {
  if (key) key.fill(0);
}

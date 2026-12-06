import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

// agent.mjs запускается при импорте, поэтому берём чистую функцию из исходника
const src = readFileSync(new URL('../agent.mjs', import.meta.url), 'utf8');
const realFs = src.match(/^const REAL_FS = .*$/m)[0];
const fn = src.slice(src.indexOf('function linuxDisks'), src.indexOf('\n}\n', src.indexOf('function linuxDisks')) + 2);
const linuxDisks = new Function(`${realFs}\n${fn}\nreturn linuxDisks;`)();

test('диски в systemd-песочнице: корень ro, /var/tmp — bind того же устройства', () => {
  const mounts = [
    '/dev/sda1 / ext4 ro,relatime 0 0',
    '/dev/sda1 /var/tmp ext4 rw,relatime 0 0',
    '/dev/sda1 /tmp ext4 rw,relatime 0 0',
    '/dev/sda15 /boot/efi vfat ro,relatime 0 0',
    'tmpfs /run tmpfs rw 0 0',
    '/dev/loop0 /snap/core22/1 squashfs ro 0 0'
  ].join('\n');
  assert.deepEqual(linuxDisks(mounts), ['/', '/boot/efi']);
});

test('диски без песочницы: настоящие read-only тома пропускаются', () => {
  const mounts = ['/dev/vda1 / ext4 rw 0 0', '/dev/vdb1 /data xfs rw 0 0', '/dev/vdc1 /mnt/iso ext4 ro 0 0', '/dev/vdb1 /data/bind xfs rw 0 0', '/dev/vdd1 /mnt/my\\040disk ext4 rw 0 0'].join('\n');
  assert.deepEqual(linuxDisks(mounts), ['/', '/data', '/mnt/my disk']);
});

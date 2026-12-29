// Regression tests for loader validation, netsim DHCP broadcast/bounds,
// and CLI argument handling. Zero external dependencies.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { parseIntelHex, parseElf, parseMap } from './loaders.js';
import { createNetSim } from './netsim.js';

let passed = 0;
function test(name, fn) {
    fn();
    passed++;
    console.log(`ok  : ${name}`);
}

// ── loaders.js: Intel HEX ──────────────────────────────────────────────────
test('parseIntelHex: rejects odd-length record', () => {
    assert.throws(() => parseIntelHex(':00000001FF0'), /malformed hex record/);
});

test('parseIntelHex: rejects non-hex characters', () => {
    assert.throws(() => parseIntelHex(':00000001ZZ'), /malformed hex record/);
});

test('parseIntelHex: rejects length mismatch', () => {
    assert.throws(() => parseIntelHex(':0200000001FF'), /length mismatch/);
});

test('parseIntelHex: 0x05 start linear address is unsigned', () => {
    // :04 0000 05 80000001 -> checksum: (4 + 0 + 0 + 5 + 0x80 + 0 + 0 + 1) = 0x8A -> -0x8A = 0x76
    const res = parseIntelHex(':040000058000000176\n:00000001FF\n');
    assert.equal(res.entry, 0x80000001);
});

// ── loaders.js: ELF32 ──────────────────────────────────────────────────────
test('parseElf: formats 4-byte zero-padded magic in error', () => {
    const buf = new Uint8Array(52);
    buf[0] = 0x01; buf[1] = 0x02; buf[2] = 0x03; buf[3] = 0x04;
    assert.throws(() => parseElf(buf), /magic 0x01020304/);
});

test('parseElf: rejects truncated program header table', () => {
    const buf = new Uint8Array(52);
    buf.set([0x7F, 0x45, 0x4C, 0x46, 1, 1], 0);
    const dv = new DataView(buf.buffer);
    dv.setUint32(28, 52, true); // phoff = 52
    dv.setUint16(42, 32, true); // phentsize = 32
    dv.setUint16(44, 2, true);  // phnum = 2 (needs 64 bytes after offset 52)
    assert.throws(() => parseElf(buf), /program header table exceeds file length/);
});

test('parseElf: rejects PT_LOAD segment exceeding file length', () => {
    const buf = new Uint8Array(84);
    buf.set([0x7F, 0x45, 0x4C, 0x46, 1, 1], 0);
    const dv = new DataView(buf.buffer);
    dv.setUint32(28, 52, true); // phoff = 52
    dv.setUint16(42, 32, true); // phentsize = 32
    dv.setUint16(44, 1, true);  // phnum = 1
    dv.setUint32(52 + 0, 1, true);          // PT_LOAD
    dv.setUint32(52 + 4, 84, true);         // off = 84
    dv.setUint32(52 + 8, 0x08000000, true); // vaddr
    dv.setUint32(52 + 12, 0x08000000, true);// paddr
    dv.setUint32(52 + 16, 16, true);        // filesz = 16 (past EOF 84)
    assert.throws(() => parseElf(buf), /exceeds file length/);
});

// ── loaders.js: parseMap ───────────────────────────────────────────────────
test('parseMap: honors custom flashSize/ramSize', () => {
    const mapText = '0x08150000                high_flash_sym\n0x20030000                high_ram_sym\n';
    assert.equal(parseMap(mapText).length, 0);
    const syms = parseMap(mapText, 0x200000, 0x40000);
    assert.deepEqual(syms.map((s) => s.name), ['high_flash_sym', 'high_ram_sym']);
});

// ── netsim.js: DHCP broadcast & bounds ─────────────────────────────────────
test('netsim: DHCP Offer has broadcast IP 255.255.255.255 and unsigned XID log', () => {
    const logs = [];
    const sim = createNetSim({ log: (m) => logs.push(m) });
    // Ethernet(14) + IPv4(20) + UDP(8) + BOOTP(240) + DHCP opts(4) = 286
    const f = new Uint8Array(286);
    f.set([0xff, 0xff, 0xff, 0xff, 0xff, 0xff], 0);
    f.set([0x02, 0x00, 0x00, 0x00, 0x00, 0x01], 6);
    f[12] = 0x08; f[13] = 0x00; // IPv4
    f[14] = 0x45; f[23] = 17;   // UDP
    const udp = 34;
    f[udp] = 0; f[udp + 1] = 68;     // sport 68
    f[udp + 2] = 0; f[udp + 3] = 67; // dport 67
    const dhcp = udp + 8;
    f[dhcp] = 1; // BOOTREQUEST
    f[dhcp + 4] = 0xDE; f[dhcp + 5] = 0xAD; f[dhcp + 6] = 0xBE; f[dhcp + 7] = 0x01; // bit 31 set
    f.set([0x02, 0x00, 0x00, 0x00, 0x00, 0x01], dhcp + 28); // chaddr
    f.set([0x63, 0x82, 0x53, 0x63], dhcp + 236); // magic
    f.set([53, 1, 1, 0xff], dhcp + 240); // DHCP Discover

    const replies = sim.onTx(f);
    assert.equal(replies.length, 1);
    const offer = replies[0];
    // IPv4 dst addr at offset 14 + 16 = 30
    assert.deepEqual([...offer.subarray(30, 34)], [255, 255, 255, 255]);
    assert.ok(logs.some((l) => l.includes('XID=0xdeadbe01')), `expected unsigned XID in logs, got: ${logs}`);
});

test('netsim: truncated DHCP packet does not throw', () => {
    const sim = createNetSim();
    const f = new Uint8Array(60);
    f[12] = 0x08; f[13] = 0x00;
    f[14] = 0x45; f[23] = 17;
    f[34] = 0; f[35] = 68;
    f[36] = 0; f[37] = 67;
    assert.deepEqual(sim.onTx(f), []);
});

// ── cli.mjs ────────────────────────────────────────────────────────────────
test('cli.mjs: --help lists --irqs and rejects missing/non-integer args', () => {
    const help = spawnSync(process.execPath, ['cli.mjs', '--help'], { encoding: 'utf8' });
    assert.equal(help.status, 0);
    assert.ok(help.stdout.includes('--irqs'));

    const missing = spawnSync(process.execPath, ['cli.mjs', '--inst'], { encoding: 'utf8' });
    assert.equal(missing.status, 2);

    const floatInst = spawnSync(process.execPath, ['cli.mjs', 'dummy.bin', '--inst', '1.5'], { encoding: 'utf8' });
    assert.equal(floatInst.status, 2);
});

console.log(`\nHARDENING PASS (${passed} tests)`);

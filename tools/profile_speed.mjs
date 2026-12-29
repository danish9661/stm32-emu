#!/usr/bin/env node
// profile_speed.mjs — reproducible Node speed profiler for stm32-emu.
//
// Runs representative bundled firmwares with TB enabled (and optionally
// interpreter-only for A/B speedup ratios), reporting MIPS, step latency
// percentiles (p50/p95/p99), TB hit/miss/device-call counts, TB_DIAG cost
// split, hot PCs, and declined PCs.
//
// Note: Node MIPS are diagnostic only; page-side Chrome measurements remain
// the headline metric (see docs/benchmarks.md).
//
// Usage:
//   node tools/profile_speed.mjs
//   node tools/profile_speed.mjs --fw blinky,eth_http --inst 10000000 --json
//   node tools/profile_speed.mjs --fw eth_http --compare-interp --rounds 3
import { performance } from 'node:perf_hooks';
import { createSTM32F407, createNetSim, FIRMWARES } from '../index.mjs';

const args = process.argv.slice(2);
let fwList = ['blinky', 'eth_http'];
let chipOverride = null;
let budget = 8_000_000;
let stepSize = 200_000;
let rounds = 1;
let compareInterp = true;
let asJson = false;
let topN = 5;

for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--fw') fwList = String(args[++i] || '').split(',').map((s) => s.trim()).filter(Boolean);
    else if (a === '--chip') chipOverride = String(args[++i] || '').toLowerCase();
    else if (a === '--inst') budget = Math.max(1000, Number(args[++i]) | 0);
    else if (a === '--step') stepSize = Math.max(1000, Number(args[++i]) | 0);
    else if (a === '--rounds') rounds = Math.max(1, Number(args[++i]) | 0);
    else if (a === '--top') topN = Math.max(1, Number(args[++i]) | 0);
    else if (a === '--no-interp') compareInterp = false;
    else if (a === '--compare-interp') compareInterp = true;
    else if (a === '--json') asJson = true;
    else if (a === '--help' || a === '-h') {
        console.log(`Usage: node tools/profile_speed.mjs [options]
  --fw <list>         comma-separated FIRMWARES keys (default: blinky,eth_http)
  --chip <key>        override target chip for all runs (default: auto-infer)
  --inst <N>          instruction budget per run (default: 8000000)
  --step <N>          instructions per emu.step() call (default: 200000)
  --rounds <N>        repetitions per mode (median reported, default: 1)
  --top <N>           hot/declined PCs to show (default: 5)
  --no-interp         skip interpreter-only comparison run
  --json              emit machine-readable JSON`);
        process.exit(0);
    }
}

const SUFFIX_CHIP = [
    ['_f401', 'stm32f401'],
    ['_f411', 'stm32f411'],
    ['_f429', 'stm32f429'],
    ['_f407ve', 'stm32f407ve'],
    ['_f407ze', 'stm32f407ve'],
    ['_f446', 'stm32f446re'],
    ['_f412', 'stm32f412ce'],
    ['_f417', 'stm32f417ig'],
    ['_f469', 'stm32f469i'],
    ['_f413', 'stm32f413zh'],
    ['_f405', 'stm32f405rg'],
];

function resolveChipForFw(fwKey, fw) {
    if (chipOverride) return chipOverride;
    if (fw.chip) return String(fw.chip).toLowerCase();
    for (const [suf, chip] of SUFFIX_CHIP) {
        if (fwKey.includes(suf)) return chip;
    }
    if (fwKey === 'dma2d_test' || fwKey === 'ltdc_test') return 'stm32f429';
    return 'stm32f407';
}

function pct(sorted, p) {
    if (!sorted.length) return 0;
    const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
    return sorted[idx];
}

function median(arr) {
    const s = [...arr].sort((a, b) => a - b);
    const m = Math.floor(s.length / 2);
    return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
}

function topEntries(map, n) {
    if (!map || typeof map.entries !== 'function') return [];
    return [...map.entries()]
        .sort((a, b) => b[1] - a[1])
        .slice(0, n)
        .map(([pc, count]) => ({ pc: '0x' + (pc >>> 0).toString(16), count }));
}

async function runOnce(fwKey, useTb) {
    const fw = FIRMWARES[fwKey];
    if (!fw) throw new Error(`unknown firmware '${fwKey}'`);
    const chip = resolveChipForFw(fwKey, fw);
    const isEth = fwKey.startsWith('eth');
    let emu = null;
    const sim = isEth ? createNetSim() : null;
    const onTx = sim
        ? (pkt) => {
            const replies = sim.onTx(pkt);
            if (emu && replies) for (const r of replies) emu.injectFrame(r);
        }
        : undefined;

    emu = await createSTM32F407({
        firmware: fwKey,
        chip,
        enable_irqs: isEth ? false : true,
        tb: useTb,
        ...(onTx ? { onTx } : {}),
    });

    const stepMs = [];
    let remaining = budget;
    let totalInst = 0;
    let steps = 0;
    let lastInst = 0;
    let stopped = false;
    const t0 = performance.now();
    try {
        while (remaining > 0) {
            const take = Math.min(stepSize, remaining);
            const s0 = performance.now();
            const r = emu.step(take);
            stepMs.push(performance.now() - s0);
            const delta = r.instCount - lastInst;
            lastInst = r.instCount;
            totalInst = r.instCount;
            remaining -= delta > 0 ? delta : take;
            steps++;
            emu.drainUart();
            if (r.stopped) { stopped = true; break; }
        }
        const wallMs = performance.now() - t0;
        const mips = wallMs > 0 ? totalInst / (wallMs * 1000) : 0;
        stepMs.sort((a, b) => a - b);
        const tb = typeof emu.tbStats === 'function' ? emu.tbStats() : null;
        const diag = typeof emu.tbDiag === 'function' ? emu.tbDiag() : null;
        return {
            fw: fwKey,
            chip,
            mode: useTb ? 'tb' : 'interp',
            inst: totalInst,
            steps,
            stopped,
            wallMs,
            mips,
            p50Ms: pct(stepMs, 50),
            p95Ms: pct(stepMs, 95),
            p99Ms: pct(stepMs, 99),
            tb: tb ? {
                hits: tb.hits,
                fallbacks: tb.fallbacks,
                entries: tb.entries,
                translated: tb.translated,
                missRetry: tb.missRetry,
                deviceCalls: tb.deviceCalls,
                artStalls: tb.artStalls,
            } : null,
            diag: diag ? {
                probeMs: diag.probeNs,
                readMs: diag.readNs,
                metaMs: diag.metaNs,
                buildMs: diag.buildNs,
                fastMs: diag.fastNs,
                execMs: diag.execNs,
                interpMs: diag.interpNs,
                fastHit: diag.fastHit,
                cacheHit: diag.cacheHit,
                buildCalls: diag.buildCalls,
                execCalls: diag.execCalls,
                interpCalls: diag.interpCalls,
                hotPc: topEntries(diag.hitInst, topN),
                declinePc: topEntries(diag.declinePc, topN),
            } : null,
        };
    } finally {
        try { emu.close(); } catch {}
    }
}

async function profileFirmware(fwKey) {
    const tbRuns = [];
    for (let r = 0; r < rounds; r++) tbRuns.push(await runOnce(fwKey, true));
    const tbMips = median(tbRuns.map((x) => x.mips));
    const tbSample = tbRuns[tbRuns.length - 1];
    tbSample.medianMips = tbMips;

    let interpSample = null;
    if (compareInterp) {
        const iRuns = [];
        for (let r = 0; r < rounds; r++) iRuns.push(await runOnce(fwKey, false));
        interpSample = iRuns[iRuns.length - 1];
        interpSample.medianMips = median(iRuns.map((x) => x.mips));
    }
    return {
        fw: fwKey,
        chip: tbSample.chip,
        tb: tbSample,
        interp: interpSample,
        speedup: interpSample && interpSample.medianMips > 0
            ? tbSample.medianMips / interpSample.medianMips
            : null,
    };
}

const results = [];
for (const fwKey of fwList) {
    results.push(await profileFirmware(fwKey));
}

if (asJson) {
    console.log(JSON.stringify({ budget, stepSize, rounds, results }, null, 2));
} else {
    console.log(`stm32-emu speed profile (budget=${budget.toLocaleString()} inst, step=${stepSize.toLocaleString()}, rounds=${rounds})`);
    console.log('Note: Node MIPS are diagnostic only; page-side Chrome is the headline metric.\n');
    for (const r of results) {
        const t = r.tb;
        if (t.stopped && t.inst < Math.min(budget, stepSize)) {
            console.log(`[${r.fw} @ ${r.chip}] STOPPED early at ${t.inst} inst (${t.wallMs.toFixed(1)} ms)`);
            continue;
        }
        const line = [
            `[${r.fw} @ ${r.chip}]`,
            `TB: ${t.medianMips.toFixed(1)} MIPS (${t.wallMs.toFixed(1)} ms, p50=${t.p50Ms.toFixed(2)} p95=${t.p95Ms.toFixed(2)} p99=${t.p99Ms.toFixed(2)} ms)`,
        ];
        if (r.interp) {
            const flag = r.interp.medianMips > 2000 ? ' (spin-fusion bulk-charge)' : '';
            line.push(`| Interp: ${r.interp.medianMips.toFixed(1)} MIPS${flag} | Speedup: ${r.speedup.toFixed(2)}x`);
        }
        console.log(line.join(' '));
        if (t.tb) {
            console.log(`  TB stats: hits=${t.tb.hits} translated=${t.tb.translated} entries=${t.tb.entries} missRetry=${t.tb.missRetry} devCalls=${t.tb.deviceCalls} fallbacks=${t.tb.fallbacks} artStalls=${t.tb.artStalls}`);
        }
        if (t.diag) {
            const d = t.diag;
            console.log(`  TB_DIAG (ms): exec=${d.execMs.toFixed(2)} (${d.execCalls}) interp=${d.interpMs.toFixed(2)} (${d.interpCalls}) probe=${d.probeMs.toFixed(2)} read=${d.readMs.toFixed(2)} meta=${d.metaMs.toFixed(2)} build=${d.buildMs.toFixed(2)} (${d.buildCalls}) fast=${d.fastMs.toFixed(2)} (fastHit=${d.fastHit}, cacheHit=${d.cacheHit})`);
            if (d.hotPc.length) console.log(`  Top hot PCs (by inst): ${d.hotPc.map((x) => `${x.pc}:${x.count}`).join(' ')}`);
            if (d.declinePc.length) console.log(`  Top declined PCs:      ${d.declinePc.map((x) => `${x.pc}:${x.count}`).join(' ')}`);
        }
    }
}

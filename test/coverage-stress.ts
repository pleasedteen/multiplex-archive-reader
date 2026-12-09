/*
 * Heavy randomized stress for CoverageTracker against a reference boolean
 * array. Models an 80 MiB positional upload with shuffled blocks and many
 * overlapping retransmissions; checks coveredBytes/overlap accounting after
 * every operation. Run: node dist/test/coverage-stress.js
 */
import { CoverageTracker } from '../src/coverage';

const MiB = 1024 * 1024;
const total = 80 * MiB;
const t = new CoverageTracker(total);
const ref = new Uint8Array(total);
const rnd = mulberry(20261209);

let ops = 0;
let covered = 0;
let mismatch = false;

function mulberry(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let x = Math.imul(a ^ (a >>> 15), 1 | a);
    x = (x + Math.imul(x ^ (x >>> 7), 61 | x)) ^ x;
    return ((x ^ (x >>> 14)) >>> 0) / 4294967296;
  };
}

function apply(offset: number, length: number): void {
  // reference accounting
  let fresh = 0;
  let overlap = 0;
  for (let i = offset; i < offset + length; i += 1) {
    if (ref[i]) overlap += 1;
    else {
      ref[i] = 1;
      fresh += 1;
    }
  }
  covered += fresh;
  const r = t.add(offset, length);
  if (r.newlyCovered !== fresh) {
    mismatch = true;
    console.error(`fresh mismatch at op ${ops} off=${offset} len=${length}: got ${r.newlyCovered} want ${fresh}`);
    process.exit(1);
  }
  const ovBytes = r.overlaps.reduce((a, o) => a + o.length, 0);
  if (ovBytes !== overlap) {
    mismatch = true;
    console.error(`overlap mismatch at op ${ops}: got ${ovBytes} want ${overlap}`);
    process.exit(1);
  }
  if (t.coveredBytes !== covered) {
    mismatch = true;
    console.error(`covered mismatch: got ${t.coveredBytes} want ${covered}`);
    process.exit(1);
  }
  ops += 1;
}

// 1. shuffled full-body partition (128 KiB..1 MiB blocks)
const blocks: Array<[number, number]> = [];
{
  let off = 0;
  while (off < total) {
    const n = Math.min(total - off, 128 * 1024 + Math.floor(rnd() * (1024 * 1024 - 128 * 1024)));
    blocks.push([off, n]);
    off += n;
  }
}
for (let i = blocks.length - 1; i > 0; i -= 1) {
  const j = Math.floor(rnd() * (i + 1));
  [blocks[i], blocks[j]] = [blocks[j], blocks[i]];
}
for (const [off, n] of blocks) apply(off, n);

if (t.coveredBytes !== total || !t.isComplete) {
  console.error('not complete after full partition');
  process.exit(1);
}

// 2. 200k random overlapping retransmissions over the fully covered body:
//    every op must report zero new bytes and full overlap.
for (let k = 0; k < 200_000; k += 1) {
  const len = 1 + Math.floor(rnd() * 4096);
  const off = Math.floor(rnd() * (total - len));
  const r = t.add(off, len);
  if (r.newlyCovered !== 0 || r.overlaps.reduce((a, o) => a + o.length, 0) !== len) {
    mismatch = true;
    console.error(`resend accounting broken at k=${k} off=${off} len=${len}`);
    process.exit(1);
  }
  ops += 1;
}

// 3. isCovered spot checks
for (let k = 0; k < 1000; k += 1) {
  const len = 1 + Math.floor(rnd() * 8192);
  const off = Math.floor(rnd() * (total - len));
  if (!t.isCovered(off, len)) {
    mismatch = true;
    console.error(`isCovered false on fully covered range off=${off} len=${len}`);
    process.exit(1);
  }
}

// 4. fresh tracker: block-aligned and unaligned partial writes fill exactly
{
  const c = new CoverageTracker(10_000);
  c.add(0, 4096);
  c.add(8192, 1808);
  const r = c.add(4096, 4096); // fills block 1 fully + touches nothing else
  if (r.newlyCovered !== 4096 || c.coveredBytes !== 10_000 || !c.isComplete) {
    console.error('aligned fill failed', r);
    process.exit(1);
  }
}

const mem = process.memoryUsage();
console.log(
  `ops=${ops} covered=${t.coveredBytes}/${total} complete=${t.isComplete} mismatch=${mismatch} ` +
    `rss=${(mem.rss / MiB).toFixed(1)}MiB heapUsed=${(mem.heapUsed / MiB).toFixed(1)}MiB`,
);
if (mismatch) process.exit(1);
console.log('coverage stress passed');

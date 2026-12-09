/* Quick standalone sanity check for CoverageTracker (not part of the suite). */
import { CoverageTracker } from '../src/coverage';

let failures = 0;
function assert(cond: boolean, msg: string): void {
  if (!cond) {
    failures += 1;
    console.error('FAIL:', msg);
  } else {
    console.log('ok  :', msg);
  }
}

// 1. Out-of-order non-overlapping writes across block boundaries.
{
  const t = new CoverageTracker(10000);
  let r = t.add(5000, 1000); // [5000,6000)
  assert(r.newlyCovered === 1000 && r.overlaps.length === 0, 'first write all fresh');
  r = t.add(0, 5000); // [0,5000), touches block 0 fully + partial block1
  assert(r.newlyCovered === 5000 && r.overlaps.length === 0, 'second write fresh, adjacency merges');
  r = t.add(4096, 2000); // overlaps [4096,6000), fresh [6000,6096)
  assert(r.newlyCovered === 96, `overlap+fresh newlyCovered=96 got ${r.newlyCovered}`);
  const ovBytes = r.overlaps.reduce((a, o) => a + o.length, 0);
  assert(ovBytes === 1904, `overlap bytes=1904 got ${ovBytes}`);
  // overlap positions map correctly: [4096,5000) and [5000,6000)
  const total = r.overlaps.reduce((a, o) => a + o.length, 0);
  const first = r.overlaps[0];
  assert(first.fileStart === 4096 && first.writeRel === 0, `first overlap at 4096 rel 0 got ${JSON.stringify(first)}`);
  void total;
  assert(t.coveredBytes === 6096, `covered=6096 got ${t.coveredBytes}`);
  assert(!t.isComplete, 'not complete yet');
  r = t.add(6096, 10000 - 6096);
  assert(r.newlyCovered === 3904 && t.isComplete, 'final fill completes coverage');
}

// 2. Identical retransmission: zero new bytes, full overlap.
{
  const t = new CoverageTracker(4096);
  t.add(0, 4096);
  const r = t.add(100, 500);
  assert(r.newlyCovered === 0, 'resend adds no progress');
  assert(r.overlaps.length === 1 && r.overlaps[0].length === 500, 'resend fully overlaps');
  assert(t.coveredBytes === 4096 && t.isComplete, 'still fully covered');
}

// 3. Many tiny adjacent partial writes eventually fill a block.
{
  const t = new CoverageTracker(4096);
  let fresh = 0;
  for (let off = 0; off < 4096; off += 7) {
    const n = Math.min(7, 4096 - off);
    fresh += t.add(off, n).newlyCovered;
  }
  assert(fresh === 4096, `7-byte steps fill block (fresh=${fresh})`);
  assert(t.isComplete, 'block promoted to full via partials');
}

// 4. Reverse order writes in the last (short) block.
{
  const t = new CoverageTracker(4096 + 100);
  t.add(4096 + 50, 50);
  t.add(4096, 50);
  assert(t.coveredBytes === 100 && !t.isComplete, 'short block partial intervals');
  t.add(0, 4096);
  assert(t.isComplete, 'short block + full block completes');
}

// 5. isCovered semantics.
{
  const t = new CoverageTracker(8192);
  t.add(100, 100);
  assert(t.isCovered(150, 10), 'inside covered range');
  assert(!t.isCovered(150, 60), 'extends past covered range');
  t.add(0, 8192);
  assert(t.isCovered(0, 8192), 'whole range covered');
}

// 6. Bounds.
{
  const t = new CoverageTracker(10);
  let threw = false;
  try {
    t.add(9, 2);
  } catch {
    threw = true;
  }
  assert(threw, 'out-of-bounds write rejected');
}

if (failures > 0) {
  console.error(`${failures} assertion(s) failed`);
  process.exit(1);
}
console.log('all coverage checks passed');

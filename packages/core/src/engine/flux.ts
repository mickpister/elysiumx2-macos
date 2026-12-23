import { getPair } from "./pairs.js";
import type { Element, GridCell, PairMap } from "./types.js";
import { cellKey } from "./types.js";

export function hyperFlux(
  cellState: number[],
  coupling: number[][],
  maxIter = 50,
  tol = 1e-6,
): { state: number[]; iterations: number; delta: number } {
  const x0 = [...cellState];
  let x = [...cellState];
  const n = x.length;
  let it = 0;
  let delta = 0;
  for (it = 1; it <= maxIter; it++) {
    const y: number[] = [];
    for (let i = 0; i < n; i++) {
      let wsum = 0;
      let acc = 0;
      for (let j = 0; j < n; j++) {
        if (j === i) continue;
        wsum += Math.abs(coupling[i][j]);
        acc += coupling[i][j] * x[j];
      }
      const neigh = wsum > 0 ? acc / wsum : x[i];
      y.push(0.5 * x0[i] + 0.25 * x[i] + 0.25 * neigh);
    }
    delta = Math.max(...x.map((v, i) => Math.abs(v - y[i])));
    x = y;
    if (delta < tol) break;
  }
  return { state: x, iterations: it, delta };
}

export function fluxConverged(delta: number, tol = 1e-6): boolean {
  return delta < tol;
}

export function cellCoupling(cells: Map<string, GridCell>, _elementsById: Map<string, Element>, pairs: PairMap): number[][] {
  const keys: Array<[number, number]> = [];
  for (let s = 0; s < 5; s++) for (let d = 0; d < 5; d++) keys.push([s, d]);
  const m = Array.from({ length: 25 }, () => Array(25).fill(0));
  for (let i = 0; i < 25; i++) {
    for (let j = 0; j < 25; j++) {
      if (i === j) {
        m[i][j] = 1;
        continue;
      }
      const ci = keys[i];
      const cj = keys[j];
      const aIds = cells.get(cellKey(ci[0], ci[1]))!.elements;
      const bIds = cells.get(cellKey(cj[0], cj[1]))!.elements;
      const vals: number[] = [];
      for (const x of aIds) {
        for (const y of bIds) {
          const p = getPair(pairs, x, y);
          if (p) vals.push(p.correlation - p.conflict);
        }
      }
      const cross = vals.length ? vals.reduce((a, b) => a + b, 0) / vals.length : 0;
      let struct = ci[0] === cj[0] ? 0.15 : ci[1] === cj[1] ? 0.1 : 0;
      const stageDist = Math.abs(ci[0] - cj[0]);
      if (stageDist === 1 || stageDist === 4) struct += 0.05;
      m[i][j] = cross + struct;
    }
  }
  return m;
}

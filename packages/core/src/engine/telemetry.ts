import { roundTo } from "./constants.js";
import type { GridCellView } from "./render.js";

export function hashStr(text: string): number {
  let h = 2166136261;
  for (let i = 0; i < text.length; i++) h = Math.imul(h ^ text.charCodeAt(i), 16777619);
  return h >>> 0;
}

export function mulberry32(seed: number): () => number {
  let t = seed >>> 0;
  return () => {
    t += 0x6d2b79f5;
    let r = Math.imul(t ^ (t >>> 15), 1 | t);
    r ^= r + Math.imul(r ^ (r >>> 7), 61 | r);
    return ((r ^ (r >>> 14)) >>> 0) / 4294967296;
  };
}

export interface GridTelemetryNode {
  id: string;
  weight: number;
  jitter: number;
}

export function gridTelemetry(grid: GridCellView[], inquiry: string): {
  seed: number;
  nodes: GridTelemetryNode[];
  edges: Array<{ a: string; b: string; weight: number }>;
} {
  const seed = hashStr(inquiry);
  const rand = mulberry32(seed);
  const nodes = grid.map((cell) => {
    const live = cell.correlation * (1 - 0.4 * cell.disparity) * Math.min(1, cell.mass || 0);
    return {
      id: cell.cell,
      weight: roundTo(live),
      jitter: roundTo(rand() * 0.02),
    };
  });
  const edges: Array<{ a: string; b: string; weight: number }> = [];
  for (let i = 0; i < grid.length; i++) {
    for (let j = i + 1; j < grid.length; j++) {
      const sameStage = grid[i].stage === grid[j].stage;
      const sameDim = grid[i].dimension === grid[j].dimension;
      if (!sameStage && !sameDim) continue;
      const weight = roundTo((nodes[i].weight + nodes[j].weight) / 2);
      if (weight > 0) edges.push({ a: grid[i].cell, b: grid[j].cell, weight });
    }
  }
  return { seed, nodes, edges };
}

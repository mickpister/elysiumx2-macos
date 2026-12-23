import { DIMENSIONS, STAGES, roundTo } from "./constants.js";

export interface GridCellView {
  cell: string;
  stage: string;
  dimension: string;
  correlation: number;
  disparity: number;
  mass: number;
}

export interface HeatmapRender {
  cells: Array<GridCellView & { x: number; y: number; fill: string }>;
  pentagon: Array<{ stage: string; x: number; y: number; score: number }>;
  svg: string;
}

function heat(value: number): string {
  const v = Math.max(0, Math.min(1, value));
  const r = Math.round(20 + 180 * v);
  const g = Math.round(40 + 80 * (1 - v));
  const b = Math.round(70 + 140 * (1 - v));
  return `rgb(${r},${g},${b})`;
}

export function renderHeatmap(
  grid: GridCellView[],
  stageScores: Record<string, number> = {},
): HeatmapRender {
  const cells = grid.map((c, i) => {
    const s = STAGES.indexOf(c.stage as (typeof STAGES)[number]);
    const d = DIMENSIONS.indexOf(c.dimension as (typeof DIMENSIONS)[number]);
    const col = s >= 0 ? s : i % 5;
    const row = d >= 0 ? d : Math.floor(i / 5);
    return {
      ...c,
      x: 40 + col * 56,
      y: 40 + row * 56,
      fill: heat(c.correlation * (1 - 0.5 * c.disparity) * Math.min(1, c.mass || 0.2)),
    };
  });
  const pentagon = STAGES.map((stage, i) => {
    const angle = -Math.PI / 2 + (i * 2 * Math.PI) / 5;
    const score = stageScores[stage] || 0;
    const radius = 70 + 40 * score;
    return {
      stage,
      x: roundTo(160 + radius * Math.cos(angle), 2),
      y: roundTo(360 + radius * Math.sin(angle), 2),
      score: roundTo(score),
    };
  });
  const rects = cells
    .map(
      (c) =>
        `<rect x="${c.x}" y="${c.y}" width="50" height="50" fill="${c.fill}"><title>${c.cell} corr ${c.correlation}</title></rect>`,
    )
    .join("");
  const points = pentagon.map((p) => `${p.x},${p.y}`).join(" ");
  const labels = pentagon
    .map((p) => `<text x="${p.x}" y="${p.y}" fill="#e8eefc" font-size="10" text-anchor="middle">${p.stage}</text>`)
    .join("");
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 340 480" width="340" height="480">${rects}<polygon points="${points}" fill="none" stroke="#8ec8ff" stroke-width="2"/>${labels}</svg>`;
  return { cells, pentagon, svg };
}

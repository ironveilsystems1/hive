// make-map.mjs -- hive/static/map.js, the dotted world map (2.0).
//   npm i world-atlas topojson-client d3-geo i18n-iso-countries && node tools/make-map.mjs > hive/static/map.js
// Shapes: Natural Earth, public domain (packaged by world-atlas). Run by a developer, never on a Hive.
import { createRequire } from "node:module";
const require = createRequire(process.cwd() + "/");
const topo = require("topojson-client"), iso = require("i18n-iso-countries");
const { geoNaturalEarth1, geoContains, geoBounds, geoCentroid, geoArea } = require("d3-geo");
const world = require("world-atlas/countries-50m.json");
const feats = topo.feature(world, world.objects.countries).features.filter(f => f.id !== "010");
const W = 1000, H = 470, STEP = 5.6, K = W / 5.48, CX = W / 2, CY = 262;
const proj = geoNaturalEarth1().scale(K).translate([CX, CY]).precision(0);
const cc = f => iso.numericToAlpha2(f.id) || "--";
const box = feats.map(f => ({ f, b: geoBounds(f) }));
const inBox = (p, b) => p[1] >= b[0][1] && p[1] <= b[1][1] && (b[0][0] <= b[1][0] ? p[0] >= b[0][0] && p[0] <= b[1][0] : p[0] >= b[0][0] || p[0] <= b[1][0]);
const rows = []; let n = 0;
for (let r = 0; r * STEP * 0.866 < H; r++) {
  let line = "", run = 0, last = null;
  const y = STEP / 2 + r * STEP * 0.866, put = () => { if (last !== null) line += (last === "." ? "" : last) + run + ","; };
  for (let c = 0; c * STEP < W; c++) {
    const p = proj.invert([STEP / 2 + c * STEP + (r % 2) * STEP / 2, y]);
    let v = ".";
    if (p && Math.abs(p[0]) <= 180 && Math.abs(p[1]) <= 84) { const h = box.find(o => inBox(p, o.b) && geoContains(o.f, p)); if (h) { v = cc(h.f); n++; } }
    if (v === last) run++; else { put(); last = v; run = 1; }
  }
  if (last !== ".") put();
  rows.push(line.replace(/,$/, ""));
}
const mid = {};
for (const f of feats) {
  let g = f;
  if (f.geometry.type === "MultiPolygon") { const ps = f.geometry.coordinates.map(c => ({ type: "Polygon", coordinates: c })); g = ps.sort((a, b) => geoArea(b) - geoArea(a))[0]; }
  if (cc(f) !== "--") mid[cc(f)] = geoCentroid(g).map(x => Math.round(x * 10) / 10);
}
console.log(`/* Written by tools/make-map.mjs from Natural Earth (public domain). Each row: runs of dots,\n   "12" twelve of sea, "US8" eight of the United States. */`);
console.log("window.HIVE_MAP = " + JSON.stringify({ w: W, h: H, step: STEP, k: +K.toFixed(4), cx: CX, cy: CY, rows, mid }) + ";");
process.stderr.write(n + " land dots\n");

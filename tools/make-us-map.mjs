// make-us-map.mjs -- hive/static/map-us.js, the United States in dots, state by state (2.18).
//   npm i us-atlas topojson-client d3-geo && node tools/make-us-map.mjs > hive/static/map-us.js
// Shapes: U.S. Census Bureau, public domain (packaged by us-atlas). Same projection and
// numbers as tools/make-map.mjs, so both maps put a place on the same spot. Run by a developer.
import { createRequire } from "node:module";
const require = createRequire(process.cwd() + "/");
const topo = require("topojson-client"), us = require("us-atlas/states-10m.json"), { geoNaturalEarth1, geoContains, geoBounds } = require("d3-geo");
const FIPS = "01AL02AK04AZ05AR06CA08CO09CT10DE11DC12FL13GA15HI16ID17IL18IN19IA20KS21KY22LA23ME24MD25MA26MI27MN28MS29MO30MT31NE32NV33NH34NJ35NM36NY37NC38ND39OH40OK41OR42PA44RI45SC46SD47TN48TX49UT50VT51VA53WA54WV55WI56WY".match(/\d\d[A-Z]{2}/g);
const code = Object.fromEntries(FIPS.map(x => [x.slice(0, 2), x.slice(2)]));
const box = topo.feature(us, us.objects.states).features.filter(f => code[f.id] && !["AK", "HI"].includes(code[f.id])).map(f => ({ s: code[f.id], f, b: geoBounds(f) }));
const W = 1000, K = W / 5.48, STEP = 1.35, proj = geoNaturalEarth1().scale(K).translate([W / 2, 262]).precision(0);
const c = [[-125, 49.5], [-66, 49.5], [-125, 24], [-66, 24], [-95, 49.5], [-95, 24]].map(proj), xs = c.map(p => p[0]), ys = c.map(p => p[1]);
const X0 = Math.min(...xs) - 2, X1 = Math.max(...xs) + 2, Y0 = Math.min(...ys) - 2, Y1 = Math.max(...ys) + 2, rows = [];
for (let r = 0; Y0 + r * STEP * 0.866 < Y1; r++) {
  let line = "", run = 0, last = null; const put = () => { if (last !== null) line += last + run + ","; };
  for (let i = 0; X0 + i * STEP < X1; i++) {
    const p = proj.invert([X0 + i * STEP + (r % 2) * STEP / 2, Y0 + r * STEP * 0.866]);
    const h = p && box.find(o => p[0] >= o.b[0][0] && p[0] <= o.b[1][0] && p[1] >= o.b[0][1] && p[1] <= o.b[1][1] && geoContains(o.f, p)), v = h ? h.s : "";
    if (v === last) run++; else { put(); last = v; run = 1; }
  }
  if (last) put();
  rows.push(line.replace(/,$/, ""));
}
const q = x => +x.toFixed(2);
console.log("/* Written by tools/make-us-map.mjs from U.S. Census Bureau shapes (public domain). Rows as in map.js, by state. */");
console.log("window.HIVE_MAP_US = " + JSON.stringify({ x: q(X0), y: q(Y0), w: q(X1 - X0), h: q(Y1 - Y0), step: STEP, rows }) + ";");

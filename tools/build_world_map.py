#!/usr/bin/env python3
"""Generate world.js for the Skynet dashboard.

Builds a compact SVG world map from Natural Earth TopoJSON:
  - base shapes: world-atlas countries-110m.json (173 countries)
  - small countries missing from 110m: taken from countries-50m.json
  - each country gets a path in a 1000x500 Web Mercator viewBox (cropped to 60S..84N,
    so the frame is filled and northern continents are enlarged) plus a rough
    centroid for bubble markers.

Antimeridian handling: rings that wrap +/-180 are unwrapped to a continuous
longitude range and clipped with Sutherland-Hodgman against lon=180 and lon=-180,
so Russia/Fiji/Kiribati do not draw chords across the map.

Usage: python3 tools/build_world_map.py > world.js   (or pass an output path)
Requires network access to jsdelivr + GitHub raw (build-time only; the page loads
nothing external).
"""
import json
import math
import sys
import urllib.request

ATLAS = "https://cdn.jsdelivr.net/npm/world-atlas@2/"
ISO_URL = "https://raw.githubusercontent.com/lukes/ISO-3166-Countries-with-Regional-Codes/master/all/all.json"
W, H = 1000, 500
# Web Mercator, cropped to 60S..84N: fills the frame (no empty southern band) and gives
# the northern continents ~30% more vertical space than a full -90..90 equirectangular map.
LAT_S, LAT_N = -60.0, 84.0


def _merc_y(lat):
    lat = max(-85.0, min(85.0, lat))
    r = math.radians(lat)
    return math.log(math.tan(math.pi / 4 + r / 2))


_Y_N, _Y_S = _merc_y(LAT_N), _merc_y(LAT_S)


def fetch(url):
    with urllib.request.urlopen(url, timeout=90) as r:
        return r.read()


def iso_map():
    data = json.loads(fetch(ISO_URL))
    out = {}
    for c in data:
        code = str(c.get("country-code", ""))
        if code.isdigit():
            out[str(int(code))] = c["alpha-2"]
    return out


def decode_topo(topo):
    tr = topo["transform"]
    sx, sy = tr["scale"]
    tx, ty = tr["translate"]
    arcs = []
    for arc in topo["arcs"]:
        x = y = 0
        pts = []
        for dx, dy in arc:
            x += dx
            y += dy
            pts.append((x * sx + tx, y * sy + ty))
        arcs.append(pts)
    return arcs


def stitch_ring(arcs, ids):
    out = []
    for k in ids:
        pts = arcs[k] if k >= 0 else list(reversed(arcs[-k - 1]))
        out.extend(pts if not out else pts[1:])
    return out


def unwrap_lons(ring):
    """Remove +/-360 jumps so a ring crossing the antimeridian stays continuous."""
    out = []
    prev = None
    for lon, lat in ring:
        if prev is not None:
            while lon - prev > 180:
                lon -= 360
            while lon - prev < -180:
                lon += 360
        out.append((lon, lat))
        prev = lon
    return out


def clip_halfplane(poly, boundary, ge):
    """Sutherland-Hodgman against the vertical line lon=boundary (keep >= or <=)."""
    def inside(pt):
        return pt[0] >= boundary if ge else pt[0] <= boundary

    def intersect(a, b):
        (x1, y1), (x2, y2) = a, b
        if x1 == x2:
            return (boundary, y1)
        t = (boundary - x1) / (x2 - x1)
        return (boundary, y1 + t * (y2 - y1))

    out = []
    for i in range(len(poly)):
        cur, prv = poly[i], poly[i - 1]
        cin, pin = inside(cur), inside(prv)
        if cin:
            if not pin:
                out.append(intersect(prv, cur))
            out.append(cur)
        elif pin:
            out.append(intersect(prv, cur))
    return out


def clip_window(poly, lo, hi):
    """Clip a polygon ring to lo <= lon <= hi (both boundaries)."""
    out = clip_halfplane(poly, lo, True)
    if len(out) < 3:
        return []
    out = clip_halfplane(out, hi, False)
    return out if len(out) >= 3 else []


def ring_area(ring):
    s = 0.0
    for i in range(len(ring)):
        x1, y1 = ring[i - 1]
        x2, y2 = ring[i]
        s += x1 * y2 - x2 * y1
    return abs(s) / 2


def proj(lon, lat):
    x = (lon + 180) / 360 * W
    y = (_Y_N - _merc_y(lat)) / (_Y_N - _Y_S) * H
    return (round(x, 1), round(y, 1))


def split_antimeridian(ring):
    """Return ring parts (list of lon/lat rings) that don't cross the antimeridian."""
    if len(ring) < 4:
        return []
    if ring[0] != ring[-1]:
        ring = ring + [ring[0]]
    r = unwrap_lons(ring)
    lons = [p[0] for p in r]
    if max(lons) <= 180 and min(lons) >= -180:
        return [r]
    parts = []
    for lo, hi, shift in ((-180, 180, 0), (180, 540, -360), (-540, -180, 360)):
        c = clip_window(r, lo, hi)
        if len(c) >= 4 and ring_area(c) > 1e-6:
            parts.append([(lon + shift, lat) for lon, lat in c])
    return parts


def country_shapes(topo, numeric_to_a2):
    arcs = decode_topo(topo)
    res = {}
    for g in topo["objects"]["countries"]["geometries"]:
        gid = str(g.get("id", ""))
        if not gid.lstrip("-").isdigit():
            continue
        cc = numeric_to_a2.get(str(int(gid)))
        if not cc or cc == "AQ":
            continue
        polys = g["arcs"] if g["type"] == "MultiPolygon" else [g["arcs"]]
        subs = []
        best_area = -1.0
        best_center = None
        for poly in polys:
            for ring_ids in poly:
                ring = stitch_ring(arcs, ring_ids)
                if len(ring) < 3:
                    continue
                for part in split_antimeridian(ring):
                    pts = [proj(lon, lat) for lon, lat in part]
                    xs = [p[0] for p in pts]
                    ys = [p[1] for p in pts]
                    subs.append("M" + " ".join(f"{x:g},{y:g}" for x, y in pts) + "Z")
                    area = (max(xs) - min(xs)) * (max(ys) - min(ys))
                    if area > best_area:
                        best_area = area
                        best_center = [round((max(xs) + min(xs)) / 2, 1), round((max(ys) + min(ys)) / 2, 1)]
        if subs:
            res[cc] = ("".join(subs), best_center)
    return res


def main(out_path=None):
    numeric_to_a2 = iso_map()
    base = country_shapes(json.loads(fetch(ATLAS + "countries-110m.json")), numeric_to_a2)
    fine = country_shapes(json.loads(fetch(ATLAS + "countries-50m.json")), numeric_to_a2)
    paths = {cc: v[0] for cc, v in base.items()}
    centers = {cc: v[1] for cc, v in base.items()}
    for cc, (path, cen) in fine.items():
        if cc not in paths:
            paths[cc] = path
            centers[cc] = cen
    js = (
        "const WORLD = {\n  width: 1000, height: 500,\n  paths: {\n"
        + ",\n".join(f'    "{k}": "{v}"' for k, v in sorted(paths.items()))
        + "\n  },\n  centers: {\n"
        + ",\n".join(f'    "{k}": [{v[0]}, {v[1]}]' for k, v in sorted(centers.items()) if v)
        + "\n  }\n};\n"
    )
    if out_path:
        with open(out_path, "w") as f:
            f.write(js)
    else:
        sys.stdout.write(js)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)

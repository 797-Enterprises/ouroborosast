"""Generate docs/assets/logo.svg: a tapered snake ring swallowing its tail around a small AST.

python3 docs/assets/make_logo.py docs/assets/logo.svg
"""

import math
import sys

C, R = 256.0, 168.0
NECK = -62.0  # angle where the head starts; the head extends counter-clockwise from here
TAIL_TIP = 274.0  # clockwise angle where the tail ends (= -86, inside the mouth)
INK = "#1e1b4b"


def pt(theta_deg: float, r: float) -> tuple[float, float]:
    t = math.radians(theta_deg)
    return C + r * math.cos(t), C + r * math.sin(t)


def local(x: float, y: float) -> tuple[float, float]:
    """Head frame: x = arc length forward from the neck (counter-clockwise), y = radial offset."""
    s = 1.1  # head scale
    return pt(NECK - math.degrees(x * s / R), R + y * s)


def catmull(points: list[tuple[float, float]], per: int = 12) -> list[tuple[float, float]]:
    out = []
    p = [points[0], *points, points[-1]]
    for i in range(1, len(p) - 2):
        p0, p1, p2, p3 = p[i - 1], p[i], p[i + 1], p[i + 2]
        for k in range(per):
            t = k / per
            out.append(
                tuple(
                    0.5
                    * (
                        2 * p1[j]
                        + (-p0[j] + p2[j]) * t
                        + (2 * p0[j] - 5 * p1[j] + 4 * p2[j] - p3[j]) * t * t
                        + (-p0[j] + 3 * p1[j] - 3 * p2[j] + p3[j]) * t**3
                    )
                    for j in range(2)
                )
            )
    out.append(points[-1])
    return out


def poly(pts: list[tuple[float, float]], close: bool = True) -> str:
    d = f"M{pts[0][0]:.1f},{pts[0][1]:.1f}" + "".join(f"L{x:.1f},{y:.1f}" for x, y in pts[1:])
    return d + ("Z" if close else "")


def body_w(t: float) -> float:
    if t <= 70:
        return 50.0
    return 50.0 - (50.0 - 7.0) * ((t - 70) / (TAIL_TIP - 70)) ** 1.25


def body_path() -> tuple[str, list[tuple[float, float]], list[tuple[float, float]]]:
    th = [NECK - 4 + (TAIL_TIP - NECK + 4) * i / 900 for i in range(901)]
    outer = [pt(t, R + body_w(t) / 2) for t in th]
    inner = [pt(t, R - body_w(t) / 2) for t in th]
    tip = pt(TAIL_TIP + 1.6, R)  # pointed tail
    d = poly([*outer, tip, *reversed(inner)])
    return d, outer, inner


# Head outline in the local frame, nose forward. Lower jaw (inner side, y<0) and upper jaw
# (outer side, y>0) meet at the throat; the V between them is the open mouth.
lower = [(-6, -25), (10, -30), (30, -32), (48, -25), (62, -14), (70, -7)]
upper = [(73, 9), (66, 19), (50, 30), (30, 36), (10, 33), (-6, 25)]
throat = (40, -1)
lower_pts = [local(*p) for p in catmull(lower)]
upper_pts = [local(*p) for p in catmull(upper)]
head = poly([*lower_pts, local(*throat), *upper_pts])
head_edge = poly([*lower_pts, local(*throat), *upper_pts], close=False)
eye = local(46, 17)
nostril = local(64, 12)

body, outer, inner = body_path()
spine = [pt(t, R + 2) for t in [NECK + 10 + (200 - NECK) * i / 300 for i in range(301)]]

nodes = {"root": (256, 178), "l": (198, 258), "r": (314, 258), "rl": (274, 336), "rr": (354, 336)}
edges = [("root", "l"), ("root", "r"), ("r", "rl"), ("r", "rr")]
colors = {"root": "#8b5cf6", "l": "#06b6d4", "r": "#06b6d4", "rl": "#10b981", "rr": "#f59e0b"}
radii = {"root": 21, "l": 18, "r": 18, "rl": 16, "rr": 16}

svg = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="36 36 440 440" width="440" height="440" role="img" aria-labelledby="t">
  <title id="t">OuroborosAST</title>
  <defs>
    <linearGradient id="g" x1="430" y1="60" x2="80" y2="450" gradientUnits="userSpaceOnUse">
      <stop offset="0" stop-color="#7c3aed"/>
      <stop offset="0.5" stop-color="#06b6d4"/>
      <stop offset="1" stop-color="#10b981"/>
    </linearGradient>
  </defs>
  <path d="{body}" fill="url(#g)" stroke="{INK}" stroke-width="3" stroke-linejoin="round"/>
  <path d="{poly(spine, close=False)}" fill="none" stroke="#ffffff" stroke-opacity="0.22" stroke-width="5" stroke-linecap="round" stroke-dasharray="9 15"/>
  <path d="{head}" fill="url(#g)"/>
  <path d="{head_edge}" fill="none" stroke="{INK}" stroke-width="3" stroke-linejoin="round" stroke-linecap="round"/>
  <circle cx="{eye[0]:.1f}" cy="{eye[1]:.1f}" r="7" fill="#f8fafc" stroke="{INK}" stroke-width="2"/>
  <circle cx="{eye[0]:.1f}" cy="{eye[1]:.1f}" r="3.4" fill="{INK}"/>
  <circle cx="{nostril[0]:.1f}" cy="{nostril[1]:.1f}" r="2" fill="{INK}"/>
  <g stroke="#64748b" stroke-width="9" stroke-linecap="round">
{chr(10).join(f'    <line x1="{nodes[a][0]}" y1="{nodes[a][1]}" x2="{nodes[b][0]}" y2="{nodes[b][1]}"/>' for a, b in edges)}
  </g>
  <g stroke="#64748b" stroke-width="6">
{chr(10).join(f'    <circle cx="{x}" cy="{y}" r="{radii[k]}" fill="{colors[k]}"/>' for k, (x, y) in nodes.items())}
  </g>
</svg>
"""
with open(sys.argv[1], "w") as f:
    f.write(svg)

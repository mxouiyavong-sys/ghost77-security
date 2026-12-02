"""Render 64x64 SVG icons + 1200x630 OG PNGs for the five services from one shape spec. $0, local Pillow.
© 2026 M.X."""
import os
import sys

from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from ghost77_services.catalog import SERVICES  # noqa: E402

BG, PANEL, FG = "#07070c", "#11111c", "#e5e7eb"
# shapes: ("rect",x,y,w,h,r,mode) ("circle",cx,cy,r,mode) ("line",[pts],w) ("poly",[pts],mode)  mode: fill|stroke
ICONS = {
    "flight-recorder": [("rect", 8, 22, 14, 14, 3, "stroke"), ("rect", 25, 22, 14, 14, 3, "stroke"),
                        ("rect", 42, 22, 14, 14, 3, "fill"), ("line", [(22, 29), (25, 29)], 3), ("line", [(39, 29), (42, 29)], 3),
                        ("line", [(8, 46), (20, 46), (24, 40), (30, 52), (35, 44), (56, 44)], 3)],
    "mcp-firewall": [("poly", [(32, 8), (52, 15), (50, 36), (32, 56), (14, 36), (12, 15)], "stroke"),
                     ("line", [(16, 24), (48, 24)], 2.5), ("line", [(18, 34), (46, 34)], 2.5), ("line", [(24, 44), (40, 44)], 2.5),
                     ("line", [(28, 24), (28, 34)], 2.5), ("line", [(38, 34), (38, 44)], 2.5)],
    "escrow-api": [("circle", 12, 32, 6, "stroke"), ("circle", 52, 32, 6, "stroke"), ("line", [(18, 32), (23, 32)], 3),
                   ("line", [(41, 32), (46, 32)], 3), ("rect", 23, 29, 18, 15, 3, "fill"),
                   ("line", [(27, 29), (27, 23), (32, 19), (37, 23), (37, 29)], 3)],
    "drift-canary": [("line", [(6, 40), (16, 40), (21, 28), (27, 46), (33, 22), (38, 40), (58, 40)], 3),
                     ("poly", [(46, 8), (58, 28), (34, 28)], "stroke"), ("line", [(46, 14), (46, 21)], 3),
                     ("circle", 46, 25, 1.2, "fill")],
    "wallet-guard": [("rect", 8, 18, 40, 30, 5, "stroke"), ("rect", 36, 27, 12, 12, 3, "stroke"), ("circle", 42, 33, 2, "fill"),
                     ("poly", [(48, 36), (58, 40), (57, 50), (48, 58), (39, 50), (38, 40)], "fill"),
                     ("line", [(43, 47), (47, 51), (53, 43)], 2.5, "#11111c")],
}


def svg(slug, accent):
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64" role="img" aria-label="{slug}">',
           f'<rect width="64" height="64" rx="14" fill="{PANEL}"/>', f'<rect x="1" y="1" width="62" height="62" rx="13" fill="none" stroke="{accent}" stroke-opacity=".35"/>']
    for s in ICONS[slug]:
        if s[0] == "rect":
            _, x, y, w, h, r, m = s
            out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" ' + (f'fill="{accent}"/>' if m == "fill" else f'fill="none" stroke="{accent}" stroke-width="3"/>'))
        elif s[0] == "circle":
            _, cx, cy, r, m = s
            out.append(f'<circle cx="{cx}" cy="{cy}" r="{r}" ' + (f'fill="{accent}"/>' if m == "fill" else f'fill="none" stroke="{accent}" stroke-width="3"/>'))
        elif s[0] == "line":
            pts = " ".join(f"{x},{y}" for x, y in s[1])
            col = s[3] if len(s) > 3 else accent
            out.append(f'<polyline points="{pts}" fill="none" stroke="{col}" stroke-width="{s[2]}" stroke-linecap="round" stroke-linejoin="round"/>')
        elif s[0] == "poly":
            pts = " ".join(f"{x},{y}" for x, y in s[1])
            out.append(f'<polygon points="{pts}" ' + (f'fill="{accent}"/>' if s[2] == "fill" else f'fill="none" stroke="{accent}" stroke-width="3" stroke-linejoin="round"/>'))
    out.append("</svg>")
    return "\n".join(out) + "\n"


def draw_icon(img, slug, accent, ox, oy, scale):
    d = ImageDraw.Draw(img)
    S = lambda v: v * scale  # noqa: E731
    P = lambda x, y: (ox + S(x), oy + S(y))  # noqa: E731
    d.rounded_rectangle([P(0, 0), P(64, 64)], radius=S(14), fill=PANEL, outline=accent, width=max(1, int(S(1))))
    for s in ICONS[slug]:
        if s[0] == "rect":
            _, x, y, w, h, r, m = s
            d.rounded_rectangle([P(x, y), P(x + w, y + h)], radius=S(r), fill=accent if m == "fill" else None,
                                outline=None if m == "fill" else accent, width=int(S(3)))
        elif s[0] == "circle":
            _, cx, cy, r, m = s
            d.ellipse([P(cx - r, cy - r), P(cx + r, cy + r)], fill=accent if m == "fill" else None,
                      outline=None if m == "fill" else accent, width=int(S(3)))
        elif s[0] == "line":
            pts = [P(x, y) for x, y in s[1]]
            w = int(S(s[2]))
            col = s[3] if len(s) > 3 else accent
            d.line(pts, fill=col, width=w, joint="curve")
            for p in pts:
                d.ellipse([p[0] - w / 2, p[1] - w / 2, p[0] + w / 2, p[1] + w / 2], fill=col)
        elif s[0] == "poly":
            pts = [P(x, y) for x, y in s[1]]
            if s[2] == "fill":
                d.polygon(pts, fill=accent)
            else:
                d.line(pts + [pts[0]], fill=accent, width=int(S(3)), joint="curve")


def font(size, bold=False):
    for f in (f"/usr/share/fonts/truetype/dejavu/DejaVuSans{'-Bold' if bold else ''}.ttf",):
        if os.path.exists(f):
            return ImageFont.truetype(f, size)
    return ImageFont.load_default()


def og(s):
    K = 2  # supersample
    W, H = 1200 * K, 630 * K
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    acc = s["accent"]
    for i in range(0, W, 48 * K):  # subtle grid
        d.line([(i, 0), (i, H)], fill="#0d0d16", width=K)
    for j in range(0, H, 48 * K):
        d.line([(0, j), (W, j)], fill="#0d0d16", width=K)
    d.rectangle([0, 0, W, 10 * K], fill=acc)
    draw_icon(img, s["slug"], acc, 80 * K, 120 * K, 4.0 * K)
    x = 400 * K
    d.text((x, 110 * K), "AGENT GhOsT77", font=font(30 * K, True), fill=acc)
    title = s["title"]
    tf = font(58 * K, True) if len(title) <= 24 else font(48 * K, True)
    words, lines, cur = title.split(), [], ""
    for w in words:
        t = (cur + " " + w).strip()
        if d.textlength(t, font=tf) > 740 * K:
            lines.append(cur); cur = w
        else:
            cur = t
    lines.append(cur)
    y = 160 * K
    for ln in lines:
        d.text((x, y), ln, font=tf, fill=FG); y += int(tf.size * 1.15)
    y += 10 * K
    sf = font(26 * K)
    tag, tl, cur = s["tagline"].split(), [], ""
    for w in tag:
        t = (cur + " " + w).strip()
        if d.textlength(t, font=sf) > 740 * K:
            tl.append(cur); cur = w
        else:
            cur = t
    tl.append(cur)
    for ln in tl:
        d.text((x, y), ln, font=sf, fill="#9ca3af"); y += int(sf.size * 1.35)
    bf = font(22 * K)
    y = max(y + 20 * K, 420 * K)
    for b in s["bullets"][:3]:
        d.ellipse([x, y + 8 * K, x + 10 * K, y + 18 * K], fill=acc)
        d.text((x + 22 * K, y), b, font=bf, fill=FG); y += 36 * K
    d.text((80 * K, 560 * K), "© 2026 M.X.", font=font(22 * K), fill="#6b7280")
    if s["slug"] == "escrow-api":
        lbl = "BASE SEPOLIA TESTNET"
        lf = font(20 * K, True)
        tw = d.textlength(lbl, font=lf)
        d.rounded_rectangle([1120 * K - tw - 28 * K, 552 * K, 1120 * K, 592 * K], radius=20 * K, outline=acc, width=2 * K)
        d.text((1120 * K - tw - 14 * K, 561 * K), lbl, font=lf, fill=acc)
    return img.resize((1200, 630), Image.LANCZOS)


def main():
    os.makedirs(os.path.join(ROOT, "assets/icons"), exist_ok=True)
    os.makedirs(os.path.join(ROOT, "assets/og"), exist_ok=True)
    for s in SERVICES:
        open(os.path.join(ROOT, f"assets/icons/{s['slug']}.svg"), "w").write(svg(s["slug"], s["accent"]))
        ic = Image.new("RGBA", (256, 256), (0, 0, 0, 0))
        draw_icon(ic, s["slug"], s["accent"], 0, 0, 4.0)
        ic.resize((64, 64), Image.LANCZOS).save(os.path.join(ROOT, f"assets/icons/{s['slug']}-64.png"))
        og(s).quantize(colors=128, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE).save(
            os.path.join(ROOT, f"assets/og/{s['slug']}.png"), optimize=True)
        print("rendered", s["slug"])


if __name__ == "__main__":
    main()

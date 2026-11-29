#!/usr/bin/env python3
"""Build the public Nemo AI website from site/ into a folder that any static host can publish (GitHub Pages, Netlify, Cloudflare Pages).

    python tools/build_site.py --owner YOUR_GITHUB_USER --repo nemo-ai --out _site
    python tools/build_site.py --owner YOU --repo nemo-ai --site-url https://nemo.example.com/

It fills in the site address, the repository address and the Windows package address, adds the QR library,
writes the social preview picture, and checks the result before reporting success. The GitHub Pages workflow
calls it with the owner and repository of the repository it runs in.
"""
from __future__ import annotations
import argparse, datetime as dt, json, os, pathlib, re, shutil, sys
import xml.etree.ElementTree as ET
from html.parser import HTMLParser

ROOT = pathlib.Path(__file__).resolve().parent.parent
PLACEHOLDER = re.compile(r'__[A-Z_]+__')
TEXT_SUFFIXES = ('.html', '.txt', '.xml', '.js', '.css')


def addresses(owner: str, repo: str, site_url: str | None = None) -> dict:
    site = (site_url or f'https://{owner}.github.io/{repo}/').rstrip('/') + '/'
    repo_url = f'https://github.com/{owner}/{repo}'
    return {'__SITE_URL__': site, '__REPO_URL__': repo_url,
            '__RELEASE_URL__': f'{repo_url}/releases/latest/download/Nemo-AI-Windows.zip',
            '__LASTMOD__': dt.datetime.now(dt.timezone.utc).date().isoformat()}


def make_preview(path: pathlib.Path) -> None:
    """The 1200 x 630 picture shown when the site is shared on social networks and in search results."""
    from PIL import Image, ImageDraw, ImageFont
    W, H = 1200, 630
    img = Image.new('RGB', (W, H))
    draw = ImageDraw.Draw(img)
    a, b = (13, 148, 136), (17, 94, 89)
    for x in range(W):                                   # a soft horizontal gradient
        t = x / (W - 1)
        draw.line([(x, 0), (x, H)], fill=tuple(round(a[i] + (b[i] - a[i]) * t) for i in range(3)))

    def font(size: int, bold: bool = True):
        for p in (['/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf'] if bold else ['/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf']):
            if pathlib.Path(p).exists():
                return ImageFont.truetype(p, size)
        return ImageFont.load_default(size=size)

    nodes = [(790, 170), (1010, 120), (905, 300), (1085, 340), (790, 455), (1025, 505)]
    for (x1, y1), (x2, y2) in [(nodes[0], nodes[2]), (nodes[1], nodes[2]), (nodes[2], nodes[3]), (nodes[2], nodes[4]), (nodes[4], nodes[5]), (nodes[3], nodes[5])]:
        draw.line([(x1, y1), (x2, y2)], fill=(153, 246, 228), width=5)
    for i, (x, y) in enumerate(nodes):
        r = 34 if i == 2 else 26
        draw.ellipse([x - r, y - r, x + r, y + r], fill=(251, 191, 36) if i == 2 else (236, 253, 245))
    draw.text((78, 176), 'Nemo AI', font=font(150), fill=(255, 255, 255))
    draw.text((84, 360), 'Free network management and cybersecurity', font=font(44, bold=False), fill=(236, 253, 245))
    draw.text((84, 420), 'Windows and Android  ·  runs on your own PC', font=font(34, bold=False), fill=(204, 251, 241))
    draw.rounded_rectangle([84, 490, 330, 548], radius=29, fill=(251, 191, 36))
    draw.text((112, 502), 'Download free', font=font(30), fill=(17, 24, 39))
    img.save(path, optimize=True)


class _Refs(HTMLParser):
    def __init__(self):
        super().__init__()
        self.refs: list[str] = []
        self.inline_scripts = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ('a', 'link') and a.get('href'):
            self.refs.append(a['href'])
        if tag == 'img' and a.get('src'):
            self.refs.append(a['src'])
        if tag == 'script':
            if a.get('src'):
                self.refs.append(a['src'])
            elif a.get('type') != 'application/ld+json':
                self.inline_scripts += 1


def check(out: pathlib.Path, site_url: str) -> list[str]:
    problems: list[str] = []
    for f in out.rglob('*'):
        if f.is_file() and f.suffix in TEXT_SUFFIXES:
            left = sorted(set(PLACEHOLDER.findall(f.read_text(encoding='utf-8'))))
            if left:
                problems.append(f'{f.name}: placeholders not filled: {left}')
    for page in ('index.html', 'download.html', '404.html'):
        text = (out / page).read_text(encoding='utf-8')
        p = _Refs(); p.feed(text)
        if p.inline_scripts:
            problems.append(f'{page}: contains an inline script (not allowed)')
        for ref in p.refs:
            if not ref or ref.startswith(('http://', 'https://', 'mailto:', '#')):
                continue
            if not (out / ref.split('#')[0].split('?')[0]).exists():
                problems.append(f'{page}: missing local file {ref}')
        for block in re.findall(r'<script type="application/ld\+json">(.*?)</script>', text, re.S):
            try:
                json.loads(block)
            except ValueError as e:
                problems.append(f'{page}: JSON-LD does not parse ({e})')
    try:
        for loc in ET.parse(out / 'sitemap.xml').getroot().iter('{http://www.sitemaps.org/schemas/sitemap/0.9}loc'):
            if not (loc.text or '').startswith(site_url):
                problems.append(f'sitemap: address outside the site: {loc.text}')
    except ET.ParseError as e:
        problems.append(f'sitemap.xml does not parse ({e})')
    robots = (out / 'robots.txt').read_text(encoding='utf-8')
    if f'Sitemap: {site_url}sitemap.xml' not in robots:
        problems.append('robots.txt does not point to the sitemap')
    if not (out / 'og.png').exists():
        problems.append('og.png was not created')
    if not (out / '.nojekyll').exists():
        problems.append('.nojekyll is missing (GitHub Pages would hide folders that start with _)')
    return problems


def build(owner: str, repo: str, out: pathlib.Path, site_url: str | None = None) -> list[str]:
    out = pathlib.Path(out).resolve()
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(ROOT / 'site', out)
    shutil.copy(ROOT / 'static' / 'qrcode.js', out / 'qrcode.js')
    subs = addresses(owner, repo, site_url)
    for f in out.rglob('*'):
        if f.is_file() and f.suffix in TEXT_SUFFIXES:
            t = f.read_text(encoding='utf-8')
            for k, v in subs.items():
                t = t.replace(k, v)
            f.write_text(t, encoding='utf-8')
    make_preview(out / 'og.png')
    return check(out, subs['__SITE_URL__'])


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--owner', default=os.environ.get('GITHUB_REPOSITORY_OWNER', 'your-github-user'))
    ap.add_argument('--repo', default=(os.environ.get('GITHUB_REPOSITORY', '').split('/')[-1] or 'nemo-ai'))
    ap.add_argument('--site-url', help='the public address of the site, if not GitHub Pages')
    ap.add_argument('--out', default='_site')
    a = ap.parse_args(argv)
    problems = build(a.owner, a.repo, pathlib.Path(a.out), a.site_url)
    if problems:
        print('The site was built, but these checks failed:'); [print(' -', p) for p in problems]
        return 1
    print(f'Website built in {pathlib.Path(a.out).resolve()} for {a.owner}/{a.repo}. All checks passed.')
    return 0


if __name__ == '__main__':
    sys.exit(main())

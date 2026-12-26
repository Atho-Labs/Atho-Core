#!/usr/bin/env python3
"""Build the Atho merchant graphics pack from its clean vector master.

PNG exports are rendered from SVG layouts. Text is outlined for portability;
the mark uses native vector paths, without embedded raster images.
Requires fontTools, Playwright and the installed Google Chrome.
"""
import base64
import hashlib
import html
import json
from pathlib import Path
import zipfile
import xml.etree.ElementTree as ET

from fontTools.ttLib import TTFont
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.boundsPen import BoundsPen
from playwright.sync_api import sync_playwright

ROOT=Path(__file__).resolve().parent
SOURCE=ROOT/'logo/atho-mark-original.png'
MASTER=ROOT/'logo/atho-mark-master.svg'
BLUE='#0878ff'
WHITE='#f5f9ff'
INK='#030609'
PALE='#b8d8fb'
FONTS={weight:TTFont(f'/usr/share/fonts/truetype/liberation/LiberationSans-{name}.ttf') for weight,name in [('bold','Bold'),('regular','Regular')]}
MASTER_ROOT=ET.fromstring(MASTER.read_text())
MARK_PATHS=''.join(f'<path d="{node.attrib["d"]}"/>' for node in MASTER_ROOT.iter() if node.tag.endswith('}path'))
assert MARK_PATHS and not any(node.tag.endswith('}image') for node in MASTER_ROOT.iter())


def text_bounds(value,size,weight='bold',tracking=0):
    font=FONTS[weight];glyphs=font.getGlyphSet();scale=size/font['head'].unitsPerEm
    cursor=0;boxes=[]
    for char in value:
        name=font.getBestCmap()[ord(char)]
        pen=BoundsPen(glyphs);glyphs[name].draw(pen)
        if pen.bounds:
            left,bottom,right,top=pen.bounds
            boxes.append((cursor+left*scale,-top*scale,cursor+right*scale,-bottom*scale))
        cursor+=font['hmtx'][name][0]*scale+tracking
    return (min(b[0] for b in boxes),min(b[1] for b in boxes),max(b[2] for b in boxes),max(b[3] for b in boxes))


def text(value,x,y,size,fill=WHITE,weight='bold',align='left',tracking=0):
    font=FONTS[weight];glyphs=font.getGlyphSet();cmap=font.getBestCmap();units=font['head'].unitsPerEm
    scale=size/units
    names=[cmap[ord(char)] for char in value]
    advances=[font['hmtx'][name][0]*scale for name in names]
    left,_,right,_=text_bounds(value,size,weight,tracking)
    start=x-((left+right)/2 if align=='center' else right if align=='right' else left)
    pieces=[]
    for name,advance in zip(names,advances):
        pen=SVGPathPen(glyphs);glyphs[name].draw(pen)
        if pen.getCommands():pieces.append(f'<path transform="translate({start:.3f} {y}) scale({scale:.7f} {-scale:.7f})" d="{pen.getCommands()}"/>')
        start+=advance+tracking
    return f'<g fill="{fill}" aria-label="{html.escape(value,quote=True)}">'+''.join(pieces)+'</g>'


def centered_text(value,cx,cy,size,fill=WHITE,tracking=0):
    _,top,_,bottom=text_bounds(value,size,tracking=tracking)
    return text(value,cx,cy-(top+bottom)/2,size,fill,align='center',tracking=tracking)


def mark(cx,cy,height):
    # Match the established visible artwork bounds, not transparent canvas margins.
    left,top,right,bottom=37,177,1208,1158
    scale=height/(bottom-top)
    return f'<g fill="#0057fb" transform="translate({cx-(left+right)*scale/2} {cy-(top+bottom)*scale/2}) scale({scale})">{MARK_PATHS}</g>'


def rect(w,h,bg=INK,r=24,border='#294d70'):
    return f'<rect x="1" y="1" width="{w-2}" height="{h-2}" rx="{r}" fill="{bg}" stroke="{border}" stroke-width="2"/>'


def svg(w,h,title,body):
    return f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" aria-labelledby="title"><title id="title">{html.escape(title)}</title>{body}</svg>'


def main():
    specs=[]
    def add(name,w,h,label,body,sizes):
        sizes=sizes+([(2560,640),(5120,1280)] if w==640 and h==160 else [(3840,1120),(5760,1680)] if w==960 else [(2048,2048),(4096,4096)])
        specs.append(dict(name=name,width=w,height=h,label=label,svg=svg(w,h,label,body),sizes=sizes))
    # Four matched designs, each in black and white, with a clean blue vector mark.
    themes=[('black',INK,WHITE,PALE,'#30445b'),('white','#ffffff','#122034','#285c92','#b8c8da')]
    bounds=text_bounds('Pay with ATHO',48)
    label_width=bounds[2]-bounds[0]
    logo_width=72*1171/981
    group_width=logo_width+28+label_width
    group_left=(640-group_width)/2
    for theme,bg,fg,subtle,border in themes:
        add('pay-with-atho-'+theme,640,160,'Pay with ATHO',rect(640,160,bg,22,border)+mark(group_left+logo_width/2,80,72)+centered_text('Pay with ATHO',group_left+logo_width+28+label_width/2,80,48,fg),[(320,80),(640,160),(1280,320)])
    # Match both text lines to one width; center the complete lockup with equal
    # exterior margins. No divider to create competing, uneven visual columns.
    heading=text_bounds('ATHO',108)
    heading_width=heading[2]-heading[0]
    caption=text_bounds('ACCEPTED HERE',30)
    caption_tracking=(heading_width-(caption[2]-caption[0]))/(len('ACCEPTED HERE')-1)
    acceptance_logo_width=146*1171/981
    acceptance_width=acceptance_logo_width+50+heading_width
    acceptance_left=(960-acceptance_width)/2
    text_center=acceptance_left+acceptance_logo_width+50+heading_width/2
    heading_height=heading[3]-heading[1]
    caption_height=caption[3]-caption[1]
    stack_top=140-(heading_height+22+caption_height)/2
    for theme,bg,fg,subtle,border in themes:
        add('atho-accepted-here-'+theme,960,280,'ATHO accepted here',rect(960,280,bg,26,border)+mark(acceptance_left+acceptance_logo_width/2,140,146)+centered_text('ATHO',text_center,stack_top+heading_height/2,108,fg)+centered_text('ACCEPTED HERE',text_center,stack_top+heading_height+22+caption_height/2,30,subtle,tracking=caption_tracking),[(480,140),(960,280),(1920,560)])
    for theme,bg,fg,subtle,border in themes:
        add('accepted-here-round-'+theme,640,640,'ATHO accepted here',f'<circle cx="320" cy="320" r="315" fill="{bg}" stroke="{border}" stroke-width="3"/>'+centered_text('ACCEPTED HERE',320,115,31,subtle,tracking=3)+mark(320,307,260)+centered_text('ATHO',320,500,100,fg),[(256,256),(512,512),(1024,1024)])
    for theme,bg,fg,subtle,border in themes:
        add('accepted-here-square-'+theme,640,640,'ATHO accepted here',rect(640,640,bg,30,border)+mark(320,235,260)+centered_text('ATHO',320,440,106,fg)+centered_text('ACCEPTED HERE',320,522,35,subtle,tracking=2),[(256,256),(512,512),(1024,1024)])
    # Paired themes must have exactly matching geometry, not merely similar looks.
    def geometry(source):
        root=ET.fromstring(source)
        return [(node.tag,{k:v for k,v in node.attrib.items() if k not in ('fill','stroke')}) for node in root.iter()]
    for index in range(0,len(specs),2):
        assert geometry(specs[index]['svg'])==geometry(specs[index+1]['svg'])
    assert abs(group_left-(640-(group_left+group_width)))<1e-9
    assert abs(acceptance_left-(960-(acceptance_left+acceptance_width)))<1e-9
    caption_matched=text_bounds('ACCEPTED HERE',30,tracking=caption_tracking)
    assert abs(caption_matched[2]-caption_matched[0]-heading_width)<1e-9
    # Remove only files listed by the previous generated manifest, not user files.
    previous=json.loads((ROOT/'manifest.json').read_text()) if (ROOT/'manifest.json').exists() else {}
    keep={f'svg/{s["name"]}.svg' for s in specs}|{f'png/{s["name"]}-{w}x{h}.png' for s in specs for w,h in s['sizes']}
    for entry in previous.get('designs',[]):
        for relative in [entry['svg'],*[image['path'] for image in entry['pngs']]]:
            candidate=(ROOT/relative).resolve()
            if relative not in keep and candidate.parent in ((ROOT/'svg').resolve(),(ROOT/'png').resolve()) and candidate.suffix in ('.svg','.png'):
                candidate.unlink(missing_ok=True)
    for folder in ('svg','png','logo','previews'):(ROOT/folder).mkdir(parents=True,exist_ok=True)
    logo_svg=svg(1254,1254,'Atho vector mark',f'<g fill="#0057fb">{MARK_PATHS}</g>')
    (ROOT/'logo/atho-mark.svg').write_text(logo_svg)
    manifest=[]
    with sync_playwright() as p:
        browser=p.chromium.launch(executable_path='/usr/bin/google-chrome',headless=True,args=['--disable-dev-shm-usage'])
        page=browser.new_page(device_scale_factor=1)
        logo_sizes=(32,64,128,256,512,1024,2048,4096)
        for size in logo_sizes:
            page.set_viewport_size({'width':size,'height':size})
            page.set_content('<style>html,body{margin:0;background:transparent;overflow:hidden}svg{display:block;width:100vw;height:100vh}</style>'+logo_svg)
            page.screenshot(path=str(ROOT/f'logo/atho-mark-{size}.png'),omit_background=True)
        for spec in specs:
            path=ROOT/'svg'/f'{spec["name"]}.svg';path.write_text(spec['svg'])
            files=[]
            for width,height in spec['sizes']:
                page.set_viewport_size({'width':width,'height':height})
                page.set_content('<style>html,body{margin:0;background:transparent;overflow:hidden}svg{display:block;width:100vw;height:100vh}</style>'+spec['svg'])
                filename=f'{spec["name"]}-{width}x{height}.png'
                page.screenshot(path=str(ROOT/'png'/filename),omit_background=True)
                files.append(dict(path='png/'+filename,width=width,height=height))
            manifest.append(dict(name=spec['name'],label=spec['label'],svg='svg/'+spec['name']+'.svg',pngs=files))
            print('Created',spec['name'],flush=True)
        cards=[]
        for i,spec in enumerate(specs):
            color='dark'
            # Light signs are intentionally shown on dark surrounds to reveal edges.
            preview=manifest[i]['pngs'][min(1,len(manifest[i]['pngs'])-1)]['path']
            cards.append(f'<article><div class="sample {color}"><img src="../{preview}" alt="{html.escape(spec["label"],quote=True)}"></div><h2>{html.escape(spec["label"])}</h2><p>{spec["name"]}</p></article>')
        gallery='''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Atho merchant graphics</title><style>*{box-sizing:border-box}body{margin:0;background:#080d15;color:#f5f9ff;font:16px Arial,sans-serif}main{max-width:1400px;padding:42px;margin:auto}header{margin-bottom:30px}h1{font-size:36px;margin:0 0 10px}header p{color:#aec6e3;line-height:1.7}section{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:22px}article{min-width:0;border:1px solid #233d57;border-radius:14px;overflow:hidden;background:#0e1724}.sample{height:260px;display:flex;align-items:center;justify-content:center;padding:28px;background:#04080e}.sample.light{background:#e6eef7}.sample img{max-width:100%;max-height:100%;width:auto;height:auto;object-fit:contain}h2{font-size:16px;margin:18px 18px 8px}article p{font:12px monospace;color:#94b3d3;margin:0 18px 20px;overflow-wrap:anywhere}@media(max-width:800px){main{padding:24px}section{grid-template-columns:repeat(2,minmax(0,1fr))}}@media(max-width:500px){section{grid-template-columns:1fr}}</style><main><header><h1>ATHO · Payment graphics</h1><p>Merchant signs, checkout buttons and acceptance badges.<br>Four designs. Black and white backgrounds. Original blue mark.</p></header><section>'''+''.join(cards)+'</section></main></html>'
        (ROOT/'previews/index.html').write_text(gallery)
        page.set_viewport_size({'width':1400,'height':1000})
        page.goto((ROOT/'previews/index.html').as_uri(),wait_until='load')
        page.locator('img').evaluate_all('(images)=>Promise.all(images.map(i=>i.decode()))')
        page.screenshot(path=str(ROOT/'previews/atho-payment-contact-sheet.png'),full_page=True)
        # Verify transparent corners and exact export dimensions without altering assets.
        page.set_content('<canvas id="check"></canvas>')
        for entry in manifest+[dict(pngs=[dict(path=f'logo/atho-mark-{size}.png',width=size,height=size) for size in logo_sizes])]:
            for image in entry['pngs']:
                raw=base64.b64encode((ROOT/image['path']).read_bytes()).decode()
                dimensions=page.evaluate('''async (data)=>{const i=new Image();i.src='data:image/png;base64,'+data;await i.decode();const c=document.querySelector('canvas');c.width=i.width;c.height=i.height;const x=c.getContext('2d');x.drawImage(i,0,0);return [i.width,i.height,x.getImageData(0,0,1,1).data[3]]}''',raw)
                assert dimensions==[image['width'],image['height'],0],(image['path'],dimensions)
        browser.close()
    (ROOT/'manifest.json').write_text(json.dumps(dict(designs=manifest,source_logo_sha256=hashlib.sha256(SOURCE.read_bytes()).hexdigest(),vector_master_sha256=hashlib.sha256(MASTER.read_bytes()).hexdigest(),logo_sizes=list(logo_sizes)),indent=2)+'\n')
    # Package only distributable assets; keep this reproducible builder beside the ZIP.
    with zipfile.ZipFile(ROOT/'Atho-Payment-Graphics.zip','w',zipfile.ZIP_DEFLATED) as archive:
        for folder in ('svg','png','logo','previews'):
            for file in sorted((ROOT/folder).glob('*')):archive.write(file,file.relative_to(ROOT))
        for name in ('manifest.json','README.txt','build_assets.py'):
            if (ROOT/name).exists():archive.write(ROOT/name,name)
    print(f'Done: {len(specs)} designs, {sum(len(s["sizes"]) for s in specs)} payment PNGs, eight logo sizes, true-vector masters, preview and ZIP.',flush=True)


if __name__=='__main__':main()

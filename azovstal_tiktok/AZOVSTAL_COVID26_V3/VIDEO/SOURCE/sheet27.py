import sys, glob
from PIL import Image, ImageDraw
fs = sorted(sys.argv[2:]); ims = [Image.open(f) for f in fs]
tw = 640; th = int(ims[0].height * tw / ims[0].width); cols = 2 if ims[0].width > ims[0].height else 4
tw = tw if cols == 2 else 300; th = int(ims[0].height * tw / ims[0].width)
rows = (len(ims) + cols - 1) // cols; S = Image.new('RGB', (cols * tw, rows * th), 'gray'); d = ImageDraw.Draw(S)
for k, (f, im) in enumerate(zip(fs, ims)):
    x, y = (k % cols) * tw, (k // cols) * th; S.paste(im.resize((tw, th)), (x, y)); d.text((x + 6, y + 6), f.split('_')[-1][:-4], fill='yellow')
S.save(sys.argv[1], quality=85)

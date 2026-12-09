import numpy as np
from PIL import Image, ImageFilter
from scipy import ndimage as nd
names={'00':'serious','01':'thumbs','02':'laugh','03':'shock','10':'angry','11':'smug','12':'skeptic','13':'think',
 '20':'rage','21':'yawn','22':'stop','23':'shout','30':'shrug','31':'point','32':'facepalm','33':'wave'}
prev=[]
for k,n in names.items():
    o=np.asarray(Image.open(f'assets/hero4raw/a{k}.png').convert('RGBA')).astype(np.float32)
    a=o[...,3]/255
    a=np.clip((a-0.3)/0.55,0,1)
    lab,nl=nd.label(a>0.5); 
    if nl>1:
        sz=nd.sum(np.ones_like(a),lab,range(1,nl+1)); keep=np.isin(lab,1+np.where(sz>0.02*sz.max())[0])
        keep=nd.binary_dilation(keep,iterations=3); a*=keep
    # slight erosion of halo
    a=np.minimum(a,nd.grey_erosion(a,size=(2,2))*0.5+a*0.5)
    rgb=o[...,:3]
    # decontaminate pinkish halo: on edges pull color toward interior average
    edge=(a>0.02)&(a<0.95)
    blur=nd.uniform_filter(rgb*(a[...,None]>0.95),(9,9,1)); w=nd.uniform_filter((a>0.95).astype(np.float32),9)
    fill=blur/np.maximum(w,1e-3)[...,None]
    rgb=np.where(edge[...,None]&(w[...,None]>0.05),fill*0.7+rgb*0.3,rgb)
    im=Image.fromarray(np.dstack([rgb,a*255]).clip(0,255).astype(np.uint8))
    im=im.crop(im.getbbox())
    im=im.resize((im.width*2,im.height*2),Image.LANCZOS).filter(ImageFilter.UnsharpMask(2,90,2))
    im.save(f'assets/hero4/{n}.png'); prev.append(im)
can=Image.new('RGB',(4*500,4*520),(198,30,50))
for i,im in enumerate(prev):
    t=im.copy(); t.thumbnail((490,510)); can.paste(t,((i%4)*500,(i//4)*520),t)
can.resize((1000,1040)).save('ref8/hero4_clean.jpg'); print([p.size for p in prev])

import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import render24 as M
from render24 import *
M.captions = lambda f, t, g, y=1430: f
f = M.sc_peek(16.9)
f = over(f, logo_frame(120), W / 2, 175, 1.0, shadow=0.6)
f = over(f, chip('DEV UPDATE  ·  01'), W / 2, 265, 1.0)
f = over(f, fitw(plain('+ LOCATION HUD', 50, WHITE, 900, 3), 900), W / 2, 1360, 1.0)
f = over(f, fitw(plain('РОЗРОБКА ТРИВАЄ', 34, GOLD, 800, 4), 900), W / 2, 1450, 1.0)
f = vignette(f, 0.4)
Image.fromarray((np.clip(f, 0, 1) * 255).astype(np.uint8)).save(f"{OUT}/cover.png")

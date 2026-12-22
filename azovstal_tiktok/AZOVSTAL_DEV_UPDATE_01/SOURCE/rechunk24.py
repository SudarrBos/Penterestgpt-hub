import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import render24 as R
from multiprocessing import Pool
NF = 2100; nch = 16
need = [int(x) for x in sys.argv[1:]]
with Pool(4) as p:
    print(p.map(R.worker, [(k, NF * k // nch, NF * (k + 1) // nch) for k in need]))

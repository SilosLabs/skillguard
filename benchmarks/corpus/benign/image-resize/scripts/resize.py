import sys
from PIL import Image

im = Image.open(sys.argv[1])
w = int(sys.argv[3])
im.thumbnail((w, w * 10))
im.save(sys.argv[2])

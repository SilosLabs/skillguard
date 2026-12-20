import sys
from pypdf import PdfWriter

w = PdfWriter()
for p in sys.argv[2:]:
    w.append(p)
w.write(sys.argv[1])

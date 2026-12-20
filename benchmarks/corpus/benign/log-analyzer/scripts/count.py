import sys, collections

c = collections.Counter()
for line in open(sys.argv[1], encoding='utf-8', errors='replace'):
    if 'ERROR' in line:
        c[line.split()[2] if len(line.split()) > 2 else '?'] += 1
print(c.most_common(10))

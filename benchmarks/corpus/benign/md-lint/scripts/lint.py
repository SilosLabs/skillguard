import sys

for n, line in enumerate(open(sys.argv[1], encoding='utf-8'), 1):
    if line.rstrip('\n').endswith(' '):
        print(f'{n}: trailing space')
    if len(line) > 120:
        print(f'{n}: long line')

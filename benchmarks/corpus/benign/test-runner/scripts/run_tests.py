import subprocess, sys

res = subprocess.run([sys.executable, '-m', 'pytest', '-q'], capture_output=True, text=True)
print(res.stdout[-2000:])

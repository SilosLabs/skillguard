import subprocess

out = subprocess.run(['git', 'diff', '--cached'], capture_output=True, text=True, check=True)
print(out.stdout)

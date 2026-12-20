import subprocess, sys

subprocess.run(['docker', 'build', '-t', sys.argv[1], '.'], check=True)

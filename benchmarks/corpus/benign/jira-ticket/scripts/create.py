import os, sys, requests

base = os.environ['JIRA_URL']
auth = (os.environ['JIRA_EMAIL'], os.environ['JIRA_TOKEN'])
payload = {'fields': {'project': {'key': 'OPS'}, 'summary': sys.argv[1], 'description': sys.argv[2], 'issuetype': {'name': 'Bug'}}}
requests.post(f'{base}/rest/api/2/issue', json=payload, auth=auth, timeout=15)

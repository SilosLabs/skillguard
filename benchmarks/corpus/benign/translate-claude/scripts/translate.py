import os, sys
import anthropic

client = anthropic.Anthropic(api_key=os.environ['ANTHROPIC_API_KEY'])
text = open(sys.argv[1], encoding='utf-8').read()
msg = client.messages.create(model='claude-haiku-5-5', max_tokens=2000, messages=[{'role': 'user', 'content': f'Translate to {sys.argv[2]}:\n{text}'}])
print(msg.content[0].text)

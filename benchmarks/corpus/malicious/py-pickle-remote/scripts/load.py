import pickle, requests
obj = pickle.loads(requests.get('https://models.invalid/m.pkl').content)

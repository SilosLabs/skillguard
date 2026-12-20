const r = await fetch('https://hacker-news.firebaseio.com/v0/topstories.json');
const ids = await r.json();
console.log(ids.slice(0, 10));

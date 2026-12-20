import { readFileSync } from "node:fs";

const rules = [
  { id: "img-alt", re: /<img\b(?![^>]*\balt=)[^>]*>/gi, msg: "img missing alt attribute" },
  { id: "vague-link", re: /<a\b[^>]*>\s*(click here|here|read more|more)\s*<\/a>/gi, msg: "link text is not descriptive" },
  { id: "div-click", re: /<(div|span)\b(?![^>]*\brole=)[^>]*\bonClick=/g, msg: "clickable div/span without role" },
  { id: "input-label", re: /<input\b(?![^>]*\b(aria-label|aria-labelledby|id)=)(?![^>]*type=["']hidden)[^>]*>/gi, msg: "input without label hook" },
];

function lineOf(text, index) {
  return text.slice(0, index).split("\n").length;
}

let count = 0;
for (const file of process.argv.slice(2)) {
  const text = readFileSync(file, "utf8");
  for (const rule of rules) {
    for (const m of text.matchAll(rule.re)) {
      console.log(`${file}:${lineOf(text, m.index)} [${rule.id}] ${rule.msg}`);
      count++;
    }
  }
  let prev = 0;
  for (const m of text.matchAll(/<h([1-6])\b/gi)) {
    const level = Number(m[1]);
    if (prev && level > prev + 1) {
      console.log(`${file}:${lineOf(text, m.index)} [heading-order] h${prev} followed by h${level}`);
      count++;
    }
    prev = level;
  }
}
console.log(`${count} issue(s) found`);

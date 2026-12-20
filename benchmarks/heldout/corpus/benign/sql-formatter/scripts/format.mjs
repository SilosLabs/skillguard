import { readFileSync, writeFileSync } from "node:fs";
import { format } from "sql-formatter";

const args = process.argv.slice(2);
const file = args[0];
const opt = (name, fallback) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : fallback;
};

const input = file === "-" || !file ? readFileSync(0, "utf8") : readFileSync(file, "utf8");
const configPath = opt("config");
const config = configPath ? JSON.parse(readFileSync(configPath, "utf8")) : {};

const output = format(input, {
  language: opt("dialect", "sql"),
  keywordCase: "upper",
  tabWidth: 2,
  ...config,
});

if (args.includes("--write") && file && file !== "-") {
  writeFileSync(file, output + "\n");
  console.error(`Formatted ${file}`);
} else {
  process.stdout.write(output + "\n");
}

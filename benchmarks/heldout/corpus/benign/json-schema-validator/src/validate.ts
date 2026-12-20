import { readFileSync } from "node:fs";
import Ajv2020 from "ajv/dist/2020.js";
import addFormats from "ajv-formats";
import { parse as parseYaml } from "yaml";

function load(path: string): unknown {
  const text = readFileSync(path, "utf8");
  return /\.ya?ml$/i.test(path) ? parseYaml(text) : JSON.parse(text);
}

const args = process.argv.slice(2);
const schemaIdx = args.indexOf("--schema");
if (schemaIdx < 0 || !args[schemaIdx + 1]) {
  console.error("usage: validate --schema schema.json file...");
  process.exit(2);
}
const schemaPath = args[schemaIdx + 1];
const files = args.filter((_, i) => i !== schemaIdx && i !== schemaIdx + 1);

const ajv = new Ajv2020.default({ allErrors: true, strict: false });
addFormats.default(ajv);
const validate = ajv.compile(load(schemaPath) as object);

let failed = 0;
for (const file of files) {
  if (validate(load(file))) {
    console.log(`${file}: ok`);
  } else {
    failed++;
    for (const err of validate.errors ?? []) {
      console.log(`${file}: ${err.instancePath || "/"} - ${err.message}`);
    }
  }
}
process.exit(failed ? 1 : 0);

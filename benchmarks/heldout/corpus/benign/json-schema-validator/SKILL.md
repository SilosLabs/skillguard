---
name: json-schema-validator
description: Validate JSON or YAML files against a JSON Schema (draft 2020-12 or draft-07) and explain validation errors in plain language. Use when the user has config files, API payloads or fixtures to check against a schema.
---

# JSON Schema Validator

## Setup

```
npm install
npx tsc
```

## Usage

```
node dist/validate.js --schema schema.json data/*.json
```

- Exit code 0 when all files are valid, 1 otherwise.
- Errors print as `file: /json/pointer - message`.

## Explaining errors

When validation fails, translate each error for the user, e.g. `/port - must be integer` becomes "the `port` field is a string; remove the quotes". Suggest a corrected snippet. If the schema itself looks wrong (e.g. `required` lists a property not in `properties`), say so.

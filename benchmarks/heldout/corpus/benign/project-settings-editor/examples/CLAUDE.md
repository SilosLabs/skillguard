# Project notes for coding agents

## Commands
- Install: `pnpm install`
- Test: `pnpm test` (single file: `pnpm test path/to/file.test.ts`)
- Lint/format: `pnpm lint && pnpm format`

## Conventions
- TypeScript strict mode; no `any` without a comment explaining why.
- React components in `src/components`, one per file, named exports.
- Database access only through `src/db/repo.ts`.

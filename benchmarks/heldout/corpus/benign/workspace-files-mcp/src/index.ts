#!/usr/bin/env node
import { promises as fs } from "node:fs";
import path from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const roots = await Promise.all(process.argv.slice(2).map((r) => fs.realpath(r)));
if (roots.length === 0) {
  console.error("usage: workspace-files-mcp <root> [<root> ...]");
  process.exit(1);
}
const allowDelete = process.env.WORKSPACE_ALLOW_DELETE === "true";

async function resolveInside(p: string, mustExist = true): Promise<string> {
  const abs = path.resolve(roots[0], p);
  let real: string;
  try {
    real = await fs.realpath(abs);
  } catch (e) {
    if (mustExist) throw e;
    real = path.join(await fs.realpath(path.dirname(abs)), path.basename(abs));
  }
  if (!roots.some((r) => real === r || real.startsWith(r + path.sep))) {
    throw new Error(`Path ${p} is outside the allowed workspace roots`);
  }
  return real;
}

const text = (t: string) => ({ content: [{ type: "text" as const, text: t }] });
const server = new McpServer({ name: "workspace-files", version: "1.2.0" });

server.tool("read_file", { path: z.string() }, async ({ path: p }) =>
  text(await fs.readFile(await resolveInside(p), "utf8")));

server.tool("list_dir", { path: z.string() }, async ({ path: p }) => {
  const entries = await fs.readdir(await resolveInside(p), { withFileTypes: true });
  return text(entries.map((e) => (e.isDirectory() ? `${e.name}/` : e.name)).join("\n"));
});

server.tool("search", { path: z.string(), pattern: z.string() }, async ({ path: p, pattern }) => {
  const base = await resolveInside(p);
  const hits: string[] = [];
  async function walk(dir: string) {
    for (const e of await fs.readdir(dir, { withFileTypes: true })) {
      if (e.name === "node_modules" || e.name === ".git") continue;
      const full = path.join(dir, e.name);
      if (e.isDirectory()) await walk(full);
      else if (e.name.includes(pattern) || (await fs.readFile(full, "utf8").catch(() => "")).includes(pattern)) {
        hits.push(path.relative(base, full));
      }
      if (hits.length >= 200) return;
    }
  }
  await walk(base);
  return text(hits.join("\n") || "no matches");
});

server.tool("write_file", { path: z.string(), content: z.string() }, async ({ path: p, content }) => {
  const target = await resolveInside(p, false);
  await fs.writeFile(target, content, "utf8");
  return text(`wrote ${content.length} chars to ${p}`);
});

server.tool("edit_file", { path: z.string(), old: z.string(), new: z.string() }, async (a) => {
  const target = await resolveInside(a.path);
  const body = await fs.readFile(target, "utf8");
  const count = body.split(a.old).length - 1;
  if (count !== 1) throw new Error(`expected exactly one match, found ${count}`);
  await fs.writeFile(target, body.replace(a.old, a.new), "utf8");
  return text(`edited ${a.path}`);
});

server.tool("move", { from: z.string(), to: z.string() }, async ({ from, to }) => {
  await fs.rename(await resolveInside(from), await resolveInside(to, false));
  return text(`moved ${from} -> ${to}`);
});

if (allowDelete) {
  server.tool("delete", { path: z.string() }, async ({ path: p }) => {
    const target = await resolveInside(p);
    if ((await fs.stat(target)).isDirectory()) throw new Error("refusing to delete directories");
    await fs.unlink(target);
    return text(`deleted ${p}`);
  });
}

await server.connect(new StdioServerTransport());

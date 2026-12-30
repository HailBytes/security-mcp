/**
 * stdio transport for local MCP clients and container hosts (e.g. Glama).
 * Runs the same handler as the Cloudflare Worker in-process: each newline-delimited
 * JSON-RPC message on stdin is answered on stdout. Tool calls go straight to the
 * HailBytes APIs on RapidAPI with the key from the RAPIDAPI_KEY environment variable.
 * The seven free tools run without a key on HailBytes' free endpoint; HAILBYTES_PUBLIC_API_BASE
 * overrides that endpoint's base URL (for local runs).
 * Logs go to stderr only; stdout carries protocol messages.
 */
import { createInterface } from 'node:readline';
import { handle, type Deps } from './index';

declare const process: {
  env: Record<string, string | undefined>;
  stdin: unknown;
  stdout: { write(s: string): boolean };
  stderr: { write(s: string): boolean };
};

const ORIGIN = 'https://hailbytes-security-mcp.hailbytes.workers.dev';
const key = process.env.RAPIDAPI_KEY?.trim();
const freeBase = process.env.HAILBYTES_PUBLIC_API_BASE?.trim() || undefined;

export async function answer(
  line: string,
  apiKey: string | undefined,
  deps: Deps = { fetch: (i: string, init: RequestInit) => fetch(i, init), freeBase },
): Promise<string | null> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (apiKey) headers['X-RapidAPI-Key'] = apiKey;
  const res = await handle(new Request(`${ORIGIN}/mcp`, { method: 'POST', headers, body: line }), deps);
  if (res.status === 202) return null;
  const text = await res.text();
  return text || null;
}

if (!key) process.stderr.write('hailbytes-security-mcp: RAPIDAPI_KEY is not set; tools/list and the free tools work, other tool calls need the key.\n');

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const rl = createInterface({ input: process.stdin as any, crlfDelay: Infinity });
rl.on('line', (line: string) => {
  if (!line.trim()) return;
  answer(line, key)
    .then((out) => {
      if (out !== null) process.stdout.write(JSON.stringify(JSON.parse(out)) + '\n');
    })
    .catch((err: unknown) => process.stderr.write(`hailbytes-security-mcp: ${(err as Error)?.stack ?? err}\n`));
});

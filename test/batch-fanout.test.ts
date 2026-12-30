import { describe, expect, it, vi } from 'vitest';
import { handle, type Deps } from '../src/index';

const BASE = 'https://free.test/public';
const V31 = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';

function batchOf(n: number) {
  return Array.from({ length: n }, (_, i) => ({ jsonrpc: '2.0', id: i, method: 'tools/call', params: { name: 'cvss_score', arguments: { vector: V31 } } }));
}

function post(body: unknown) {
  return new Request('https://mcp.test/mcp', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'cf-connecting-ip': '203.0.113.9' },
    body: JSON.stringify(body),
  });
}

function deps() {
  const freeFetch = vi.fn(async () => new Response(JSON.stringify({ baseScore: 9.8 }), { status: 200, headers: { 'Content-Type': 'application/json' } }));
  const keyed = vi.fn(async () => new Response('{}', { status: 200 }));
  const d: Deps = { fetch: keyed as unknown as Deps['fetch'], freeFetch: freeFetch as unknown as Deps['freeFetch'], freeBase: BASE };
  return { d, freeFetch };
}

describe('anonymous JSON-RPC batch on /mcp', () => {
  it('refuses a batch that would fan out into a flood of free-endpoint calls', async () => {
    const { d, freeFetch } = deps();
    const res = await handle(post(batchOf(1000)), d);
    expect(res.status).toBe(400);
    expect(freeFetch).not.toHaveBeenCalled();
  });

  it('still answers an ordinary batch of up to 20 calls, one reply per message', async () => {
    const { d, freeFetch } = deps();
    const res = await handle(post(batchOf(20)), d);
    expect(res.status).toBe(200);
    const out = (await res.json()) as unknown[];
    expect(out).toHaveLength(20);
    expect(freeFetch).toHaveBeenCalledTimes(20);
  });
});

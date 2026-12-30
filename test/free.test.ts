import { describe, expect, it, vi } from 'vitest';
import { handle, type Deps } from '../src/index';
import worker from '../src/index';
import { TOOLS } from '../src/tools';

// The routes HailBytes' free public endpoint serves (PUBLIC_ROUTES in the API repo). Mirrored here so a
// tool pointing at a route the endpoint does not serve fails this test.
const FREE_ENDPOINT_ROUTES = new Set([
  'GET /v1/email-auth/check',
  'GET /v1/cvss/calculate',
  'GET /v1/cvss/cve',
  'GET /v1/security-headers/scan',
  'GET /v1/security-headers/csp',
  'POST /v1/security-headers/csp',
  'POST /v1/mcp-scan/scan',
  'POST /v1/password/generate',
]);

const BASE = 'https://free.test/public';
const V31 = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';

function freeFetch(status = 200, body: unknown = { baseScore: 9.8 }) {
  const fn = vi.fn(async (_url: string, _init: RequestInit) => {
    const text = typeof body === 'string' ? body : JSON.stringify(body);
    return new Response(text, { status, headers: { 'Content-Type': 'application/json' } });
  });
  return fn;
}

function setup(status = 200, body?: unknown) {
  const keyed = vi.fn(async () => new Response('{}', { status: 200 }));
  const free = freeFetch(status, body);
  const deps: Deps = { fetch: keyed as unknown as Deps['fetch'], freeFetch: free as unknown as Deps['freeFetch'], freeBase: BASE };
  return { deps, keyed, free };
}

function rpc(name: string, args: Record<string, unknown>, headers: Record<string, string> = {}) {
  return new Request('https://mcp.test/mcp', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
  });
}

async function call(name: string, args: Record<string, unknown>, headers: Record<string, string> = {}, deps?: Deps) {
  const s = setup();
  const res = await handle(rpc(name, args, headers), deps ?? s.deps);
  return { json: (await res.json()) as any, ...s };
}

describe('free tools without a key', () => {
  it('cvss_score runs on the free endpoint: GET with the vector, no RapidAPI key, client header', async () => {
    const s = setup();
    const { json } = await call('cvss_score', { vector: V31 }, {}, s.deps);
    expect(json.result.isError).toBe(false);
    expect(s.free).toHaveBeenCalledTimes(1);
    expect(s.keyed).not.toHaveBeenCalled();
    const [url, init] = s.free.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe(`${BASE}/v1/cvss/calculate?vector=${encodeURIComponent(V31)}`);
    const h = init.headers as Record<string, string>;
    expect(h['x-hailbytes-client']).toBe('security-mcp');
    expect(h['X-RapidAPI-Key']).toBeUndefined();
    expect(h.Origin).toBeUndefined();
    expect(init.method).toBe('GET');
  });

  it('marks the answer as a free-endpoint result and keeps the upstream fields', async () => {
    const s = setup(200, { baseScore: 9.8, score: 9.8 });
    const { json } = await call('cvss_score', { vector: V31 }, {}, s.deps);
    expect(json.result.structuredContent.baseScore).toBe(9.8);
    expect(json.result.structuredContent.freeTier.mode).toBe('free-endpoint');
    expect(json.result.structuredContent.freeTier.keyedListing).toBe('https://rapidapi.com/hailbytes1-hailbytes-default/api/cvss-calculator1');
    expect(JSON.parse(json.result.content[0].text).freeTier.mode).toBe('free-endpoint');
  });

  it('POST tools send their arguments as the JSON body to the free route', async () => {
    const s = setup();
    await call('csp_evaluate', { policy: "default-src 'self'" }, {}, s.deps);
    const [url, init] = s.free.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe(`${BASE}/v1/security-headers/csp`);
    expect(init.method).toBe('POST');
    expect(JSON.parse(init.body as string)).toEqual({ policy: "default-src 'self'" });
    expect((init.headers as Record<string, string>)['Content-Type']).toBe('application/json');
  });

  it('forwards the end user address (cf-connecting-ip) so the limit is per user', async () => {
    const s = setup();
    await call('password_generate', {}, { 'cf-connecting-ip': '198.51.100.9' }, s.deps);
    const init = (s.free.mock.calls[0] as unknown as [string, RequestInit])[1];
    expect((init.headers as Record<string, string>)['cf-connecting-ip']).toBe('198.51.100.9');
  });

  it('cvss_score with metrics (not on the free route) needs a key and calls nothing', async () => {
    const s = setup();
    const { json } = await call('cvss_score', { version: '3.1', metrics: { AV: 'N' } }, {}, s.deps);
    expect(json.result.isError).toBe(true);
    expect(json.result.content[0].text).toContain('needs a key');
    expect(s.free).not.toHaveBeenCalled();
    expect(s.keyed).not.toHaveBeenCalled();
  });

  it('a tool without a free route gives the key message with its own listing, and calls nothing', async () => {
    const s = setup();
    const { json } = await call('sbom_scan', { sbom: {} }, {}, s.deps);
    expect(json.result.isError).toBe(true);
    expect(json.result.content[0].text).toContain('https://rapidapi.com/hailbytes1-hailbytes-default/api/sbom-diff');
    expect(json.result.content[0].text).toContain('Tools that work without a key');
    expect(s.free).not.toHaveBeenCalled();
    expect(s.keyed).not.toHaveBeenCalled();
  });

  it('a missing required argument is reported before any call', async () => {
    const s = setup();
    const { json } = await call('cve_lookup', {}, {}, s.deps);
    expect(json.result.content[0].text).toContain('Missing required argument(s): id');
    expect(s.free).not.toHaveBeenCalled();
  });

  it('403 says the endpoint has not been redeployed, 404 and 429 explain themselves', async () => {
    for (const [status, needle] of [
      [403, 'not been redeployed'],
      [404, 'not available on'],
      [429, 'too many free calls'],
    ] as const) {
      const s = setup(status, { error: 'x' });
      const { json } = await call('cvss_score', { vector: V31 }, {}, s.deps);
      expect(json.result.isError, String(status)).toBe(true);
      expect(json.result.content[0].text, String(status)).toContain(needle);
      expect(json.result.content[0].text, String(status)).toContain('https://rapidapi.com/hailbytes1-hailbytes-default/api/cvss-calculator1');
    }
  });

  it('an unreachable free endpoint is a tool error, not a crash', async () => {
    const deps: Deps = {
      fetch: vi.fn() as unknown as Deps['fetch'],
      freeFetch: vi.fn(async () => {
        throw new TypeError('fetch failed');
      }) as unknown as Deps['freeFetch'],
      freeBase: BASE,
    };
    const { json } = await call('cvss_score', { vector: V31 }, {}, deps);
    expect(json.result.isError).toBe(true);
    expect(json.result.content[0].text).toContain("Could not reach HailBytes' free endpoint");
  });

  it('a keyed call never goes to the free endpoint', async () => {
    const s = setup();
    await call('cvss_score', { vector: V31 }, { 'X-RapidAPI-Key': 'k' }, s.deps);
    expect(s.free).not.toHaveBeenCalled();
    expect(s.keyed).toHaveBeenCalledTimes(1);
  });
});

describe('free tool declarations', () => {
  const free = TOOLS.filter((t) => t.free);

  it('exactly seven tools are free, and each free route is one the endpoint serves', () => {
    expect(free.map((t) => t.name).sort()).toEqual(
      ['cve_lookup', 'csp_evaluate', 'cvss_score', 'email_security_check', 'mcp_config_scan', 'password_generate', 'security_headers_scan'].sort(),
    );
    for (const t of free) {
      expect(FREE_ENDPOINT_ROUTES.has(`${t.free!.method} ${t.free!.path}`), t.name).toBe(true);
    }
  });

  it('every free tool says so in its description, and no other tool does', () => {
    for (const t of TOOLS) {
      expect(t.description.includes('Works without a key') === Boolean(t.free), t.name).toBe(true);
    }
  });

  it('a free route only receives the arguments its tool accepts (cvss vector form)', () => {
    const cvss = TOOLS.find((t) => t.name === 'cvss_score')!;
    expect(cvss.free!.args!({ vector: V31 })).toEqual({ vector: V31 });
    expect(cvss.free!.args!({ vector: V31, version: '3.1' })).toBeNull();
    expect(cvss.free!.args!({ version: '3.1', metrics: {} })).toBeNull();
  });
});

describe('Worker entry', () => {
  it('uses the HAILBYTES_API service binding for free calls when it is bound', async () => {
    const binding = { fetch: vi.fn(async () => new Response(JSON.stringify({ baseScore: 9.8 }), { status: 200 })) };
    const global = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => new Response('{}', { status: 200 }));
    try {
      const res = await worker.fetch(rpc('cvss_score', { vector: V31 }), { HAILBYTES_API: binding } as never);
      const body = (await res.json()) as any;
      expect(body.result.isError).toBe(false);
      expect(binding.fetch).toHaveBeenCalledTimes(1);
      expect(global).not.toHaveBeenCalled();
    } finally {
      global.mockRestore();
    }
  });

  it('falls back to fetch of the public base when no binding is set, and honours the base override', async () => {
    const global = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => new Response(JSON.stringify({ baseScore: 9.8 }), { status: 200 }));
    try {
      await worker.fetch(rpc('cvss_score', { vector: V31 }), { HAILBYTES_PUBLIC_API_BASE: 'http://127.0.0.1:8788/public' } as never);
      expect(String(global.mock.calls[0][0])).toBe(`http://127.0.0.1:8788/public/v1/cvss/calculate?vector=${encodeURIComponent(V31)}`);
    } finally {
      global.mockRestore();
    }
  });
});

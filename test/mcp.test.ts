import { describe, expect, it, vi } from 'vitest';
import { handle, MAX_RESULT_CHARS, type Deps } from '../src/index';
import { APIS, TOOLS } from '../src/tools';

const KEY = 'test-key-123';

interface Captured {
  url: string;
  init: RequestInit;
}

function fakeFetch(status = 200, body: unknown = { ok: true }) {
  const calls: Captured[] = [];
  const fn = vi.fn(async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    const text = typeof body === 'string' ? body : JSON.stringify(body);
    return new Response(text, { status, headers: { 'Content-Type': 'application/json' } });
  });
  return { deps: { fetch: fn } as Deps, calls, fn };
}

function rpc(body: unknown, headers: Record<string, string> = {}) {
  return new Request('https://mcp.test/mcp', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', ...headers },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
}

async function send(body: unknown, headers: Record<string, string> = {}, deps: Deps = fakeFetch().deps) {
  const res = await handle(rpc(body, headers), deps);
  const text = await res.text();
  return { res, json: text ? JSON.parse(text) : null };
}

const call = (name: string, args: Record<string, unknown>, id = 1) => ({
  jsonrpc: '2.0',
  id,
  method: 'tools/call',
  params: { name, arguments: args },
});

describe('initialize', () => {
  it('echoes a supported protocol version', async () => {
    const { res, json } = await send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 't', version: '1' } } });
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toContain('application/json');
    expect(json.id).toBe(1);
    expect(json.result.protocolVersion).toBe('2025-03-26');
    expect(json.result.capabilities.tools).toBeDefined();
    expect(json.result.serverInfo.name).toBe('hailbytes-security-mcp');
  });

  it('falls back to 2025-06-18 for an unknown version', async () => {
    const { json } = await send({ jsonrpc: '2.0', id: 'a', method: 'initialize', params: { protocolVersion: '1999-01-01' } });
    expect(json.result.protocolVersion).toBe('2025-06-18');
    expect(json.id).toBe('a');
  });

  it('accepts notifications/initialized with 202 and no body', async () => {
    const res = await handle(rpc({ jsonrpc: '2.0', method: 'notifications/initialized' }), fakeFetch().deps);
    expect(res.status).toBe(202);
    expect(await res.text()).toBe('');
  });

  it('answers ping', async () => {
    const { json } = await send({ jsonrpc: '2.0', id: 7, method: 'ping' });
    expect(json).toEqual({ jsonrpc: '2.0', id: 7, result: {} });
  });
});

describe('tools/list', () => {
  it('works without a key and every tool is well formed', async () => {
    const { json } = await send({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    const tools = json.result.tools;
    expect(tools.length).toBe(TOOLS.length);
    expect(tools.length).toBeGreaterThanOrEqual(15);
    const names = new Set<string>();
    for (const t of tools) {
      expect(t.name).toMatch(/^[a-z][a-z0-9_]*$/);
      expect(names.has(t.name)).toBe(false);
      names.add(t.name);
      expect(typeof t.description).toBe('string');
      expect(t.description.length).toBeGreaterThan(40);
      expect(t.inputSchema.type).toBe('object');
      expect(typeof t.inputSchema.properties).toBe('object');
      for (const r of t.inputSchema.required ?? []) expect(t.inputSchema.properties).toHaveProperty(r);
      expect(t.annotations.readOnlyHint).toBe(true);
      expect(typeof t.annotations.openWorldHint).toBe('boolean');
      // internal routing fields are not exposed
      expect(t).not.toHaveProperty('api');
      expect(t).not.toHaveProperty('path');
    }
    for (const n of ['cvss_score', 'cve_lookup', 'security_headers_scan', 'csp_evaluate', 'sbom_scan', 'sbom_diff', 'sbom_quality', 'scope_check', 'scope_resolve', 'password_analyze', 'password_generate', 'phishing_lint', 'phishing_preview', 'email_security_check', 'email_security_batch', 'caiq_validate', 'caiq_diff', 'mcp_config_scan'])
      expect(names.has(n)).toBe(true);
  });

  it('password_analyze says the API never stores or echoes the password', async () => {
    const { json } = await send({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    const t = json.result.tools.find((x: { name: string }) => x.name === 'password_analyze');
    expect(t.description).toMatch(/never stores/);
    expect(t.description).toMatch(/not for submitting people's live credentials/);
  });
});

describe('tools/call forwarding', () => {
  it('POST tool: correct host, path, method, headers and body', async () => {
    const f = fakeFetch(200, { score: 9.8, severity: 'CRITICAL' });
    const vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
    const { json } = await send(call('cvss_score', { vector }), { 'X-RapidAPI-Key': KEY }, f.deps);
    expect(f.calls).toHaveLength(1);
    const { url, init } = f.calls[0];
    expect(url).toBe('https://cvss-calculator1.p.rapidapi.com/calculate');
    expect(init.method).toBe('POST');
    const h = init.headers as Record<string, string>;
    expect(h['X-RapidAPI-Key']).toBe(KEY);
    expect(h['X-RapidAPI-Host']).toBe('cvss-calculator1.p.rapidapi.com');
    expect(h['Content-Type']).toBe('application/json');
    expect(JSON.parse(init.body as string)).toEqual({ vector });
    expect(json.result.isError).toBe(false);
    expect(JSON.parse(json.result.content[0].text)).toEqual({ score: 9.8, severity: 'CRITICAL' });
    expect(json.result.content[0].text).toContain('\n  '); // pretty-printed
  });

  it('GET tool: arguments become the query string, no body', async () => {
    const f = fakeFetch(200, { domain: 'example.com', grade: 'B' });
    await send(call('cve_lookup', { id: 'CVE-2024-3400', record: false }), { 'X-RapidAPI-Key': KEY }, f.deps);
    await send(call('security_headers_scan', { url: 'https://example.com/a?b=1', fix: 'nginx,caddy' }), { 'X-RapidAPI-Key': KEY }, f.deps);
    await send(call('email_security_check', { domain: 'example.com' }), { 'X-RapidAPI-Key': KEY }, f.deps);

    const [cve, hdr, mail] = f.calls;
    expect(cve.url).toBe('https://cvss-calculator1.p.rapidapi.com/cve?id=CVE-2024-3400&record=false');
    expect(cve.init.method).toBe('GET');
    expect(cve.init.body).toBeUndefined();
    expect((cve.init.headers as Record<string, string>)['Content-Type']).toBeUndefined();

    const u = new URL(hdr.url);
    expect(u.host).toBe('security-headers-analyzer1.p.rapidapi.com');
    expect(u.pathname).toBe('/scan');
    expect(u.searchParams.get('url')).toBe('https://example.com/a?b=1');
    expect(u.searchParams.get('fix')).toBe('nginx,caddy');

    expect(mail.url).toBe('https://dmarc-spf-dkim-checker1.p.rapidapi.com/check?domain=example.com');
    expect((mail.init.headers as Record<string, string>)['X-RapidAPI-Host']).toBe('dmarc-spf-dkim-checker1.p.rapidapi.com');
  });

  it('accepts the key as Authorization: Bearer', async () => {
    const f = fakeFetch();
    await send(call('scope_check', { scope: 'example.com', targets: ['a.example.com'] }), { Authorization: `Bearer ${KEY}` }, f.deps);
    expect(f.calls[0].url).toBe('https://attack-surface-scope-parser.p.rapidapi.com/check');
    expect((f.calls[0].init.headers as Record<string, string>)['X-RapidAPI-Key']).toBe(KEY);
  });

  it('every tool routes to one of the nine HailBytes hosts', () => {
    const hosts = new Set(Object.values(APIS).map((a) => a.host));
    expect(hosts.size).toBe(9);
    for (const t of TOOLS) {
      expect(hosts.has(t.api.host)).toBe(true);
      expect(t.path.startsWith('/')).toBe(true);
      expect(t.path.startsWith('/v1')).toBe(false);
    }
    expect(new Set(TOOLS.map((t) => t.api.host)).size).toBe(9);
  });

  it('truncates very large results with a note', async () => {
    const big = { data: 'x'.repeat(MAX_RESULT_CHARS + 5000) };
    const f = fakeFetch(200, big);
    const { json } = await send(call('sbom_quality', { sbom: {} }), { 'X-RapidAPI-Key': KEY }, f.deps);
    const text: string = json.result.content[0].text;
    expect(text.length).toBeLessThan(MAX_RESULT_CHARS + 500);
    expect(text).toContain('[Truncated');
  });
});

describe('tool errors', () => {
  it('missing key: isError result with signup instructions, no upstream call', async () => {
    const f = fakeFetch();
    const { res, json } = await send(call('cvss_score', { vector: 'x' }), {}, f.deps);
    expect(res.status).toBe(200);
    expect(json.result.isError).toBe(true);
    expect(json.result.content[0].text).toContain('https://rapidapi.com/organization/hailbytes');
    expect(json.result.content[0].text).toContain('Basic plan');
    expect(f.fn).not.toHaveBeenCalled();
  });

  it('upstream non-2xx: isError with the API message', async () => {
    const f = fakeFetch(400, { error: 'INVALID_VECTOR', message: 'Unknown metric "XX"' });
    const { json } = await send(call('cvss_score', { vector: 'CVSS:3.1/XX:Y' }), { 'X-RapidAPI-Key': KEY }, f.deps);
    expect(json.result.isError).toBe(true);
    expect(json.result.content[0].text).toContain('HTTP 400');
    expect(json.result.content[0].text).toContain('Unknown metric "XX"');
  });

  it('upstream 403: hints at subscribing, never echoes the key', async () => {
    const f = fakeFetch(403, { message: 'You are not subscribed to this API.' });
    const { json } = await send(call('password_generate', {}), { 'X-RapidAPI-Key': KEY }, f.deps);
    const text: string = json.result.content[0].text;
    expect(json.result.isError).toBe(true);
    expect(text).toContain('You are not subscribed');
    expect(text).toContain('Password Strength Analyzer');
    expect(text).not.toContain(KEY);
  });

  it('upstream timeout: isError', async () => {
    const deps: Deps = {
      timeoutMs: 20,
      fetch: (_u, init) =>
        new Promise((_res, rej) => {
          init.signal?.addEventListener('abort', () => rej(init.signal?.reason));
        }),
    };
    const { json } = await send(call('csp_evaluate', { policy: "default-src 'self'" }), { 'X-RapidAPI-Key': KEY }, deps);
    expect(json.result.isError).toBe(true);
    expect(json.result.content[0].text).toMatch(/did not answer/);
  });

  it('missing required argument: isError, no upstream call', async () => {
    const f = fakeFetch();
    const { json } = await send(call('email_security_check', {}), { 'X-RapidAPI-Key': KEY }, f.deps);
    expect(json.result.isError).toBe(true);
    expect(json.result.content[0].text).toContain('domain');
    expect(f.fn).not.toHaveBeenCalled();
  });
});

describe('protocol errors', () => {
  it('unknown tool → -32602', async () => {
    const { json } = await send(call('no_such_tool', {}), { 'X-RapidAPI-Key': KEY });
    expect(json.error.code).toBe(-32602);
    expect(json.id).toBe(1);
  });

  it('bad JSON → -32700', async () => {
    const { res, json } = await send('{"jsonrpc": "2.0", "id": 1, ');
    expect(res.status).toBe(400);
    expect(json.error.code).toBe(-32700);
    expect(json.id).toBeNull();
  });

  it('unknown method → -32601', async () => {
    const { json } = await send({ jsonrpc: '2.0', id: 3, method: 'sampling/createMessage' });
    expect(json.error.code).toBe(-32601);
  });

  it('not JSON-RPC 2.0 → -32600', async () => {
    const { json } = await send({ id: 3, method: 'ping' });
    expect(json.error.code).toBe(-32600);
  });

  it('handles a batch array', async () => {
    const { json } = await send([
      { jsonrpc: '2.0', id: 1, method: 'ping' },
      { jsonrpc: '2.0', method: 'notifications/initialized' },
      { jsonrpc: '2.0', id: 2, method: 'tools/list' },
    ]);
    expect(json).toHaveLength(2);
    expect(json[1].result.tools.length).toBe(TOOLS.length);
  });
});

describe('HTTP routes', () => {
  const deps = fakeFetch().deps;

  it('GET /mcp → 405 with an explanation', async () => {
    const res = await handle(new Request('https://mcp.test/mcp'), deps);
    expect(res.status).toBe(405);
    expect(res.headers.get('allow')).toContain('POST');
    expect((await res.json() as { message: string }).message).toMatch(/POST/);
  });

  it('GET / and /health describe the server', async () => {
    for (const p of ['/', '/health']) {
      const res = await handle(new Request(`https://mcp.test${p}`), deps);
      expect(res.status).toBe(200);
      const body = (await res.json()) as { status: string; mcp: { endpoint: string }; tools: string[] };
      expect(body.status).toBe('ok');
      expect(body.mcp.endpoint).toBe('https://mcp.test/mcp');
      expect(body.tools.length).toBe(TOOLS.length);
    }
  });

  it('OPTIONS preflight allows the key header', async () => {
    const res = await handle(new Request('https://mcp.test/mcp', { method: 'OPTIONS' }), deps);
    expect(res.status).toBe(204);
    expect(res.headers.get('access-control-allow-headers')).toContain('X-RapidAPI-Key');
  });

  it('unknown path → 404', async () => {
    const res = await handle(new Request('https://mcp.test/nope'), deps);
    expect(res.status).toBe(404);
  });
});

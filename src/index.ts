// HailBytes Security MCP: a stateless remote MCP server (Streamable HTTP, JSON responses)
// that forwards tool calls to the HailBytes security APIs on RapidAPI with the caller's key.

import { listTools, TOOLS, TOOLS_BY_NAME, type ToolDef } from './tools';

export const SERVER_NAME = 'hailbytes-security-mcp';
export const SERVER_VERSION = '1.0.0';
export const SUPPORTED_PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'];
export const DEFAULT_PROTOCOL_VERSION = '2025-06-18';
export const RAPIDAPI_URL = 'https://rapidapi.com/organization/hailbytes';
export const MAX_RESULT_CHARS = 100_000;
export const UPSTREAM_TIMEOUT_MS = 30_000;

export interface Deps {
  fetch: (input: string, init: RequestInit) => Promise<Response>;
  timeoutMs?: number;
}

type JsonRpcId = string | number | null;
interface JsonRpcError {
  code: number;
  message: string;
  data?: unknown;
}

const PARSE_ERROR = -32700;
const INVALID_REQUEST = -32600;
const METHOD_NOT_FOUND = -32601;
const INVALID_PARAMS = -32602;

const INSTRUCTIONS =
  'HailBytes security tools: CVSS scoring, CVE lookup and prioritisation (CISA KEV, EPSS), website security headers and CSP grading, ' +
  'SBOM vulnerability scanning/diff/quality, pentest scope checking, password strength and generation, phishing-simulation template linting, ' +
  'SPF/DKIM/DMARC email security, CAIQ-Lite questionnaire validation and MCP config security scanning. ' +
  `Every tool call needs the user's own RapidAPI key (header X-RapidAPI-Key) with the free Basic plan of the matching API at ${RAPIDAPI_URL}.`;

const CORS_HEADERS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers':
    'Content-Type, Accept, Authorization, X-RapidAPI-Key, Mcp-Protocol-Version, Mcp-Session-Id, Last-Event-ID',
  'Access-Control-Max-Age': '86400',
};

function json(body: unknown, status = 200, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...CORS_HEADERS, ...extra },
  });
}

function rpcError(id: JsonRpcId, error: JsonRpcError) {
  return { jsonrpc: '2.0' as const, id, error };
}

function rpcResult(id: JsonRpcId, result: unknown) {
  return { jsonrpc: '2.0' as const, id, result };
}

function toolError(text: string) {
  return { content: [{ type: 'text', text }], isError: true };
}

/** Successful result: the JSON as text (for older clients) plus the same object as structuredContent. */
function toolResult(text: string, structuredContent: Record<string, unknown>) {
  return { content: [{ type: 'text', text }], structuredContent, isError: false };
}

/** The caller's RapidAPI key from X-RapidAPI-Key or Authorization: Bearer. Never logged. */
export function getApiKey(req: Request): string | null {
  const direct = req.headers.get('x-rapidapi-key')?.trim();
  if (direct) return direct;
  const auth = req.headers.get('authorization')?.trim();
  if (auth) {
    const m = /^Bearer\s+(.+)$/i.exec(auth);
    if (m && m[1].trim()) return m[1].trim();
  }
  return null;
}

function missingKeyMessage(tool: ToolDef): string {
  return [
    'No RapidAPI key was sent, so this tool cannot run.',
    '',
    'This MCP server uses your own RapidAPI key. To get one (free):',
    `1. Sign in at ${RAPIDAPI_URL} and open the "${tool.api.name}" API (and any other HailBytes APIs you want to use).`,
    '2. Subscribe to its free Basic plan.',
    '3. Copy your key (X-RapidAPI-Key) from the API playground.',
    '4. Add it to your MCP client config as the header "X-RapidAPI-Key: <your key>" (or "Authorization: Bearer <your key>") and reconnect.',
  ].join('\n');
}

function serverInfo(origin: string) {
  return {
    name: SERVER_NAME,
    version: SERVER_VERSION,
    description: 'Remote MCP server for the HailBytes security APIs (bring your own RapidAPI key).',
    mcp: {
      endpoint: `${origin}/mcp`,
      transport: 'streamable-http (POST, JSON responses, stateless)',
      protocolVersions: SUPPORTED_PROTOCOL_VERSIONS,
      auth: 'Send your RapidAPI key as header "X-RapidAPI-Key: <key>" or "Authorization: Bearer <key>".',
    },
    setup: {
      getKey: `Subscribe to the free Basic plan of each HailBytes API you want at ${RAPIDAPI_URL} and copy your X-RapidAPI-Key.`,
      claudeCode: `claude mcp add --transport http hailbytes-security ${origin}/mcp --header "X-RapidAPI-Key: YOUR_KEY"`,
      claudeDesktop: `npx mcp-remote ${origin}/mcp --header "X-RapidAPI-Key:\${RAPIDAPI_KEY}"`,
      docs: 'https://github.com/hailbytes/security-mcp',
    },
    tools: TOOLS.map((t) => t.name),
    privacy: 'Requests are forwarded to RapidAPI and the HailBytes API; this server stores and logs nothing.',
  };
}

// ---------- upstream ----------

function buildUpstream(tool: ToolDef, args: Record<string, unknown>): { url: string; body?: string } {
  const base = `https://${tool.api.host}${tool.path}`;
  if (tool.method === 'GET') {
    const qs = new URLSearchParams();
    for (const [k, v] of Object.entries(args)) {
      if (v === undefined || v === null) continue;
      qs.set(k, Array.isArray(v) ? v.join(',') : String(v));
    }
    const q = qs.toString();
    return { url: q ? `${base}?${q}` : base };
  }
  return { url: base, body: JSON.stringify(args) };
}

function truncate(text: string): string {
  if (text.length <= MAX_RESULT_CHARS) return text;
  return (
    text.slice(0, MAX_RESULT_CHARS) +
    `\n\n[Truncated: the response was ${text.length.toLocaleString('en-US')} characters; only the first ${MAX_RESULT_CHARS.toLocaleString('en-US')} are shown. Narrow the request (fewer items, no detail/extra outputs) to see the rest.]`
  );
}

function upstreamErrorMessage(status: number, parsed: unknown, raw: string): string {
  let msg = '';
  if (parsed && typeof parsed === 'object') {
    const p = parsed as Record<string, unknown>;
    const e = p.error;
    if (typeof p.message === 'string') msg = p.message;
    else if (typeof e === 'string') msg = e;
    else if (e && typeof e === 'object' && typeof (e as Record<string, unknown>).message === 'string')
      msg = (e as Record<string, string>).message;
  }
  if (!msg) msg = raw.slice(0, 2000) || '(empty response)';
  return msg;
}

async function callTool(tool: ToolDef, args: Record<string, unknown>, apiKey: string, deps: Deps) {
  const { url, body } = buildUpstream(tool, args);
  const headers: Record<string, string> = {
    'X-RapidAPI-Key': apiKey,
    'X-RapidAPI-Host': tool.api.host,
    Accept: 'application/json',
  };
  if (body !== undefined) headers['Content-Type'] = 'application/json';

  let res: Response;
  try {
    res = await deps.fetch(url, {
      method: tool.method,
      headers,
      body,
      signal: AbortSignal.timeout(deps.timeoutMs ?? UPSTREAM_TIMEOUT_MS),
    });
  } catch (err) {
    const name = (err as Error)?.name;
    if (name === 'TimeoutError' || name === 'AbortError')
      return toolError(`The ${tool.api.name} API did not answer within ${(deps.timeoutMs ?? UPSTREAM_TIMEOUT_MS) / 1000} s. Try again, or send a smaller request.`);
    return toolError(`Could not reach the ${tool.api.name} API on RapidAPI: ${(err as Error)?.message ?? 'network error'}.`);
  }

  const raw = await res.text();
  let parsed: unknown;
  try {
    parsed = raw ? JSON.parse(raw) : null;
  } catch {
    parsed = undefined;
  }

  if (!res.ok) {
    const msg = upstreamErrorMessage(res.status, parsed, raw);
    let hint = '';
    if (res.status === 401 || res.status === 403)
      hint = `\n\nCheck your RapidAPI key and that you are subscribed (the free Basic plan is enough) to the "${tool.api.name}" API at ${RAPIDAPI_URL}.`;
    else if (res.status === 429)
      hint = `\n\nYou have hit the rate limit or quota of your "${tool.api.name}" plan on RapidAPI. Wait, or upgrade the plan at ${RAPIDAPI_URL}.`;
    return toolError(`${tool.api.name} API error (HTTP ${res.status}): ${msg}${hint}`);
  }

  // Every tool declares an outputSchema, so a successful result must carry structuredContent
  // (MCP 2025-06-18). All HailBytes endpoints answer 2xx with a JSON object; anything else is an error.
  if (!isObject(parsed)) {
    return toolError(
      `The ${tool.api.name} API returned an unexpected response (HTTP ${res.status}, not a JSON object): ${raw.slice(0, 2000) || '(empty response)'}`,
    );
  }
  return toolResult(truncate(JSON.stringify(parsed, null, 2)), parsed);
}

// ---------- JSON-RPC ----------

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** Returns a JSON-RPC response object, or null for notifications / client responses. */
async function handleMessage(msg: unknown, req: Request, deps: Deps): Promise<unknown | null> {
  if (!isObject(msg) || msg.jsonrpc !== '2.0') {
    return rpcError(isObject(msg) && isValidId(msg.id) ? (msg.id as JsonRpcId) : null, {
      code: INVALID_REQUEST,
      message: 'Invalid Request: expected a JSON-RPC 2.0 object.',
    });
  }
  const hasId = 'id' in msg && msg.id !== undefined;
  // A response from the client (to a server request we never make) or a notification: no reply.
  if (typeof msg.method !== 'string') {
    if (hasId && ('result' in msg || 'error' in msg)) return null;
    return rpcError(isValidId(msg.id) ? (msg.id as JsonRpcId) : null, { code: INVALID_REQUEST, message: 'Invalid Request: missing method.' });
  }
  if (!hasId) return null; // notifications (notifications/initialized, cancelled, ...) need no reply
  if (!isValidId(msg.id)) return rpcError(null, { code: INVALID_REQUEST, message: 'Invalid Request: id must be a string or number.' });
  const id = msg.id as JsonRpcId;
  const params = isObject(msg.params) ? msg.params : {};

  switch (msg.method) {
    case 'initialize': {
      const requested = typeof params.protocolVersion === 'string' ? params.protocolVersion : '';
      const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.includes(requested) ? requested : DEFAULT_PROTOCOL_VERSION;
      return rpcResult(id, {
        protocolVersion,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: SERVER_NAME, title: 'HailBytes Security', version: SERVER_VERSION },
        instructions: INSTRUCTIONS,
      });
    }
    case 'ping':
      return rpcResult(id, {});
    case 'tools/list':
      return rpcResult(id, { tools: listTools() });
    case 'tools/call': {
      const name = params.name;
      if (typeof name !== 'string') return rpcError(id, { code: INVALID_PARAMS, message: 'Invalid params: "name" is required.' });
      const tool = TOOLS_BY_NAME.get(name);
      if (!tool) return rpcError(id, { code: INVALID_PARAMS, message: `Unknown tool: ${name}` });
      if (params.arguments !== undefined && !isObject(params.arguments))
        return rpcError(id, { code: INVALID_PARAMS, message: 'Invalid params: "arguments" must be an object.' });
      const args = (params.arguments ?? {}) as Record<string, unknown>;

      const apiKey = getApiKey(req);
      if (!apiKey) return rpcResult(id, toolError(missingKeyMessage(tool)));

      const required = (tool.inputSchema.required as string[] | undefined) ?? [];
      const missing = required.filter((k) => args[k] === undefined || args[k] === null || args[k] === '');
      if (missing.length) return rpcResult(id, toolError(`Missing required argument(s): ${missing.join(', ')}.`));

      return rpcResult(id, await callTool(tool, args, apiKey, deps));
    }
    // Harmless optional methods some clients probe for.
    case 'resources/list':
      return rpcResult(id, { resources: [] });
    case 'prompts/list':
      return rpcResult(id, { prompts: [] });
    case 'logging/setLevel':
      return rpcResult(id, {});
    default:
      return rpcError(id, { code: METHOD_NOT_FOUND, message: `Method not found: ${msg.method}` });
  }
}

function isValidId(id: unknown): boolean {
  return typeof id === 'string' || (typeof id === 'number' && Number.isFinite(id));
}

async function handleMcpPost(req: Request, deps: Deps): Promise<Response> {
  let payload: unknown;
  try {
    payload = JSON.parse(await req.text());
  } catch {
    return json(rpcError(null, { code: PARSE_ERROR, message: 'Parse error: the request body is not valid JSON.' }), 400);
  }

  if (Array.isArray(payload)) {
    if (payload.length === 0) return json(rpcError(null, { code: INVALID_REQUEST, message: 'Invalid Request: empty batch.' }), 400);
    const out = (await Promise.all(payload.map((m) => handleMessage(m, req, deps)))).filter((r) => r !== null);
    return out.length ? json(out) : new Response(null, { status: 202, headers: CORS_HEADERS });
  }

  const out = await handleMessage(payload, req, deps);
  return out === null ? new Response(null, { status: 202, headers: CORS_HEADERS }) : json(out);
}

export async function handle(req: Request, deps: Deps): Promise<Response> {
  const url = new URL(req.url);
  const path = url.pathname.replace(/\/+$/, '') || '/';

  if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS_HEADERS });

  // Glama connector ownership proof (public token, not a secret).
  if ((path === '/mcp/.well-known/glama.json' || path === '/.well-known/glama.json') && (req.method === 'GET' || req.method === 'HEAD')) {
    return json({ $schema: 'https://glama.ai/mcp/schemas/connector.json', claim: 'glama_claim_XPEnTM89vA1FmTMpRoEtmCYBe8RYHdOQ' });
  }

  if (path === '/mcp') {
    if (req.method === 'POST') return handleMcpPost(req, deps);
    return json(
      {
        error: 'Method Not Allowed',
        message:
          'This MCP server is stateless and does not offer a server-to-client SSE stream. Send JSON-RPC requests with POST /mcp (Streamable HTTP transport).',
      },
      405,
      { Allow: 'POST, OPTIONS' },
    );
  }

  if ((path === '/' || path === '/health') && (req.method === 'GET' || req.method === 'HEAD')) {
    return json({ status: 'ok', ...serverInfo(url.origin) });
  }

  return json({ error: 'Not Found', message: 'The MCP endpoint is POST /mcp. See GET / for setup instructions.' }, 404);
}

export default {
  fetch(req: Request): Promise<Response> {
    return handle(req, { fetch: (input, init) => fetch(input, init) });
  },
} satisfies ExportedHandler;

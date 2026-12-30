// HailBytes Security MCP: a stateless remote MCP server (Streamable HTTP, JSON responses)
// that forwards tool calls to the HailBytes security APIs on RapidAPI with the caller's key.
// Seven tools also run without a key on HailBytes' free public endpoint (see FreeRoute in tools.ts).

import { listTools, TOOLS, TOOLS_BY_NAME, type ToolDef } from './tools';
import {
  DEFAULT_PROTOCOL_VERSION,
  FREE_CLIENT_HEADER,
  FREE_CLIENT_NAME,
  MAX_RESULT_CHARS,
  PUBLIC_API_BASE,
  RAPIDAPI_LISTING_BASE,
  SERVER_NAME,
  SERVER_VERSION,
  SUPPORTED_PROTOCOL_VERSIONS,
  UPSTREAM_TIMEOUT_MS,
} from './constants';

export interface Deps {
  /** Outbound fetch for RapidAPI calls. */
  fetch: (input: string, init: RequestInit) => Promise<Response>;
  /** Outbound fetch for the free endpoint (a service binding in the Worker). Defaults to fetch. */
  freeFetch?: (input: string, init: RequestInit) => Promise<Response>;
  /** Base URL of the free endpoint, e.g. https://host/public. Defaults to PUBLIC_API_BASE. */
  freeBase?: string;
  timeoutMs?: number;
}

/** Worker bindings and variables this entry reads. */
interface Env {
  /** Optional service binding to the HailBytes API Worker's free endpoint. */
  HAILBYTES_API?: { fetch(input: string | URL | Request, init?: RequestInit): Promise<Response> };
  /** Optional override of the free endpoint base (for local runs). */
  HAILBYTES_PUBLIC_API_BASE?: string;
}

type JsonRpcId = string | number | null;
interface JsonRpcError {
  code: number;
  message: string;
  data?: unknown;
}

/** Most JSON-RPC messages one POST /mcp may carry. */
const MAX_BATCH = 20;
const PARSE_ERROR = -32700;
const INVALID_REQUEST = -32600;
const METHOD_NOT_FOUND = -32601;
const INVALID_PARAMS = -32602;

/** Tools that also run without a key (the free endpoint routes), by name. */
const FREE_TOOLS = TOOLS.filter((t) => t.free).map((t) => t.name);

const INSTRUCTIONS =
  'HailBytes security tools: CVSS scoring, CVE lookup and prioritisation (CISA KEV, EPSS), website security headers and CSP grading, ' +
  'SBOM vulnerability scanning/diff/quality, pentest scope checking, password strength and generation, phishing-simulation template linting, ' +
  'SPF/DKIM/DMARC email security, CAIQ-Lite questionnaire validation and MCP config security scanning. ' +
  `Seven tools (${FREE_TOOLS.join(', ')}) also work without a key on HailBytes' free endpoint, rate limited, for simple inputs. ` +
  `Every other tool call needs the user's own RapidAPI key (header X-RapidAPI-Key) with the free Basic plan of the matching API, listed at ${RAPIDAPI_LISTING_BASE}/<slug>.`;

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

/** Public listing page of the API a tool uses. */
function listingUrl(tool: ToolDef): string {
  return `${RAPIDAPI_LISTING_BASE}/${tool.api.slug}`;
}

function missingKeyMessage(tool: ToolDef, freeRefused = false): string {
  return [
    'No RapidAPI key was sent, so this tool cannot run.' +
      (freeRefused ? ' Without a key this tool runs on the free endpoint only for simple inputs; this input needs a key.' : ''),
    '',
    `Tools that work without a key: ${FREE_TOOLS.join(', ')}.`,
    '',
    'To use this tool, get a key (free plan):',
    `1. Open the "${tool.api.name}" API listing at ${listingUrl(tool)} and subscribe to its free Basic plan.`,
    '2. Copy your key (X-RapidAPI-Key) from the API playground.',
    '3. Add it to your MCP client config as the header "X-RapidAPI-Key: <your key>" (or "Authorization: Bearer <your key>") and reconnect.',
  ].join('\n');
}

function serverInfo(origin: string) {
  return {
    name: SERVER_NAME,
    version: SERVER_VERSION,
    description: 'Remote MCP server for the HailBytes security APIs (free tools work without a key; the rest bring your own RapidAPI key).',
    mcp: {
      endpoint: `${origin}/mcp`,
      transport: 'streamable-http (POST, JSON responses, stateless)',
      protocolVersions: SUPPORTED_PROTOCOL_VERSIONS,
      auth: 'Optional for the free tools. Other tools need a RapidAPI key as header "X-RapidAPI-Key: <key>" or "Authorization: Bearer <key>".',
    },
    setup: {
      getKey: `Subscribe to the free Basic plan of each HailBytes API you want, from ${RAPIDAPI_LISTING_BASE}/<slug>. The slugs are in the tool table of the README (https://github.com/hailbytes/security-mcp#tools); a keyed tool's error names its exact listing. Then copy your X-RapidAPI-Key.`,
      claudeCode: `claude mcp add --transport http hailbytes-security ${origin}/mcp --header "X-RapidAPI-Key: YOUR_KEY"`,
      claudeDesktop: `npx mcp-remote ${origin}/mcp --header "X-RapidAPI-Key:\${RAPIDAPI_KEY}"`,
      docs: 'https://github.com/hailbytes/security-mcp',
    },
    tools: TOOLS.map((t) => t.name),
    freeTools: FREE_TOOLS,
    privacy:
      "Keyed calls are forwarded to RapidAPI and the HailBytes API. Keyless calls of the free tools send their arguments to HailBytes' free endpoint. This server stores and logs nothing.",
  };
}

// ---------- upstream ----------

/** One request: GET sends the arguments as the query string, POST as a JSON body. */
function buildRequest(method: 'GET' | 'POST', base: string, args: Record<string, unknown>): { url: string; body?: string } {
  if (method === 'GET') {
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

/** Where a tool call goes: RapidAPI with the caller's key, or HailBytes' free endpoint without one. */
type Route = { kind: 'key'; apiKey: string } | { kind: 'free'; base: string; clientIp?: string };

/** Message for a failed free-endpoint call. 403 means the endpoint is not deployed for this client yet. */
function freeErrorMessage(tool: ToolDef, status: number, msg: string): string {
  const key = `Use a key for unlimited calls: ${listingUrl(tool)}.`;
  if (status === 403)
    return `${tool.api.name}: HailBytes' free endpoint refused this client (HTTP 403). The free endpoint has not been redeployed with support for this client yet. ${key}`;
  if (status === 404)
    return `${tool.api.name}: this input is not available on HailBytes' free endpoint (HTTP 404). ${key}`;
  if (status === 429)
    return `${tool.api.name}: too many free calls from your address (HTTP 429). Wait a minute and try again. ${key}`;
  return `${tool.api.name}: HailBytes' free endpoint returned HTTP ${status}: ${msg}`;
}

async function callTool(tool: ToolDef, args: Record<string, unknown>, route: Route, deps: Deps) {
  const isFree = route.kind === 'free';
  const headers: Record<string, string> = { Accept: 'application/json' };
  let url: string;
  let method: 'GET' | 'POST';
  let body: string | undefined;
  if (route.kind === 'key') {
    ({ url, body } = buildRequest(tool.method, `https://${tool.api.host}${tool.path}`, args));
    method = tool.method;
    headers['X-RapidAPI-Key'] = route.apiKey;
    headers['X-RapidAPI-Host'] = tool.api.host;
  } else {
    const free = tool.free!;
    const freeArgs = free.args ? (free.args(args) ?? {}) : args;
    ({ url, body } = buildRequest(free.method, `${route.base}${free.path}`, freeArgs));
    method = free.method;
    headers[FREE_CLIENT_HEADER] = FREE_CLIENT_NAME;
    if (route.clientIp) headers['cf-connecting-ip'] = route.clientIp;
  }
  if (body !== undefined) headers['Content-Type'] = 'application/json';

  const send = isFree && deps.freeFetch ? deps.freeFetch : deps.fetch;
  let res: Response;
  try {
    res = await send(url, {
      method,
      headers,
      body,
      signal: AbortSignal.timeout(deps.timeoutMs ?? UPSTREAM_TIMEOUT_MS),
    });
  } catch (err) {
    const name = (err as Error)?.name;
    if (name === 'TimeoutError' || name === 'AbortError')
      return toolError(`The ${tool.api.name} API did not answer within ${(deps.timeoutMs ?? UPSTREAM_TIMEOUT_MS) / 1000} s. Try again, or send a smaller request.`);
    if (isFree)
      return toolError(`Could not reach HailBytes' free endpoint for the ${tool.api.name} API: ${(err as Error)?.message ?? 'network error'}. Try again, or use a key: ${listingUrl(tool)}.`);
    return toolError(`Could not reach the ${tool.api.name} API on RapidAPI: ${(err as Error)?.message ?? 'network error'}.`);
  }

  const raw = await res.text();
  let parsed: unknown;
  try {
    parsed = raw ? JSON.parse(raw) : null;
  } catch {
    parsed = undefined;
  }

  if (isFree) {
    if (!res.ok) return toolError(freeErrorMessage(tool, res.status, upstreamErrorMessage(res.status, parsed, raw)));
  } else if (!res.ok) {
    const msg = upstreamErrorMessage(res.status, parsed, raw);
    let hint = '';
    if (res.status === 401 || res.status === 403)
      hint = `\n\nCheck your RapidAPI key and that you are subscribed (the free Basic plan is enough) to the "${tool.api.name}" API at ${listingUrl(tool)}.`;
    else if (res.status === 429)
      hint = `\n\nYou have hit the rate limit or quota of your "${tool.api.name}" plan on RapidAPI. Wait, or upgrade the plan at ${listingUrl(tool)}.`;
    return toolError(`${tool.api.name} API error (HTTP ${res.status}): ${msg}${hint}`);
  }

  // Every tool declares an outputSchema, so a successful result must carry structuredContent
  // (MCP 2025-06-18). All HailBytes endpoints answer 2xx with a JSON object; anything else is an error.
  if (!isObject(parsed)) {
    return toolError(
      `The ${tool.api.name} API returned an unexpected response (HTTP ${res.status}, not a JSON object): ${raw.slice(0, 2000) || '(empty response)'}`,
    );
  }
  if (!isFree) return toolResult(truncate(JSON.stringify(parsed, null, 2)), parsed);
  const withNote = {
    ...parsed,
    freeTier: {
      mode: 'free-endpoint',
      note: "Answered by HailBytes' free endpoint without a key: rate limited per IP. The arguments were sent to HailBytes.",
      keyedListing: listingUrl(tool),
    },
  };
  return toolResult(truncate(JSON.stringify(withNote, null, 2)), withNote);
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

      const required = (tool.inputSchema.required as string[] | undefined) ?? [];
      const missing = required.filter((k) => args[k] === undefined || args[k] === null || args[k] === '');

      const apiKey = getApiKey(req);
      if (apiKey) {
        if (missing.length) return rpcResult(id, toolError(`Missing required argument(s): ${missing.join(', ')}.`));
        return rpcResult(id, await callTool(tool, args, { kind: 'key', apiKey }, deps));
      }

      // No key: only the free-endpoint tools run, and only for inputs the free route accepts.
      if (!tool.free) return rpcResult(id, toolError(missingKeyMessage(tool)));
      if (missing.length) return rpcResult(id, toolError(`Missing required argument(s): ${missing.join(', ')}.`));
      if (tool.free.args && tool.free.args(args) === null) return rpcResult(id, toolError(missingKeyMessage(tool, true)));
      const route: Route = {
        kind: 'free',
        base: deps.freeBase ?? PUBLIC_API_BASE,
        clientIp: req.headers.get('cf-connecting-ip') ?? undefined,
      };
      return rpcResult(id, await callTool(tool, args, route, deps));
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
    // Each message can cost a free-endpoint call (one HailBytes Worker invocation), so cap the fan-out per POST.
    if (payload.length > MAX_BATCH) return json(rpcError(null, { code: INVALID_REQUEST, message: `Invalid Request: a batch may hold at most ${MAX_BATCH} messages.` }), 400);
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
  fetch(req: Request, env: Env): Promise<Response> {
    // The service binding serves the free tools; an explicit base (local runs) uses fetch instead.
    const binding = env.HAILBYTES_PUBLIC_API_BASE ? undefined : env.HAILBYTES_API;
    return handle(req, {
      fetch: (input, init) => fetch(input, init),
      freeFetch: binding ? (input, init) => binding.fetch(input, init) : undefined,
      freeBase: env.HAILBYTES_PUBLIC_API_BASE,
    });
  },
} satisfies ExportedHandler<Env>;

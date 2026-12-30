// Constants shared by the Worker entry (index.ts), the stdio entry and the tests.
// Kept out of index.ts: the Workers runtime rejects an entry module whose named exports are not functions.
export const SERVER_NAME = 'hailbytes-security-mcp';
export const SERVER_VERSION = '1.0.0';
export const SUPPORTED_PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'];
export const DEFAULT_PROTOCOL_VERSION = '2025-06-18';
/** Public RapidAPI listing of each HailBytes API: append the slug from tools.ts APIS. */
export const RAPIDAPI_LISTING_BASE = 'https://rapidapi.com/hailbytes1-hailbytes-default/api';
/** HailBytes' free public endpoint (no key, rate limited per IP). Overridable with HAILBYTES_PUBLIC_API_BASE. */
export const PUBLIC_API_BASE = 'https://hailbytes-security-apis.hailbytes.workers.dev/public';
/** Header that identifies this server to the free endpoint; the endpoint accepts it only without an Origin. */
export const FREE_CLIENT_HEADER = 'x-hailbytes-client';
export const FREE_CLIENT_NAME = 'security-mcp';
export const MAX_RESULT_CHARS = 100_000;
export const UPSTREAM_TIMEOUT_MS = 30_000;

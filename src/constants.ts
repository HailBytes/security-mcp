// Constants shared by the Worker entry (index.ts), the stdio entry and the tests.
// Kept out of index.ts: the Workers runtime rejects an entry module whose named exports are not functions.
export const SERVER_NAME = 'hailbytes-security-mcp';
export const SERVER_VERSION = '1.0.0';
export const SUPPORTED_PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'];
export const DEFAULT_PROTOCOL_VERSION = '2025-06-18';
export const RAPIDAPI_URL = 'https://rapidapi.com/organization/hailbytes1';
export const MAX_RESULT_CHARS = 100_000;
export const UPSTREAM_TIMEOUT_MS = 30_000;

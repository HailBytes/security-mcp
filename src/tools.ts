// Tool catalogue: each MCP tool maps to one HailBytes API endpoint on RapidAPI.
// Request schemas mirror the OpenAPI specs of the HailBytes RapidAPI listings; output schemas
// describe the key fields of each endpoint's 200 response (openapi/<api>.json in hailbytes-rapidapi-workers).

export type JsonSchema = Record<string, unknown>;

export interface ApiInfo {
  /** RapidAPI host; endpoint paths are relative to it. */
  host: string;
  /** Listing name, as shown on the RapidAPI listing page. */
  name: string;
  /** Listing slug: https://rapidapi.com/hailbytes1-hailbytes-default/api/<slug> */
  slug: string;
}

/** A route of the HailBytes free public endpoint that answers the same request as this tool's upstream route. */
export interface FreeRoute {
  method: 'GET' | 'POST';
  /** Path below the free endpoint base, e.g. "/v1/cvss/cve". */
  path: string;
  /** Maps tool arguments to what the free route accepts; null means this input needs a key. Default: pass through. */
  args?: (args: Record<string, unknown>) => Record<string, unknown> | null;
}

export const APIS = {
  cvss: { host: 'cvss-calculator1.p.rapidapi.com', name: 'CVSS Calculator', slug: 'cvss-calculator1' },
  headers: { host: 'security-headers-analyzer1.p.rapidapi.com', name: 'Security Headers Analyzer', slug: 'security-headers-analyzer1' },
  sbom: { host: 'sbom-diff.p.rapidapi.com', name: 'SBOM Diff', slug: 'sbom-diff' },
  scope: { host: 'attack-surface-scope-parser.p.rapidapi.com', name: 'Attack Surface Scope Parser', slug: 'attack-surface-scope-parser' },
  password: { host: 'password-strength-analyzer3.p.rapidapi.com', name: 'Password Strength Analyzer', slug: 'password-strength-analyzer3' },
  phishing: { host: 'phishing-template-linter.p.rapidapi.com', name: 'Phishing Template Linter', slug: 'phishing-template-linter' },
  email: { host: 'dmarc-spf-dkim-checker1.p.rapidapi.com', name: 'DMARC SPF DKIM Checker', slug: 'dmarc-spf-dkim-checker1' },
  caiq: { host: 'caiq-lite-questionnaire-validator.p.rapidapi.com', name: 'CAIQ-Lite Questionnaire Validator', slug: 'caiq-lite-questionnaire-validator' },
  mcpScan: { host: 'mcp-server-security-scanner.p.rapidapi.com', name: 'MCP Server Security Scanner', slug: 'mcp-server-security-scanner' },
} satisfies Record<string, ApiInfo>;

export interface ToolAnnotations {
  title: string;
  readOnlyHint: boolean;
  destructiveHint: boolean;
  idempotentHint: boolean;
  openWorldHint: boolean;
}

export interface ToolDef {
  name: string;
  description: string;
  inputSchema: JsonSchema;
  /**
   * JSON Schema of the successful result (MCP 2025-06-18). Deliberately loose: no "required"
   * and additional properties allowed, so any 200 response object of the endpoint conforms.
   * tools/call returns the parsed response as structuredContent alongside the text.
   */
  outputSchema: JsonSchema;
  annotations: ToolAnnotations;
  api: ApiInfo;
  method: 'GET' | 'POST';
  path: string;
  /** Set when the free public endpoint answers this tool (see FreeRoute). */
  free?: FreeRoute;
}

// ---------- input schema fragments ----------

const str = (description: string, extra: JsonSchema = {}): JsonSchema => ({ type: 'string', description, ...extra });
const bool = (description: string, dflt?: boolean): JsonSchema =>
  dflt === undefined ? { type: 'boolean', description } : { type: 'boolean', description, default: dflt };
const strArray = (description: string, maxItems?: number, minItems?: number): JsonSchema => ({
  type: 'array',
  items: { type: 'string' },
  ...(minItems ? { minItems } : {}),
  ...(maxItems ? { maxItems } : {}),
  description,
});
const objOrString = (description: string): JsonSchema => ({ type: ['object', 'string'], description });

const obj = (properties: Record<string, JsonSchema>, required: string[] = [], description?: string): JsonSchema => ({
  type: 'object',
  ...(description ? { description } : {}),
  properties,
  ...(required.length ? { required } : {}),
  additionalProperties: false,
});

const SEVERITY = ['low', 'medium', 'high', 'critical'];
const GRADES = ['F', 'D', 'C', 'B', 'A', 'A+'];
const FIX_TARGETS = 'nginx, apache, caddy, iis, netlify, cloudflare-pages, vercel, express';
const CVE_PATTERN = '^[Cc][Vv][Ee]-\\d{4}-\\d{4,7}$';

const scopeSchema: JsonSchema = {
  type: ['string', 'array'],
  items: { type: 'string' },
  description:
    'Authorised scope (up to 5,000 entries): an array, or one newline- or comma-separated string. Entries are IPv4 addresses, CIDR ranges, domains and *.wildcard domains; prefix an entry with ! to exclude it (exclusions always win). Example: "example.com\\n*.example.com\\n203.0.113.0/24\\n!vpn.example.com".',
};

const passwordPolicy: JsonSchema = {
  description:
    'Policy to check against: a preset name or a custom rules object. Presets: "nist-800-63b" and "owasp-asvs-5" (min 8 chars, no breached, common or personal-data passwords; they switch the HIBP breach check on), "pci-dss-4" (min 12 chars with letters and digits). An unknown preset name is rejected.',
  type: ['string', 'object'],
  properties: {
    minLength: { type: 'integer' },
    maxLength: { type: 'integer' },
    minScore: { type: 'integer', description: '0-100 strength score.' },
    requireUppercase: { type: 'boolean' },
    requireLowercase: { type: 'boolean' },
    requireLetter: { type: 'boolean' },
    requireDigit: { type: 'boolean' },
    requireSymbol: { type: 'boolean' },
    disallowBreached: { type: 'boolean', description: 'Turns the Have I Been Pwned check on; if HIBP is unreachable this rule fails.' },
    disallowCommon: { type: 'boolean' },
    disallowUserInputs: { type: 'boolean', description: 'Fail when the password contains any of userInputs.' },
  },
};

const sbomInput = (what: string) =>
  objOrString(`${what}: CycloneDX JSON or SPDX JSON (as an object or a JSON string), or a CycloneDX XML string (no DOCTYPE/ENTITY). Up to 20,000 components and 6 MB per request.`);

const caiqInput = (what: string) =>
  objOrString(`${what}: a CSA CAIQ-Lite response object ({vendor, product, version, completedAt, controls: [{id, domain, title, answer, evidence?, comment?}]}), or a JSON/YAML string of one. Up to 2,000 controls.`);

const ann = (title: string, openWorld: boolean): ToolAnnotations => ({
  title,
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: openWorld,
});

// ---------- output schema fragments (loose: no "required", extra properties allowed) ----------

const o = (properties: Record<string, JsonSchema>, description?: string): JsonSchema => ({
  type: 'object',
  ...(description ? { description } : {}),
  properties,
});
const oAny = (description: string): JsonSchema => ({ type: 'object', description });
const a = (items: JsonSchema, description?: string): JsonSchema => ({ type: 'array', ...(description ? { description } : {}), items });
const S = (description?: string): JsonSchema => (description ? { type: 'string', description } : { type: 'string' });
const N = (description?: string): JsonSchema => (description ? { type: 'number', description } : { type: 'number' });
const I = (description?: string): JsonSchema => (description ? { type: 'integer', description } : { type: 'integer' });
const B = (description?: string): JsonSchema => (description ? { type: 'boolean', description } : { type: 'boolean' });
const nullable = (type: string, description: string): JsonSchema => ({ type: [type, 'null'], description });
const strings = (description?: string): JsonSchema => a({ type: 'string' }, description);

const cvssResultOut: Record<string, JsonSchema> = {
  score: N('Most specific score the vector supports: environmental > temporal/threat > base.'),
  severity: S('None, Low, Medium, High or Critical.'),
  version: S('2.0, 3.0, 3.1 or 4.0.'),
  vector: S('Canonical vector (spec metric order, Not Defined values dropped).'),
  baseScore: N(),
  baseSeverity: S(),
  temporalScore: nullable('number', 'v2/v3: null when no temporal metric is set.'),
  environmentalScore: nullable('number', 'v2/v3: null when no environmental metric is set.'),
  impactSubScore: N('v2/v3 only.'),
  exploitabilitySubScore: N('v2/v3 only.'),
  nomenclature: S('v4.0 only: CVSS-B, CVSS-BT, CVSS-BE or CVSS-BTE.'),
  macroVector: S('v4.0 only.'),
  metrics: oAny('Metric abbreviation -> value.'),
  metricDetails: a(o({ key: S(), name: S(), value: S(), valueName: S() }), 'Readable metric names and values.'),
};

const cveOut = o({
  cve: S(),
  kev: nullable('object', 'CISA KEV entry: {listed:true, dateAdded, dueDate, requiredAction, knownRansomwareCampaignUse, ...}; {listed:false} when not on KEV; null when the KEV feed was unavailable.'),
  epss: nullable('object', '{score (0-1 probability of exploitation in 30 days), percentile, date}; null when EPSS has no score for the CVE or was unavailable.'),
  cvss: oAny('{score, severity, baseScore, version, vector, source: request | cna | cisa-adp}; absent when no vector is known.'),
  cvssError: S('Why the vector you sent could not be scored.'),
  record: nullable('object', 'cve.org record {state, title, description, assigner, published, updated, cwes, cvss, ssvc}; null when the id is not in the CVE List; absent when not requested or the lookup failed.'),
  priority: o({ level: S('immediate, high, medium or low.'), reasons: strings() }),
  links: o({ nvd: S(), cveOrg: S() }),
});

const sourcesOut = oAny('Status of each live source (kev, epss, record): status ok | partial | unavailable, with an error message when not ok.');

const headersReportOut: Record<string, JsonSchema> = {
  grade: S('A+, A, B, C, D or F.'),
  score: N(),
  maxScore: N(),
  percentage: N(),
  passed: B('Present when minGrade was sent: grade is at or above minGrade.'),
  headers: a(o({ header: S(), score: N(), maxScore: N(), status: S('good, warning, missing or error.'), findings: strings(), recommendations: strings() }), 'One entry per graded header.'),
  additionalFindings: a(o({ id: S(), severity: S('info, low, medium or high.'), title: S(), detail: S(), recommendation: S() }), 'Checks outside the graded set (leaks, CORS, deprecated headers, CSP quality, HSTS preload); they do not change the grade.'),
  findingCounts: o({ high: I(), medium: I(), low: I(), info: I() }),
  fix: oAny('Present when fix was sent: {set, remove, snippets: {<target>: config text}, notes}.'),
  cspEvaluation: oAny('Present when a Content-Security-Policy header exists: the csp_evaluate result for it.'),
  analyzedAt: S(),
};

const sbomPolicyOut = (violation: Record<string, JsonSchema>, extra: Record<string, JsonSchema> = {}) =>
  o(
    {
      passed: B('false when any policy rule is violated.'),
      violations: a(o({ rule: S('The policy key that failed, e.g. failOnSeverity.'), message: S(), ...violation })),
      ...extra,
    },
    'Present only when a policy was sent.',
  );

// ---------- the tools ----------

export const TOOLS: ToolDef[] = [
  // CVSS Calculator
  {
    name: 'cvss_score',
    description:
      'Calculate one CVSS score and severity with the official FIRST algorithms (v4.0, v3.1, v3.0, v2.0, including temporal/threat, environmental and v4 supplemental metrics). Send either "vector", or "version" plus "metrics" to build and score the canonical vector. Returns score and severity (the most specific score the vector supports), baseScore, sub-scores, the canonical vector and readable metric names; an unknown metric or value returns an error naming it. Pure calculation, no external lookups. Use cvss_batch instead for more than one vector, and cve_lookup when you have a CVE id rather than a vector. Works without a key too for a vector alone (free tier, rate limited).',

    inputSchema: obj({
      vector: str('CVSS vector, e.g. "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" or "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N". v2 vectors may be bare ("AV:N/AC:L/Au:N/C:P/I:P/A:P"). Takes precedence over "metrics".', { maxLength: 512 }),
      version: str('CVSS version; required with "metrics", ignored with "vector".', { enum: ['2.0', '3.0', '3.1', '4.0'] }),
      metrics: {
        type: 'object',
        additionalProperties: { type: 'string' },
        description: 'Alternative to "vector": metric abbreviation -> value for "version", e.g. {"AV":"N","AC":"L","PR":"N","UI":"N","S":"U","C":"H","I":"H","A":"H"}. All base metrics of that version are needed.',
      },
    }),
    outputSchema: o(cvssResultOut),
    annotations: ann('Score a CVSS vector', false),
    api: APIS.cvss,
    free: {
      method: 'GET',
      path: '/v1/cvss/calculate',
      args: (a) => (typeof a.vector === 'string' && a.version === undefined && a.metrics === undefined ? { vector: a.vector } : null),
    },
    method: 'POST',
    path: '/calculate',
  },
  {
    name: 'cvss_batch',
    description:
      'Score 1-100 CVSS vectors (any mix of v2.0-v4.0) in one call, e.g. to re-score a scanner export or ticket backlog. Partial failure is per item: an invalid vector gets {index, vector, error, errorCode} instead of failing the call, and the top level reports count, succeeded and failed. More than 100 vectors is rejected with an error, so split longer lists. Pure calculation, no external lookups. Use cvss_score instead for one vector or to build a vector from metric values.',
    inputSchema: obj({ vectors: strArray('CVSS vectors to score, 1-100, each at most 512 characters. Results keep this order via "index".', 100, 1) }, ['vectors']),
    outputSchema: o({
      count: I(),
      succeeded: I(),
      failed: I(),
      results: a(o({ index: I('Position in the input list.'), ...cvssResultOut, error: S('Present instead of scores when the vector is invalid.'), errorCode: S() }), 'One entry per input vector, in input order.'),
    }),
    annotations: ann('Score many CVSS vectors', false),
    api: APIS.cvss,
    method: 'POST',
    path: '/batch',
  },
  {
    name: 'cve_lookup',
    description:
      'Get the full picture of one CVE: its cve.org record (title, description, CWEs, CVSS, CISA SSVC), CISA KEV status (due date, required action, ransomware use), FIRST EPSS exploit probability and percentile, and a patch priority (immediate | high | medium | low) with reasons. Use it for "how bad is CVE-…" or "is it exploited"; use cve_prioritize instead to rank several CVEs, and cvss_score to score a vector without a CVE id. Each call queries cve.org, CISA KEV and FIRST EPSS live: a CVE not on KEV returns kev.listed=false, one without an EPSS score returns epss=null, and an id missing from the CVE List returns record=null rather than an error. If a source is down its field is null and "sources" says why; only when KEV and EPSS are both down does the call fail (retry in a minute). Works without a key too (free tier, rate limited).',

    inputSchema: obj(
      {
        id: str('CVE id, e.g. "CVE-2024-3400" (case-insensitive). A malformed id is rejected.', { pattern: CVE_PATTERN }),
        vector: str('Optional CVSS vector to use instead of the one in the CVE record when computing cvss and priority. If it is invalid, "cvssError" explains why and the priority ignores CVSS.', { maxLength: 512 }),
        record: bool('Fetch the cve.org record (description, CWEs, CVSS, SSVC). Set false for a faster KEV + EPSS-only answer; the priority then uses only KEV, EPSS and any "vector" you send.', true),
      },
      ['id'],
    ),
    outputSchema: { ...cveOut, properties: { ...(cveOut.properties as Record<string, JsonSchema>), sources: sourcesOut } },
    annotations: ann('Look up a CVE (KEV, EPSS, record)', true),
    api: APIS.cvss,
    free: { method: 'GET', path: '/v1/cvss/cve' },
    method: 'GET',
    path: '/cve',
  },
  {
    name: 'cve_prioritize',
    description:
      'Rank 1-100 CVEs by patch urgency from CISA KEV status, FIRST EPSS probability and CVSS, most urgent first, with counts per priority level. Levels: immediate (on KEV, or CISA SSVC reports active exploitation), high (EPSS >= 0.1, or CVSS >= 9 with EPSS >= 0.01), medium (EPSS >= 0.01 or CVSS >= 7), low otherwise. Use it to triage a backlog or scanner output; use cve_lookup instead for one CVE\'s full record. Queries KEV and EPSS live (plus cve.org with record=true); unknown CVEs still get a row (kev.listed=false, epss=null, low priority), and the call fails only if KEV and EPSS are both unavailable. More than 100 ids or a malformed id is rejected.',
    inputSchema: obj(
      {
        ids: { ...strArray('CVE ids, e.g. ["CVE-2024-3400", "CVE-2023-4966"]; case-insensitive, 1-100.', 100, 1), items: { type: 'string', pattern: CVE_PATTERN } },
        vectors: {
          type: 'object',
          additionalProperties: { type: 'string' },
          description: 'Optional map of CVE id -> CVSS vector, e.g. {"CVE-2024-3400": "CVSS:3.1/AV:N/..."}. Used for that CVE\'s CVSS and priority, overriding the record\'s vector. Without vectors or record=true, priority uses only KEV and EPSS.',
        },
        record: bool('Also fetch each CVE\'s cve.org record so its CVSS and SSVC feed the priority (slower). Default false.', false),
        sort: str('"priority" (default: most urgent first, ties by EPSS) or "input" (keep your order).', { enum: ['priority', 'input'], default: 'priority' }),
      },
      ['ids'],
    ),
    outputSchema: o({
      count: I(),
      summary: o({ immediate: I(), high: I(), medium: I(), low: I(), kevListed: I() }),
      sources: sourcesOut,
      results: a(cveOut, 'One entry per CVE, sorted by priority unless sort="input".'),
    }),
    annotations: ann('Prioritise CVEs by KEV/EPSS/CVSS', true),
    api: APIS.cvss,
    method: 'POST',
    path: '/cve/batch',
  },

  // Security Headers Analyzer
  {
    name: 'security_headers_scan',
    description:
      'Fetch a public website and grade its HTTP security headers A+ to F: HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, plus cookie, CORS and information-leak findings, with optional ready-to-paste server config to fix them. The API makes a live GET request (10 s timeout, up to 5 redirects); private, local or internal addresses, embedded credentials and ports other than 80/443/8080/8443 are refused, and an unreachable or unresolvable site returns an error. Use security_headers_analyze instead for internal/staging sites or headers you already have, and csp_evaluate to review just a CSP string. Works without a key too (free tier, rate limited).',

    inputSchema: obj(
      {
        url: str('Public http(s) URL to scan, e.g. "https://example.com". Include the scheme.', { maxLength: 2048 }),
        minGrade: str('CI gate: adds "passed": true when the grade is at or above this.', { enum: GRADES }),
        fix: str(`Adds "fix" with config snippets for these targets: comma-separated list of ${FIX_TARGETS}, or "all". Omit for no snippets.`),
      },
      ['url'],
    ),
    outputSchema: o({
      url: S(),
      finalUrl: S('URL after redirects.'),
      ...headersReportOut,
      fetch: o({ status: I(), redirects: strings(), elapsedMs: I() }),
      rawHeaders: oAny('The response headers that were graded.'),
    }),
    annotations: ann('Scan a website\'s security headers', true),
    api: APIS.headers,
    free: { method: 'GET', path: '/v1/security-headers/scan' },
    method: 'GET',
    path: '/scan',
  },
  {
    name: 'security_headers_analyze',
    description:
      'Grade a set of HTTP response headers you already have, A+ to F, without fetching anything: the same graded headers and extra findings as security_headers_scan, a CSP evaluation when a Content-Security-Policy header is present, and optional fix snippets. Use it for staging or internal sites the scanner cannot reach, or headers captured by curl, a proxy or a crawler; use security_headers_scan instead for a public URL, and csp_evaluate for a CSP string alone. Offline analysis; at most 100 headers, each value a string.',
    inputSchema: obj(
      {
        headers: { type: 'object', additionalProperties: { type: 'string' }, description: 'Response headers as name -> value (names in any case), e.g. {"Strict-Transport-Security": "max-age=63072000"}. Max 100.' },
        minGrade: str('CI gate: adds "passed": true when the grade is at or above this.', { enum: GRADES }),
        fix: str(`Adds "fix" with config snippets for these targets: comma-separated list of ${FIX_TARGETS}, or "all".`),
      },
      ['headers'],
    ),
    outputSchema: o(headersReportOut),
    annotations: ann('Grade a set of security headers', false),
    api: APIS.headers,
    method: 'POST',
    path: '/analyze',
  },
  {
    name: 'csp_evaluate',
    description:
      "Evaluate one Content-Security-Policy string the way browsers parse it and return a 0-100 score, an A+ to F grade, a strict flag and findings sorted most severe first: unquoted keywords ('self' written as self), misspelled or duplicate directives, 'unsafe-inline'/'unsafe-eval', wildcard, data: and http: script sources, allowlisted hosts that enable bypasses (JSONP/CDNs), 'strict-dynamic' without a nonce, and missing object-src, base-uri, frame-ancestors, form-action or reporting. Non-strict policies also get a suggested nonce-based policy. Offline analysis. Use security_headers_scan or security_headers_analyze instead to grade all security headers of a site. Works without a key too (free tier, rate limited).",

    inputSchema: obj(
      { policy: str('The CSP header value, e.g. "default-src \'self\'; script-src \'self\' https://cdn.example.com". A leading "Content-Security-Policy:" (or "-Report-Only:") is stripped. Max 16,384 characters.', { maxLength: 16384 }) },
      ['policy'],
    ),
    outputSchema: o({
      policy: S(),
      directives: a(o({ name: S(), values: strings() })),
      score: N('0-100: each high finding costs 25, medium 10, low 3.'),
      grade: S('A+, A, B, C, D or F.'),
      strict: B('Scripts are allowed only by nonce or hash.'),
      findings: a(o({ id: S(), severity: S('high, medium, low or info.'), title: S(), recommendation: S() }), 'Most severe first.'),
      counts: oAny('Findings per severity.'),
      suggestedPolicy: S('Present when the policy is not strict: a nonce-based strict policy keeping your other directives.'),
      notes: strings(),
    }),
    annotations: ann('Evaluate a Content-Security-Policy', false),
    api: APIS.headers,
    free: { method: 'POST', path: '/v1/security-headers/csp' },
    method: 'POST',
    path: '/csp',
  },

  // SBOM Diff
  {
    name: 'sbom_scan',
    description:
      'Find known vulnerabilities in one SBOM (CycloneDX or SPDX): every component with a versioned purl (first 3,000) is looked up live in OSV.dev (GitHub advisories, PyPA, RustSec, Go, npm, Maven, distro feeds), and each finding gets CVSS severity, CWEs, fixed-in version, CISA KEV, EPSS and priority, plus one upgradeTo version per component. Components without a versioned purl are skipped and counted; findings your SBOM marks not_affected/false_positive/resolved via VEX are reported but never fail the policy. With a policy, "policy" is {passed, violations[]}; if KEV or EPSS is unreachable, KEV/EPSS rules fail closed, and if OSV is unreachable the call fails (retry). Use sbom_diff instead to compare two SBOMs, and sbom_quality to check SBOM completeness.',
    inputSchema: obj(
      {
        sbom: sbomInput('The SBOM'),
        policy: obj(
          {
            failOnSeverity: str('Fail when a finding is at or above this severity.', { enum: SEVERITY }),
            failOnKev: bool('Fail when a finding is on the CISA KEV catalogue.'),
            failOnEpss: { type: 'number', exclusiveMinimum: 0, maximum: 1, description: 'Fail when a finding has EPSS probability at or above this, e.g. 0.1. Must be above 0 and at most 1.' },
          },
          [],
          'Optional CI gate; adds "policy": {passed, violations: [{rule, message, component, id}]}.',
        ),
        output: {
          type: 'array',
          items: { type: 'string', enum: ['sarif', 'openvex', 'markdown'] },
          description: 'Extra outputs added as top-level fields: "sarif" (SARIF 2.1.0 for GitHub code scanning), "openvex" (OpenVEX 0.2.0 triage draft), "markdown" (PR-comment report). Default none.',
        },
        skipOptional: bool('Ignore optional (CycloneDX scope "optional", i.e. dev/test) components.', false),
        artifact: str('Only with output "sarif": repository path of the SBOM file, used as the alert location.', { default: 'sbom.json' }),
        author: str('Only with output "openvex": document author, e.g. your security team email.'),
      },
      ['sbom'],
    ),
    outputSchema: o({
      format: S('Detected SBOM format.'),
      summary: o({ components: I(), scanned: I(), skippedNoPurl: I(), vulnerableComponents: I(), vulnerabilities: I(), critical: I(), high: I(), medium: I(), low: I(), unknown: I(), kevListed: I(), suppressedByVex: I() }),
      components: a(
        o({ purl: S(), name: S(), version: S(), upgradeTo: S('Lowest version that fixes every advisory found.'), vulns: a(o({ id: S(), cve: S(), severity: S('critical, high, medium, low or unknown.'), priority: S() }), 'Worst first; each with summary, cvss, cwes, fixedIn, kev, epss, vexState, url.') }),
        'Vulnerable components only, worst first.',
      ),
      policy: sbomPolicyOut({ component: S('purl of the component.'), id: S('Advisory id.') }),
      sources: oAny('osv, kev and epss status.'),
      notes: strings(),
      sarif: oAny('With output "sarif".'),
      openvex: oAny('With output "openvex".'),
      markdown: S('With output "markdown".'),
    }),
    annotations: ann('Scan an SBOM for vulnerabilities', true),
    api: APIS.sbom,
    method: 'POST',
    path: '/scan',
  },
  {
    name: 'sbom_diff',
    description:
      'Compare two SBOMs (CycloneDX JSON/XML or SPDX JSON; formats may differ) and list added, removed and upgraded/downgraded components, license and hash changes, and new, fixed and escalated vulnerabilities. Vulnerability changes come only from the vulnerabilities embedded in the two SBOMs (no OSV lookup); KEV/EPSS data is fetched live only with enrich or a failOnKev/failOnEpss rule. With a policy, the response gains "policy": {passed, violations: [{rule, message, component}], suppressedByVex}; VEX-suppressed vulnerabilities never fail it, and if KEV or EPSS is unreachable the KEV/EPSS rules fail closed with a "could not be checked" violation. Use sbom_scan instead to find vulnerabilities in one SBOM, and sbom_quality to check completeness.',
    inputSchema: obj(
      {
        old: sbomInput('The previous (baseline) SBOM'),
        new: sbomInput('The new SBOM'),
        format: str('Also return a "rendered" report in this format; "json" (default) adds nothing.', { enum: ['json', 'markdown', 'text'], default: 'json' }),
        enrich: bool('Add CISA KEV status and FIRST EPSS probability to new and escalated CVEs, plus an exploitIntel summary (live lookups). Turned on automatically by policy.failOnKev or policy.failOnEpss.', false),
        policy: obj(
          {
            failOnSeverity: str('Fail on a new CVE or a severity escalation at or above this severity.', { enum: SEVERITY }),
            denyLicenses: strArray('Up to 100 SPDX license ids (exact, case-insensitive) or prefixes ending in "-" or "*" (e.g. "GPL-", "AGPL-*"). Checked on added components and license changes; a denied id anywhere in an SPDX expression fails.', 100),
            failOnDowngrade: bool('Fail when a component version goes down.'),
            failOnMajorBump: bool('Fail on a major-version change.'),
            failOnRemoved: bool('Fail when a component is removed.'),
            failOnHashChange: bool('Fail when the same version has a different hash (possible tampering).'),
            maxAdded: { type: 'integer', minimum: 0, description: 'Fail when more than this many components are added.' },
            failOnKev: bool('Fail when a new vulnerability is on the CISA KEV catalogue. Turns on enrich.'),
            failOnEpss: { type: 'number', exclusiveMinimum: 0, maximum: 1, description: 'Fail when a new vulnerability has EPSS at or above this, e.g. 0.1 (above 0, at most 1). Turns on enrich.' },
          },
          [],
          'Optional release gate; adds "policy" to the response. Omit for a plain diff.',
        ),
      },
      ['old', 'new'],
    ),
    outputSchema: o({
      formats: o({ old: S(), new: S() }),
      added: a(o({ name: S(), version: S(), purl: S(), license: S() })),
      removed: a(o({ name: S(), version: S(), purl: S(), license: S() })),
      upgraded: a(o({ component: oAny('The component.'), from: S(), to: S(), isMajorBump: B(), isDowngrade: B() }), 'Version changes, including downgrades.'),
      licenseChanges: a(oAny('{component, from, to}')),
      hashChanges: a(oAny('{component, algorithm, from, to}: same version, different digest.')),
      newCVEs: a(o({ id: S(), severity: S(), cvssScore: N(), affects: strings() }, 'With enrich also kev and epss.')),
      fixedCVEs: a(oAny('Vulnerabilities present only in the old SBOM.')),
      severityEscalations: a(oAny('{cve, fromSeverity, toSeverity, fromScore, toScore}')),
      summary: o({ totalAdded: I(), totalRemoved: I(), totalUpgraded: I(), totalDowngraded: I(), totalLicenseChanges: I(), totalNewCVEs: I(), totalFixedCVEs: I(), totalSeverityEscalations: I(), totalHashChanges: I() }),
      exploitIntel: o({ checked: I(), kevListed: I(), sources: oAny('kev/epss: ok, unavailable or skipped.') }, 'Present with enrich.'),
      policy: sbomPolicyOut({ component: S() }, { suppressedByVex: I('New vulnerabilities ignored because their VEX state says not affected.') }),
      rendered: S('Present when format is markdown or text.'),
    }),
    annotations: ann('Diff two SBOMs', true),
    api: APIS.sbom,
    method: 'POST',
    path: '/diff',
  },
  {
    name: 'sbom_quality',
    description:
      'Score one SBOM against the NTIA minimum elements (supplier, component name, version, unique id/purl, dependency relationships, author, timestamp) plus license and hash coverage. Returns per-element coverage percentages, ntiaMinimumElementsMet, a 0-100 score, an A-F grade and one recommendation per incomplete element. Offline analysis; an unparseable SBOM returns an error. Use it to check whether an SBOM is good enough to hand to customers or regulators; use sbom_scan instead for vulnerabilities and sbom_diff to compare two SBOMs.',
    inputSchema: obj({ sbom: sbomInput('The SBOM') }, ['sbom']),
    outputSchema: o({
      format: S(),
      specVersion: nullable('string', 'SBOM spec version, null if unknown.'),
      componentCount: I(),
      ntiaMinimumElementsMet: B('true only when every NTIA element has 100% coverage.'),
      score: I('0-100; NTIA elements weigh 3x the others.'),
      grade: S('A, B, C, D or F.'),
      elements: a(o({ element: S(), ntia: B('Whether this is an NTIA minimum element.'), coverage: I('Percent of components (0 or 100 for document-level elements).') })),
      recommendations: strings('One line per element below 100%.'),
    }),
    annotations: ann('Score SBOM quality (NTIA)', false),
    api: APIS.sbom,
    method: 'POST',
    path: '/quality',
  },

  // Attack Surface Scope Parser
  {
    name: 'scope_check',
    description:
      'Check 1-1,000 targets (hostnames, IPv4 addresses, URLs or host:port) against an authorised penetration-test or bug-bounty scope of IPs, CIDRs, domains, *.wildcards and ! exclusions. Each target gets inScope, excluded and a verdict: in_scope, out_of_scope, excluded (exclusions always win) or invalid (with an error); URLs and host:port are reduced to the host. Pure string/CIDR matching with no DNS, so a name is judged by its spelling, not where it points. Use it before scanning or testing anything; use scope_resolve instead (max 50 hosts) when you also need to know whether names resolve to in-scope IPs.',
    inputSchema: obj(
      {
        scope: scopeSchema,
        targets: { ...strArray('Targets to check: hostnames, IPv4 addresses, URLs or host:port, 1-1,000, each at most 2,048 characters. A newline/comma-separated string also works.', 1000, 1), type: ['array', 'string'] },
      },
      ['scope', 'targets'],
    ),
    outputSchema: o({
      count: I(),
      inScopeCount: I(),
      results: a(o({ target: S(), host: S('Present when the target was reduced to a host.'), inScope: B(), excluded: B(), verdict: S('in_scope, out_of_scope, excluded or invalid.'), error: S() }), 'One entry per target, in input order.'),
    }),
    annotations: ann('Check targets against a scope', false),
    api: APIS.scope,
    method: 'POST',
    path: '/check',
  },
  {
    name: 'scope_resolve',
    description:
      'Resolve 1-50 hostnames live over DNS-over-HTTPS (CNAME chain, A, AAAA) and check the name and every resolved IPv4 address against an authorised scope. Verdicts: in_scope, name_only (name in scope but hosted outside your ranges: third-party hosting, confirm authorisation), ip_only (out-of-scope name on your IPs: shadow infrastructure), excluded, out_of_scope, unresolved (no records, or the lookup failed, with an error) and invalid (an IP was given). Findings flag dangling CNAMEs / subdomain-takeover risk, wildcard DNS, private IPs in public DNS and third-party hosting. Without IP or CIDR entries in the scope, verdicts are by name only and a note says so. Use scope_check instead for IPs, for more than 50 targets, or when no DNS lookup is wanted.',
    inputSchema: obj(
      {
        scope: scopeSchema,
        hosts: { ...strArray('Hostnames to resolve, 1-50 (duplicates merged). URLs and host:port are reduced to the host; IP addresses get verdict "invalid" (use scope_check). More than 50 is rejected.', 50, 1), type: ['array', 'string'] },
      },
      ['scope', 'hosts'],
    ),
    outputSchema: o({
      count: I(),
      ipRulesChecked: B('false when the scope has no IP/CIDR entries, so only names were checked.'),
      summary: oAny('Number of hosts per verdict.'),
      findingCount: I(),
      results: a(
        o({
          host: S(),
          verdict: S('in_scope, name_only, ip_only, excluded, out_of_scope, unresolved or invalid.'),
          explanation: S(),
          nameInScope: B(),
          cnameChain: strings(),
          provider: S('Detected hosting provider.'),
          addresses: a(o({ ip: S(), inScope: B(), excluded: B() })),
          ipv6: strings('AAAA records (listed, not matched against the scope).'),
          dns: S('NOERROR, NXDOMAIN or SERVFAIL.'),
          findings: a(o({ id: S('e.g. DANGLING_CNAME, TAKEOVER_PRONE_PROVIDER, WILDCARD_DNS, PRIVATE_IP_IN_PUBLIC_DNS, THIRD_PARTY_HOSTED.'), severity: S(), message: S() })),
          error: S('Why the lookup failed.'),
        }),
      ),
      notes: strings(),
    }),
    annotations: ann('Resolve hosts and check scope', true),
    api: APIS.scope,
    method: 'POST',
    path: '/resolve',
  },

  // Password Strength Analyzer
  {
    name: 'password_analyze',
    description:
      'Analyse the strength of one candidate password: 0-100 score and label, entropy, attacker-aware effective entropy, crack times for four attack scenarios, guessable patterns, warnings and suggestions, an optional policy check (NIST 800-63B, PCI DSS 4, OWASP ASVS 5 or custom) and an optional Have I Been Pwned breach check by k-anonymity (only the first 5 hex characters of the SHA-1 hash leave the API). The password is sent to the HailBytes API, which never stores, logs or echoes it. If HIBP is unreachable, breach.checked is false and the strength results still stand. Use it for checking candidate passwords, generated passwords and password policies, not for submitting people\'s live credentials; use password_generate instead to create a password that meets a policy.',
    inputSchema: obj(
      {
        password: str('The candidate password to analyse (1-256 characters).', { minLength: 1, maxLength: 256 }),
        checkBreach: bool('Check Have I Been Pwned by k-anonymity (live lookup). A breached password is capped at score 10. Forced on by a policy with disallowBreached (including the nist-800-63b and owasp-asvs-5 presets).', false),
        userInputs: strArray('Up to 20 strings (200 chars each): name, email, username, company etc. Passwords containing them are penalised and fail disallowUserInputs.', 20),
        policy: passwordPolicy,
      },
      ['password'],
    ),
    outputSchema: o({
      score: N('0-100 after pattern, personal-data and breach adjustments.'),
      level: I('1-5.'),
      label: S('Very Weak, Weak, Fair, Strong or Very Strong.'),
      entropy: N('Character-set entropy in bits.'),
      effectiveEntropy: N('Bits an attacker trying common structures first would need.'),
      crackTime: S('Offline attack at 1e9 guesses/s.'),
      crackTimes: oAny('onlineThrottled, onlineUnthrottled, offlineSlowHash, offlineFastHash: {seconds, display}.'),
      guessPatterns: strings('e.g. word_plus_year, season_or_month, contains_user_input.'),
      feedback: o({ warning: nullable('string', 'The main warning, or null.'), warnings: strings(), suggestions: strings() }),
      breach: o({ checked: B('false when HIBP could not be reached.'), breached: B(), count: I('Times seen in breaches.'), source: S(), error: S() }, 'Present when the breach check ran.'),
      policy: o({ name: S(), passed: B(), failures: a(o({ rule: S(), message: S() })) }, 'Present when a policy was sent.'),
    }),
    annotations: ann('Analyse password strength', true),
    api: APIS.password,
    method: 'POST',
    path: '/analyze',
  },
  {
    name: 'password_generate',
    description:
      'Generate 1-20 cryptographically random passwords, diceware passphrases (EFF Large Wordlist) or PINs, with their exact entropy, score and crack times. With a policy, settings are raised to meet it (e.g. length, character classes, word count) and each change is listed in "notes"; a policy that cannot be met (letters/symbols for a PIN, maxLength below the needed length) returns an error. With checkBreach, or a policy that disallows breached passwords, each value is checked against Have I Been Pwned by k-anonymity and regenerated up to 3 times if breached. Use it when a user needs a new password, passphrase or PIN; use password_analyze instead to rate an existing one. Values are never logged or stored. Works without a key too (free tier, rate limited).',

    inputSchema: obj({
      type: str('"random" (characters), "passphrase" (random words) or "pin" (digits).', { enum: ['random', 'passphrase', 'pin'], default: 'random' }),
      count: { type: 'integer', minimum: 1, maximum: 20, default: 1, description: 'How many values to generate (1-20).' },
      length: { type: 'integer', minimum: 4, maximum: 128, description: 'random: 8-128 characters (default 20). pin: 4-12 digits (default 6). Ignored for passphrase.' },
      uppercase: bool('random only: include uppercase letters.', true),
      lowercase: bool('random only: include lowercase letters.', true),
      digits: bool('random only: include digits.', true),
      symbols: bool('random only: include symbols.', true),
      excludeAmbiguous: bool('random only: drop look-alikes such as I, l, 1, O, 0.', false),
      words: { type: 'integer', minimum: 3, maximum: 20, default: 5, description: 'passphrase only: number of words (3-20).' },
      separator: str('passphrase only: word separator, up to 3 characters.', { maxLength: 3, default: '-' }),
      capitalize: bool('passphrase only: capitalise each word.', false),
      includeNumber: bool('passphrase only: add a digit.', false),
      includeSymbol: bool('passphrase only: add a symbol.', false),
      checkBreach: bool('Check each value against Have I Been Pwned (k-anonymity, live lookup) and regenerate breached ones.', false),
      policy: passwordPolicy,
    }),
    outputSchema: o({
      type: S(),
      count: I(),
      passwords: a(o({ password: S(), length: I(), breach: oAny('{checked, breached, count, source}, with checkBreach.'), policy: oAny('{name, passed, failures}, with a policy.') })),
      strength: o({ entropyBits: N(), score: N('0-100.'), level: I(), label: S(), crackTimes: oAny('Four attack scenarios.') }, 'Same for every generated value.'),
      settings: oAny('The effective generator settings after policy adjustments.'),
      notes: strings('Policy adjustments and generation notes.'),
    }),
    annotations: ann('Generate passwords or passphrases', true),
    api: APIS.password,
    free: { method: 'POST', path: '/v1/password/generate' },
    method: 'POST',
    path: '/generate',
  },

  // Phishing Template Linter
  {
    name: 'phishing_lint',
    description:
      'Lint a GoPhish phishing-simulation email template before a security-awareness campaign and return errors, warnings and suggestions with passed=true only when there are no errors. Checks: missing {{.Tracker}}, misspelled or unknown GoPhish variables (with did-you-mean), unbalanced {{ }}, links that bypass {{.URL}} click tracking, javascript: links, mismatched link text, Gmail 102 KB clipping, image-only mail, missing alt text, spammy subjects and phrases, and a missing plain-text part. Offline analysis; nothing is sent or rendered. Use phishing_preview instead to see the rendered email and every link as a recipient would get it.',
    inputSchema: obj(
      {
        html: str('The template HTML, with GoPhish variables such as {{.FirstName}}, {{.URL}} and {{.Tracker}}. Max 900 KB.', { maxLength: 921600 }),
        text: str('Optional plain-text part; omitting it raises a missing-text finding.', { maxLength: 921600 }),
        subject: str('Optional subject line, checked for spam triggers.', { maxLength: 998 }),
        from: str('Optional From header, e.g. "IT Support <it@example.com>".', { maxLength: 320 }),
      },
      ['html'],
    ),
    outputSchema: o({
      passed: B('true when there are no errors; warnings and suggestions do not fail it.'),
      errors: a({ type: 'object' }, 'Findings that break tracking or rendering.'),
      warnings: a({ type: 'object' }),
      suggestions: a({ type: 'object' }),
      counts: o({ errors: I(), warnings: I(), suggestions: I() }),
      htmlBytes: I('Size of the HTML; Gmail clips above 102 KB.'),
    }),
    annotations: ann('Lint a phishing-simulation template', false),
    api: APIS.phishing,
    method: 'POST',
    path: '/lint',
  },
  {
    name: 'phishing_preview',
    description:
      'Render a GoPhish phishing-simulation template for one sample recipient exactly as GoPhish would send it: merged variables, rendered from/subject/HTML/text, the inbox preview line, every link with its final href and whether it is tracked, displayed-URL mismatches, size stats, unrendered variables, and a lint summary {passed, errors, warnings}. Offline rendering; no email is sent and no link is fetched. Use it to see what recipients will get; use phishing_lint instead for the full list of lint findings.',
    inputSchema: obj(
      {
        html: str('The template HTML with GoPhish variables. Max 900 KB.', { maxLength: 921600 }),
        text: str('Optional plain-text part; generated from the HTML if omitted.', { maxLength: 921600 }),
        subject: str('Optional subject line (may contain variables).', { maxLength: 998 }),
        from: str('Optional From header.', { maxLength: 320 }),
        target: obj(
          {
            firstName: { type: 'string', maxLength: 320 },
            lastName: { type: 'string', maxLength: 320 },
            email: { type: 'string', maxLength: 320 },
            position: { type: 'string', maxLength: 320 },
          },
          [],
          'Sample recipient; any field left out uses the default Jordan Lee, jordan.lee@example.com, Finance Manager.',
        ),
        baseUrl: str('Your GoPhish listener URL, used for {{.URL}} and {{.Tracker}}; must be http(s).', { maxLength: 300, default: 'https://phish.example.com' }),
      },
      ['html'],
    ),
    outputSchema: o({
      target: oAny('The recipient used, with rid, url and trackingUrl.'),
      rendered: oAny('{from, subject, html, text, textGenerated}.'),
      inboxPreview: S('The preview line an inbox shows.'),
      links: a({ type: 'object' }, 'Every link with its final href, whether it is tracked and any displayed-URL mismatch.'),
      stats: o({ links: I(), trackedLinks: I(), images: I(), htmlBytes: I(), gmailClipped: B(), words: I() }),
      unrenderedVariables: strings('Variables GoPhish would not replace.'),
      knownVariables: strings(),
      lint: o({ passed: B(), errors: I(), warnings: I() }, 'Counts only; use phishing_lint for the findings.'),
    }),
    annotations: ann('Preview a phishing-simulation template', false),
    api: APIS.phishing,
    method: 'POST',
    path: '/preview',
  },

  // DMARC SPF DKIM Checker
  {
    name: 'email_security_check',
    description:
      'Check whether one domain can be spoofed in email, with live DNS-over-HTTPS lookups (and an HTTPS fetch of the MTA-STS policy): SPF (with recursive DNS-lookup count), DMARC, DKIM, MTA-STS, TLS-RPT, BIMI, DNSSEC and MX/mail provider, an A-F grade, a spoofable verdict (true unless DMARC is quarantine or reject) and prioritised fixes. DKIM selectors cannot be listed from DNS: when none of the guessed selectors is found, dkimStatus is "unknown" and the grade uses SPF and DMARC only. An invalid domain is rejected and a non-existent one (NXDOMAIN) returns an error. Use email_security_batch instead for 2-10 domains. Works without a key too (free tier, rate limited).',

    inputSchema: obj(
      {
        domain: str('Domain to check, e.g. "example.com" (no scheme or path; a trailing dot is fine).', { maxLength: 253 }),
        selectors: str('Optional comma-separated DKIM selectors (1-10; letters, digits, ".", "_", "-"), e.g. "google" or "selector1,selector2". When given, only these are checked and a missing one counts as missing DKIM; by default the mail provider\'s, SPF senders\' and common selectors are tried.'),
      },
      ['domain'],
    ),
    outputSchema: o({
      domain: S(),
      grade: S('A, B, C, D or F.'),
      score: N('0-100.'),
      maxScore: N(),
      spoofable: B('true unless DMARC policy is quarantine or reject.'),
      dkimStatus: S('found, missing or unknown (no guessed selector found).'),
      mx: strings(),
      provider: nullable('string', 'Detected mailbox provider, or null.'),
      senders: strings('Third-party senders detected from SPF.'),
      spf: oAny('{record, allQualifier, mechanisms, dnsLookups, includes, issues, score}.'),
      dmarc: oAny('{record, tags, policy, issues, score}.'),
      dkim: oAny('{selectorsChecked, selectors, issues, score}.'),
      mtaSts: oAny('{record, policy, issues}.'),
      tlsRpt: oAny('{record, rua, issues}.'),
      bimi: oAny('{record, logo, authority, eligible, issues}.'),
      dnssec: o({ signed: B(), issues: a({ type: 'object' }) }),
      recommendations: strings('Failures and warnings to fix, most important first.'),
      suggestions: strings('Informational improvements.'),
      checkedAt: S(),
    }),
    annotations: ann('Check SPF/DKIM/DMARC for a domain', true),
    api: APIS.email,
    free: { method: 'GET', path: '/v1/email-auth/check' },
    method: 'GET',
    path: '/check',
  },
  {
    name: 'email_security_batch',
    description:
      'Run the email-spoofing check (SPF, DMARC, DKIM, MTA-STS, BIMI, DNSSEC) on 1-10 domains at once with live DNS-over-HTTPS lookups, returning one compact row per domain (grade, score, spoofable, DMARC policy, SPF, DKIM status, provider, top 3 issues) plus a summary of grades, spoofable domains and domains without DMARC. Partial failure is per domain: an invalid or non-existent domain gets {domain, error: {code, message}} while the others are still checked; duplicates are merged. More than 10 domains is rejected, so split longer lists. Use email_security_check instead for one domain or custom DKIM selectors.',
    inputSchema: obj(
      {
        domains: { type: 'array', items: { type: 'string' }, minItems: 1, maxItems: 10, description: 'Domains to check, 1-10, e.g. ["example.com", "example.org"]. Common DKIM selectors are guessed for each.' },
        detail: bool('Return the full email_security_check report per domain instead of the compact row (much larger).', false),
      },
      ['domains'],
    ),
    outputSchema: o({
      count: I(),
      summary: o({ checked: I(), errors: I('Domains that could not be checked.'), grades: oAny('Domains per grade A-F.'), spoofable: I(), noDmarc: I() }),
      results: a(
        o({ domain: S(), grade: S(), score: N(), spoofable: B(), dkimStatus: S(), topIssues: strings(), error: o({ code: S(), message: S() }, 'Present instead of results when this domain failed.') }),
        'One row per domain, in input order; full reports with detail=true.',
      ),
      checkedAt: S(),
    }),
    annotations: ann('Check email security for many domains', true),
    api: APIS.email,
    method: 'POST',
    path: '/check/batch',
  },

  // CAIQ-Lite Questionnaire Validator
  {
    name: 'caiq_validate',
    description:
      'Validate one CSA CAIQ-Lite security questionnaire response (CAIQ v3 or CCM v4 control ids such as AIS-01, A&A-01 or IAM-01.1). Errors [{controlId, field, message}] make valid=false: missing vendor/product/version/completedAt (controlId "__root__"), empty controls, missing, malformed or duplicate ids, missing title/domain, and answers other than Yes/No/N/A/Planned. Warnings [{controlId, message}] never fail it: Yes without evidence, Planned/No without a comment, domain/id mismatches and normalised spellings ("yes" is read as "Yes"). Also returns answer stats, yesRate and per-domain counts; offline analysis. Use caiq_diff instead to compare two versions of a questionnaire.',
    inputSchema: obj({ caiq: caiqInput('The questionnaire') }, ['caiq']),
    outputSchema: o({
      valid: B('false when there are errors; warnings do not affect it.'),
      errors: a(o({ controlId: S('Control id, or "__root__" for document-level fields.'), field: S(), message: S() })),
      warnings: a(o({ controlId: S(), message: S() })),
      stats: o({ total: I(), answered: I(), yes: I(), no: I(), na: I(), planned: I(), yesRate: nullable('integer', '% Yes of applicable (non-N/A) controls; null when none apply.') }),
      domainStats: oAny('Per domain (id prefix): {total, yes, no, na, planned}.'),
    }),
    annotations: ann('Validate a CAIQ-Lite questionnaire', false),
    api: APIS.caiq,
    method: 'POST',
    path: '/validate',
  },
  {
    name: 'caiq_diff',
    description:
      'Compare two versions of a CAIQ-Lite questionnaire response, matching controls by id. Returns changed controls (answer or comment changed) with before, after, commentChanged and a direction of improvement, regression or neutral (ranked No < Planned < Yes; N/A changes are neutral), the added and removed controls, and a summary with totalChanged, totalAdded, totalRemoved, improvements and regressions. Offline analysis; a document without a controls array is rejected. Use it to review how a vendor\'s posture changed between assessments; use caiq_validate instead to check one questionnaire for errors.',
    inputSchema: obj({ old: caiqInput('The previous version'), new: caiqInput('The new version') }, ['old', 'new']),
    outputSchema: o({
      changed: a(o({ controlId: S(), domain: S(), title: S(), commentChanged: B(), direction: S('improvement, regression or neutral.') }, 'Also before and after answers.')),
      added: a({ type: 'object' }, 'Controls only in the new version.'),
      removed: a({ type: 'object' }, 'Controls only in the old version.'),
      summary: o({ totalChanged: I(), totalAdded: I(), totalRemoved: I(), improvements: I(), regressions: I() }),
    }),
    annotations: ann('Diff two CAIQ-Lite questionnaires', false),
    api: APIS.caiq,
    method: 'POST',
    path: '/diff',
  },

  // MCP Server Security Scanner
  {
    name: 'mcp_config_scan',
    description:
      'Security-scan an MCP server config, a tools/list response, or a whole MCP client config (mcpServers / servers / context_servers map) before an AI agent uses it. 24 rules: missing auth, weak keys, plain HTTP / ws://, wildcard CORS, overprivileged or file-access tools, prompt injection and hidden Unicode/HTML in tool descriptions, duplicate tool names, hard-coded secrets, plaintext secrets in env, unpinned npx/uvx packages, privileged Docker, shell wrappers and more. Returns findings with severity, evidence (secrets redacted) and remediation, a 0-100 risk score (higher is worse), passed (risk below 50 and no high or critical finding), the lethal-trifecta toxic-flow analysis, and a manifestHash to detect later tool changes (rug pulls). The config is analysed offline, never connected to. Works without a key too (free tier, rate limited).',

    inputSchema: obj(
      {
        config: objOrString('The MCP config to scan, as an object or a JSON/YAML string: a server config, a tools/list result ({tools: [...]} or the raw JSON-RPC response; max 500 tools), or a client config.'),
        rules: strArray('Run only these rule ids (as listed in findings[].ruleId); an unknown id is rejected. Default: all rules.'),
        failOn: str('Also force passed=false when any finding is at or above this severity.', { enum: ['info', ...SEVERITY] }),
        format: str('"json" (default): the report described here. "sarif": a SARIF 2.1.0 log ({version, runs}) instead, for GitHub code scanning.', { enum: ['json', 'sarif'], default: 'json' }),
        baselineHash: str('manifestHash from an approved earlier scan ("sha256:" + 64 hex); a mismatch raises finding HB-MCP-MANIFEST-CHANGED.', { pattern: '^sha256:[0-9a-f]{64}$' }),
      },
      ['config'],
    ),
    outputSchema: o({
      configType: S('server or client.'),
      score: I('0-100 risk score; higher is worse.'),
      passed: B(),
      summary: o({ critical: I(), high: I(), medium: I(), low: I(), info: I() }),
      findings: a(o({ ruleId: S(), severity: S('info, low, medium, high or critical.'), title: S(), description: S(), evidence: S(), remediation: S(), docsUrl: S() })),
      manifestHash: nullable('string', 'Server configs: SHA-256 of the canonical tool list; store it and send as baselineHash next time.'),
      toolCount: I(),
      toxicFlow: o({ untrustedInput: strings(), privateData: strings(), exfiltration: strings(), lethalTrifecta: B('All three present together.') }),
      rulesRun: strings(),
      runs: a({ type: 'object' }, 'format=sarif only: the SARIF runs.'),
    }),
    annotations: ann('Scan an MCP config for security issues', false),
    api: APIS.mcpScan,
    free: { method: 'POST', path: '/v1/mcp-scan/scan' },
    method: 'POST',
    path: '/scan',
  },
];

export const TOOLS_BY_NAME = new Map(TOOLS.map((t) => [t.name, t]));

/** The public tools/list shape (internal routing fields removed). */
export function listTools() {
  return TOOLS.map(({ name, description, inputSchema, outputSchema, annotations }) => ({
    name,
    title: annotations.title,
    description,
    inputSchema,
    outputSchema,
    annotations,
  }));
}

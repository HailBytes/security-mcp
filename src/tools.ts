// Tool catalogue: each MCP tool maps to one HailBytes API endpoint on RapidAPI.
// Request schemas mirror the OpenAPI specs of the HailBytes RapidAPI listings.

export type JsonSchema = Record<string, unknown>;

export interface ApiInfo {
  /** RapidAPI host; endpoint paths are relative to it. */
  host: string;
  /** Listing name on https://rapidapi.com/organization/hailbytes */
  name: string;
}

export const APIS = {
  cvss: { host: 'cvss-calculator1.p.rapidapi.com', name: 'CVSS Calculator' },
  headers: { host: 'security-headers-analyzer1.p.rapidapi.com', name: 'Security Headers Analyzer' },
  sbom: { host: 'sbom-diff.p.rapidapi.com', name: 'SBOM Diff' },
  scope: { host: 'attack-surface-scope-parser.p.rapidapi.com', name: 'Attack Surface Scope Parser' },
  password: { host: 'password-strength-analyzer3.p.rapidapi.com', name: 'Password Strength Analyzer' },
  phishing: { host: 'phishing-template-linter.p.rapidapi.com', name: 'Phishing Template Linter' },
  email: { host: 'dmarc-spf-dkim-checker1.p.rapidapi.com', name: 'DMARC SPF DKIM Checker' },
  caiq: { host: 'caiq-lite-questionnaire-validator.p.rapidapi.com', name: 'CAIQ-Lite Questionnaire Validator' },
  mcpScan: { host: 'mcp-server-security-scanner.p.rapidapi.com', name: 'MCP Server Security Scanner' },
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
  annotations: ToolAnnotations;
  api: ApiInfo;
  method: 'GET' | 'POST';
  path: string;
}

// ---------- shared schema fragments ----------

const str = (description: string, extra: JsonSchema = {}): JsonSchema => ({ type: 'string', description, ...extra });
const bool = (description: string, dflt?: boolean): JsonSchema =>
  dflt === undefined ? { type: 'boolean', description } : { type: 'boolean', description, default: dflt };
const strArray = (description: string, maxItems?: number): JsonSchema =>
  maxItems ? { type: 'array', items: { type: 'string' }, maxItems, description } : { type: 'array', items: { type: 'string' }, description };
const objOrString = (description: string): JsonSchema => ({ type: ['object', 'string'], description });

const obj = (properties: Record<string, JsonSchema>, required: string[] = []): JsonSchema => ({
  type: 'object',
  properties,
  ...(required.length ? { required } : {}),
  additionalProperties: false,
});

const SEVERITY = ['low', 'medium', 'high', 'critical'];
const GRADES = ['F', 'D', 'C', 'B', 'A', 'A+'];
const FIX_TARGETS = 'nginx, apache, caddy, iis, netlify, cloudflare-pages, vercel, express';

const scopeSchema = str(
  'Authorised scope, newline- or comma-separated: IPv4 addresses, CIDR ranges, domains and *.wildcard domains; prefix an entry with ! to exclude it (exclusions always win). Example: "example.com\\n*.example.com\\n203.0.113.0/24\\n!vpn.example.com".',
);

const passwordPolicy: JsonSchema = {
  description:
    'Policy to check against: a preset name ("nist-800-63b", "pci-dss-4", "owasp-asvs-5") or a custom rules object.',
  type: ['string', 'object'],
  properties: {
    minLength: { type: 'integer' },
    maxLength: { type: 'integer' },
    minScore: { type: 'integer', description: '0-100' },
    requireUppercase: { type: 'boolean' },
    requireLowercase: { type: 'boolean' },
    requireLetter: { type: 'boolean' },
    requireDigit: { type: 'boolean' },
    requireSymbol: { type: 'boolean' },
    disallowBreached: { type: 'boolean' },
    disallowCommon: { type: 'boolean' },
    disallowUserInputs: { type: 'boolean' },
  },
};

const sbomInput = (what: string) =>
  objOrString(`${what}: CycloneDX JSON or SPDX JSON (as an object or a JSON string), or a CycloneDX XML string.`);

const caiqInput = (what: string) => objOrString(`${what}: a CSA CAIQ-Lite response object, or a JSON/YAML string of one.`);

const ann = (title: string, openWorld: boolean): ToolAnnotations => ({
  title,
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: openWorld,
});

// ---------- the tools ----------

export const TOOLS: ToolDef[] = [
  // CVSS Calculator
  {
    name: 'cvss_score',
    description:
      'Calculate a CVSS score and severity with the official FIRST algorithms. Use to score or validate a CVSS vector (v4.0, v3.1, v3.0 or v2.0, including temporal/threat and environmental metrics), or to build the canonical vector from individual metric values. Send either "vector", or "version" plus "metrics". Returns base/temporal/environmental scores, severity and metric breakdown.',
    inputSchema: obj({
      vector: str('CVSS vector, e.g. "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" or "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N". v2 vectors may be bare.', { maxLength: 512 }),
      version: str('CVSS version; required when sending "metrics" instead of "vector".', { enum: ['2.0', '3.0', '3.1', '4.0'] }),
      metrics: {
        type: 'object',
        additionalProperties: { type: 'string' },
        description: 'Alternative to "vector": metric abbreviations to values, e.g. {"AV":"N","AC":"L","PR":"N","UI":"N","S":"U","C":"H","I":"H","A":"H"}.',
      },
    }),
    annotations: ann('Score a CVSS vector', false),
    api: APIS.cvss,
    method: 'POST',
    path: '/calculate',
  },
  {
    name: 'cvss_batch',
    description:
      'Score up to 100 CVSS vectors (any version) in one call, e.g. to re-score a scanner export or ticket backlog. Invalid vectors get an error entry instead of failing the whole request.',
    inputSchema: obj({ vectors: strArray('CVSS vectors to score.', 100) }, ['vectors']),
    annotations: ann('Score many CVSS vectors', false),
    api: APIS.cvss,
    method: 'POST',
    path: '/batch',
  },
  {
    name: 'cve_lookup',
    description:
      'Look up everything about one CVE: the official cve.org record (title, description, CWEs, CVSS vector and score, CISA SSVC decision points), whether it is on the CISA Known Exploited Vulnerabilities (KEV) catalogue (due date, required action, ransomware use), its FIRST EPSS exploit probability and percentile, and a patch priority with reasons. Use when asked "how bad is CVE-…", "is it exploited", or "should we patch this first".',
    inputSchema: obj(
      {
        id: str('CVE id, e.g. "CVE-2024-3400" (case-insensitive).', { pattern: '^[Cc][Vv][Ee]-\\d{4}-\\d{4,7}$' }),
        vector: str('Optional CVSS vector for this CVE; overrides the vector from the CVE record when computing priority.', { maxLength: 512 }),
        record: bool('Fetch the cve.org record (description, CWE, CVSS, SSVC). Set false for KEV/EPSS only.', true),
      },
      ['id'],
    ),
    annotations: ann('Look up a CVE (KEV, EPSS, record)', true),
    api: APIS.cvss,
    method: 'GET',
    path: '/cve',
  },
  {
    name: 'cve_prioritize',
    description:
      'Rank up to 100 CVEs by patch urgency using CISA KEV status, EPSS exploit probability and CVSS. Returns them sorted most urgent first with a per-priority summary. Use to triage a vulnerability backlog or scanner output.',
    inputSchema: obj(
      {
        ids: strArray('CVE ids, e.g. ["CVE-2024-3400", "CVE-2023-4966"].', 100),
        vectors: { type: 'object', additionalProperties: { type: 'string' }, description: 'Optional map of CVE id to CVSS vector, folded into the priority.' },
        record: bool('Also fetch each CVE record so its CVSS and SSVC feed the priority without sending vectors.', false),
        sort: str('"priority" (most urgent first, default) or "input" (keep your order).', { enum: ['priority', 'input'] }),
      },
      ['ids'],
    ),
    annotations: ann('Prioritise CVEs by KEV/EPSS/CVSS', true),
    api: APIS.cvss,
    method: 'POST',
    path: '/cve/batch',
  },

  // Security Headers Analyzer
  {
    name: 'security_headers_scan',
    description:
      "Fetch a public website URL (following up to 5 redirects) and grade its HTTP security headers from A+ to F: HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, cookies, CORS and information leaks. Optionally returns ready-to-paste server config to fix every finding. Only public http(s) URLs are allowed. Use for website hardening reviews; use security_headers_analyze instead for internal sites or headers you already have.",
    inputSchema: obj(
      {
        url: str('Public http(s) URL to scan, e.g. "https://example.com".', { maxLength: 2048 }),
        minGrade: str('Adds "passed": true when the grade is at or above this.', { enum: GRADES }),
        fix: str(`Adds config snippets that fix the findings. Comma-separated list of ${FIX_TARGETS}, or "all".`),
      },
      ['url'],
    ),
    annotations: ann('Scan a website\'s security headers', true),
    api: APIS.headers,
    method: 'GET',
    path: '/scan',
  },
  {
    name: 'security_headers_analyze',
    description:
      'Grade a set of HTTP response headers you already have (A+ to F) without fetching anything, with optional fix snippets. Use for staging/internal sites the API cannot reach, or headers captured by curl or a crawler.',
    inputSchema: obj(
      {
        headers: { type: 'object', additionalProperties: { type: 'string' }, description: 'Response headers as name -> value (any case).' },
        minGrade: str('Adds "passed": true when the grade is at or above this.', { enum: GRADES }),
        fix: str(`Adds config snippets that fix the findings. Comma-separated list of ${FIX_TARGETS}, or "all".`),
      },
      ['headers'],
    ),
    annotations: ann('Grade a set of security headers', false),
    api: APIS.headers,
    method: 'POST',
    path: '/analyze',
  },
  {
    name: 'csp_evaluate',
    description:
      "Evaluate a Content-Security-Policy string the way browsers parse it. Reports, most severe first: unquoted keywords ('self' written as self), misspelled or duplicate directives, 'unsafe-inline'/'unsafe-eval', wildcard, data: and http: script sources, allowlisted hosts that enable bypasses (JSONP/CDNs), 'strict-dynamic' without a nonce, and missing object-src, base-uri, frame-ancestors, form-action or reporting. Returns a 0-100 score and grade. Use when writing or reviewing a CSP.",
    inputSchema: obj(
      { policy: str('The CSP header value. A leading "Content-Security-Policy:" is stripped.', { maxLength: 16384 }) },
      ['policy'],
    ),
    annotations: ann('Evaluate a Content-Security-Policy', false),
    api: APIS.headers,
    method: 'POST',
    path: '/csp',
  },

  // SBOM Diff
  {
    name: 'sbom_scan',
    description:
      'Find known vulnerabilities in a software bill of materials (CycloneDX or SPDX). Every component with a versioned purl (up to 3,000) is checked against OSV.dev (GitHub advisories, PyPA, RustSec, Go, npm, Maven, distro feeds), with CVSS severity, CWEs, fixed-in version, CISA KEV status, EPSS and priority, plus the single version to upgrade each component to. Optional CI gate policy and SARIF / OpenVEX / Markdown outputs. Use for dependency vulnerability scanning.',
    inputSchema: obj(
      {
        sbom: sbomInput('The SBOM'),
        policy: obj({
          failOnSeverity: str('Fail when a finding is at or above this severity.', { enum: SEVERITY }),
          failOnKev: bool('Fail when a finding is on the CISA KEV catalogue.'),
          failOnEpss: { type: 'number', minimum: 0, maximum: 1, description: 'Fail when a finding has EPSS probability at or above this.' },
        }),
        output: {
          type: 'array',
          items: { type: 'string', enum: ['sarif', 'openvex', 'markdown'] },
          description: 'Extra outputs: "sarif" (SARIF 2.1.0 for GitHub code scanning), "openvex" (OpenVEX triage draft), "markdown" (PR-comment report).',
        },
        skipOptional: bool('Ignore optional (dev/test) components.', false),
        artifact: str('SARIF only: repository path of the SBOM file, used as the alert location. Default "sbom.json".'),
        author: str('OpenVEX only: document author, e.g. your security team email.'),
      },
      ['sbom'],
    ),
    annotations: ann('Scan an SBOM for vulnerabilities', true),
    api: APIS.sbom,
    method: 'POST',
    path: '/scan',
  },
  {
    name: 'sbom_diff',
    description:
      'Compare two SBOMs (CycloneDX JSON/XML or SPDX JSON; the two may differ in format) and list added, removed, upgraded and downgraded components, license changes, hash changes, and new or escalated vulnerabilities. Optional release-gate policy (severity, denied licenses, downgrades, major bumps, KEV, EPSS) and a Markdown/text report. Use to review what changed between two builds or releases.',
    inputSchema: obj(
      {
        old: sbomInput('The previous SBOM'),
        new: sbomInput('The new SBOM'),
        format: str('Adds a "rendered" report in this format.', { enum: ['json', 'markdown', 'text'] }),
        enrich: bool('Add CISA KEV status and EPSS probability to new and escalated CVEs.', false),
        policy: obj({
          failOnSeverity: str('Fail on a new CVE or escalation at or above this severity.', { enum: SEVERITY }),
          denyLicenses: strArray('SPDX license ids, or prefixes ending in "-" or "*" (e.g. "GPL-", "AGPL-*").'),
          failOnDowngrade: bool('Fail when a component version goes down.'),
          failOnMajorBump: bool('Fail on a major-version upgrade.'),
          failOnRemoved: bool('Fail when a component is removed.'),
          failOnHashChange: bool('Fail when the same version has a different hash (possible tampering).'),
          failOnKev: bool('Fail when a new vulnerability is on the CISA KEV catalogue (turns on enrich).'),
          failOnEpss: { type: 'number', minimum: 0, maximum: 1, description: 'Fail when a new vulnerability has EPSS at or above this (turns on enrich).' },
        }),
      },
      ['old', 'new'],
    ),
    annotations: ann('Diff two SBOMs', true),
    api: APIS.sbom,
    method: 'POST',
    path: '/diff',
  },
  {
    name: 'sbom_quality',
    description:
      'Score an SBOM against the NTIA minimum elements (supplier, name, version, unique id/purl, dependency relationships, author, timestamp) plus license and hash coverage. Returns per-element coverage, a 0-100 score, an A-F grade and what to fix. Use to check whether an SBOM is good enough to hand to customers or regulators.',
    inputSchema: obj({ sbom: sbomInput('The SBOM') }, ['sbom']),
    annotations: ann('Score SBOM quality (NTIA)', false),
    api: APIS.sbom,
    method: 'POST',
    path: '/quality',
  },

  // Attack Surface Scope Parser
  {
    name: 'scope_check',
    description:
      'Check whether targets (hostnames, IPs, URLs or host:port, up to 1,000) are inside an authorised penetration-test / bug-bounty scope of IPs, CIDRs, domains, wildcards and ! exclusions. Each target gets a verdict. Use before scanning or testing anything, to stay in scope. Pure string/CIDR matching, no DNS; use scope_resolve to also check where names resolve.',
    inputSchema: obj(
      {
        scope: scopeSchema,
        targets: strArray('Targets to check: hosts, IPs, URLs or host:port.', 1000),
      },
      ['scope', 'targets'],
    ),
    annotations: ann('Check targets against a scope', false),
    api: APIS.scope,
    method: 'POST',
    path: '/check',
  },
  {
    name: 'scope_resolve',
    description:
      'Resolve up to 50 hostnames over DNS (CNAME chain, A, AAAA) and check both the name and every resolved IP against an authorised scope. Verdicts: in_scope, name_only (name in scope but hosted outside your ranges: third-party hosting, confirm authorisation), ip_only (shadow infrastructure), excluded, out_of_scope, unresolved. Also detects the hosting provider and dangling CNAMEs / subdomain-takeover risks. Use during attack-surface reconnaissance.',
    inputSchema: obj(
      {
        scope: scopeSchema,
        hosts: strArray('Hostnames to resolve (URLs and host:port are reduced to the host).', 50),
      },
      ['scope', 'hosts'],
    ),
    annotations: ann('Resolve hosts and check scope', true),
    api: APIS.scope,
    method: 'POST',
    path: '/resolve',
  },

  // Password Strength Analyzer
  {
    name: 'password_analyze',
    description:
      'Analyse the strength of a candidate password: 0-100 score, entropy, attacker-aware effective entropy, crack times for four attack scenarios, warnings, suggestions, optional policy check (NIST 800-63B, PCI DSS 4, OWASP ASVS 5 or custom) and optional Have I Been Pwned breach check by k-anonymity (only the first 5 hex characters of the SHA-1 hash leave the API). The password is sent to the HailBytes API, which never stores, logs or echoes it. Use it for checking candidate passwords, generated passwords and password policies, not for submitting people\'s live credentials.',
    inputSchema: obj(
      {
        password: str('The candidate password to analyse.', { minLength: 1, maxLength: 256 }),
        checkBreach: bool('Check Have I Been Pwned (k-anonymity).', false),
        userInputs: strArray('Name, email, username, company etc.; passwords containing them are penalised.', 20),
        policy: passwordPolicy,
      },
      ['password'],
    ),
    annotations: ann('Analyse password strength', true),
    api: APIS.password,
    method: 'POST',
    path: '/analyze',
  },
  {
    name: 'password_generate',
    description:
      'Generate cryptographically random passwords, diceware passphrases (EFF Large Wordlist) or PINs, optionally adjusted to meet a policy (NIST 800-63B, PCI DSS 4, OWASP ASVS 5 or custom). Use when a user needs a strong password, passphrase or PIN.',
    inputSchema: obj({
      type: str('What to generate.', { enum: ['random', 'passphrase', 'pin'], default: 'random' }),
      count: { type: 'integer', minimum: 1, maximum: 20, default: 1, description: 'How many to generate.' },
      length: { type: 'integer', description: 'random: 8-128 (default 20). pin: 4-12 (default 6).' },
      uppercase: bool('random: include uppercase letters.', true),
      lowercase: bool('random: include lowercase letters.', true),
      digits: bool('random: include digits.', true),
      symbols: bool('random: include symbols.', true),
      excludeAmbiguous: bool('random: drop look-alikes such as I, l, 1, O, 0.', false),
      words: { type: 'integer', minimum: 3, maximum: 20, default: 5, description: 'passphrase: number of words.' },
      separator: str('passphrase: word separator (max 3 chars).', { maxLength: 3, default: '-' }),
      capitalize: bool('passphrase: capitalise each word.', false),
      includeNumber: bool('passphrase: add a number.', false),
      includeSymbol: bool('passphrase: add a symbol.', false),
      checkBreach: bool('Check each generated value against Have I Been Pwned.', false),
      policy: passwordPolicy,
    }),
    annotations: ann('Generate passwords or passphrases', false),
    api: APIS.password,
    method: 'POST',
    path: '/generate',
  },

  // Phishing Template Linter
  {
    name: 'phishing_lint',
    description:
      'Lint a GoPhish phishing-simulation email template before a security-awareness campaign: missing {{.Tracker}}, misspelled or unknown GoPhish variables (with did-you-mean), unbalanced {{ }}, links that bypass {{.URL}} click tracking, javascript: links, mismatched link text, Gmail 102 KB clipping, image-only mail, missing alt text, spammy subjects and phrases, missing plain-text part. Returns findings and pass/fail.',
    inputSchema: obj(
      {
        html: str('The template HTML.', { maxLength: 921600 }),
        text: str('Optional plain-text part.'),
        subject: str('Optional subject line.', { maxLength: 998 }),
        from: str('Optional From header.', { maxLength: 320 }),
      },
      ['html'],
    ),
    annotations: ann('Lint a phishing-simulation template', false),
    api: APIS.phishing,
    method: 'POST',
    path: '/lint',
  },
  {
    name: 'phishing_preview',
    description:
      'Render a GoPhish phishing-simulation template for one sample recipient exactly as GoPhish would send it: merged variables, rendered subject/HTML/text, inbox preview line, every link with its final href and whether it is tracked, displayed-URL mismatches, size stats and unrendered variables, plus the lint result. Use to see what recipients will get.',
    inputSchema: obj(
      {
        html: str('The template HTML.', { maxLength: 921600 }),
        text: str('Optional plain-text part (generated from the HTML if omitted).'),
        subject: str('Optional subject line.', { maxLength: 998 }),
        from: str('Optional From header.', { maxLength: 320 }),
        target: obj({
          firstName: { type: 'string' },
          lastName: { type: 'string' },
          email: { type: 'string' },
          position: { type: 'string' },
        }),
        baseUrl: str('Your GoPhish listener URL. Default https://phish.example.com.'),
      },
      ['html'],
    ),
    annotations: ann('Preview a phishing-simulation template', false),
    api: APIS.phishing,
    method: 'POST',
    path: '/preview',
  },

  // DMARC SPF DKIM Checker
  {
    name: 'email_security_check',
    description:
      'Check whether a domain can be spoofed in email: SPF (with recursive DNS-lookup count), DMARC, DKIM, MTA-STS, TLS-RPT, BIMI, DNSSEC and MX/mail provider, with an A-F grade, a spoofable verdict and fixes. Use for email-security, anti-phishing or vendor due-diligence questions about a domain.',
    inputSchema: obj(
      {
        domain: str('Domain to check, e.g. "example.com".', { maxLength: 253 }),
        selectors: str('Optional comma-separated DKIM selectors (max 10), e.g. "google" or "selector1,selector2". By default the provider\'s and common selectors are tried.'),
      },
      ['domain'],
    ),
    annotations: ann('Check SPF/DKIM/DMARC for a domain', true),
    api: APIS.email,
    method: 'GET',
    path: '/check',
  },
  {
    name: 'email_security_batch',
    description:
      'Run the full email-authentication check (SPF, DMARC, DKIM, MTA-STS, BIMI, DNSSEC) on up to 10 domains at once and get one compact row per domain (grade, score, spoofable, DMARC policy, SPF, DKIM, provider, top issues) plus a summary. Use for portfolio, client or vendor audits.',
    inputSchema: obj(
      {
        domains: { type: 'array', items: { type: 'string' }, minItems: 1, maxItems: 10, description: 'Domains to check.' },
        detail: bool('Return the full report per domain instead of a compact row.', false),
      },
      ['domains'],
    ),
    annotations: ann('Check email security for many domains', true),
    api: APIS.email,
    method: 'POST',
    path: '/check/batch',
  },

  // CAIQ-Lite Questionnaire Validator
  {
    name: 'caiq_validate',
    description:
      'Validate a CSA CAIQ-Lite security questionnaire response (CAIQ v3 or CCM v4 control ids): missing vendor/product/version/completedAt, malformed or duplicate control ids, invalid answers, Yes without evidence, Planned/No without a comment, domain mismatches. Use when preparing or reviewing a vendor security questionnaire.',
    inputSchema: obj({ caiq: caiqInput('The questionnaire') }, ['caiq']),
    annotations: ann('Validate a CAIQ-Lite questionnaire', false),
    api: APIS.caiq,
    method: 'POST',
    path: '/validate',
  },
  {
    name: 'caiq_diff',
    description:
      'Compare two versions of a CAIQ-Lite questionnaire response and list changed, added and removed controls, each marked improvement, regression or neutral (No < Planned < Yes), with a summary. Use to review how a vendor\'s security posture changed between assessments.',
    inputSchema: obj({ old: caiqInput('The previous version'), new: caiqInput('The new version') }, ['old', 'new']),
    annotations: ann('Diff two CAIQ-Lite questionnaires', false),
    api: APIS.caiq,
    method: 'POST',
    path: '/diff',
  },

  // MCP Server Security Scanner
  {
    name: 'mcp_config_scan',
    description:
      'Security-scan an MCP server config, a tools/list response, or a whole MCP client config (mcpServers / servers / context_servers map) before an AI agent uses it. 24 rules: missing auth, weak keys, plain HTTP / ws://, wildcard CORS, overprivileged or file-access tools, prompt injection and hidden Unicode/HTML in tool descriptions, duplicate tool names, hard-coded secrets, plaintext secrets in env, unpinned npx/uvx packages, privileged Docker, shell wrappers and more. Optional SARIF output and a baseline hash to detect tool-manifest changes (rug pulls). The config is analysed, not connected to.',
    inputSchema: obj(
      {
        config: objOrString('The MCP config to scan, as an object or a JSON/YAML string.'),
        rules: strArray('Run only these rule ids.'),
        failOn: str('Force passed=false when any finding is at or above this severity.', { enum: ['info', ...SEVERITY] }),
        format: str('"json" (default) or "sarif" (SARIF 2.1.0).', { enum: ['json', 'sarif'] }),
        baselineHash: str('manifestHash from an approved earlier scan; a mismatch raises HB-MCP-MANIFEST-CHANGED.'),
      },
      ['config'],
    ),
    annotations: ann('Scan an MCP config for security issues', false),
    api: APIS.mcpScan,
    method: 'POST',
    path: '/scan',
  },
];

export const TOOLS_BY_NAME = new Map(TOOLS.map((t) => [t.name, t]));

/** The public tools/list shape (internal routing fields removed). */
export function listTools() {
  return TOOLS.map(({ name, description, inputSchema, annotations }) => ({
    name,
    title: annotations.title,
    description,
    inputSchema,
    annotations,
  }));
}

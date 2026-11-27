/**
 * Shared security-hardened Backend-for-Frontend (BFF) proxy for the
 * SAP Telemetry Collector Setup Wizard.
 *
 * Used by the production Cloud Run server (server.mjs).
 *
 * Security invariants enforced on every /api/* request (fail-closed):
 *  1. HTTP Host header validation (DNS rebinding protection).
 *  2. Fetch Metadata validation (Sec-Fetch-Site: same-origin, blocking
 *     cross-site/navigate/no-cors requests such as <img>, <script>, <form>).
 *  3. Origin header validation (strict same-origin match in local dev;
 *     Cloud Run *.run.app origin or loopback gcloud-proxy origin in prod).
 *  4. Per-instance / HMAC-signed cryptographic CSRF token required in the
 *     non-CORS-safelisted header `X-Setup-Wizard-CSRF` (timing-safe compare).
 *  5. Strict method + path + query allowlist covering ONLY the 4 GCP REST
 *     operations used by the wizard (no wildcard reverse proxying).
 *  6. Strict outbound URL reconstruction and origin/scheme pinning
 *     (eliminates WHATWG protocol-relative `//host` and `/\host` SSRF).
 *  7. `redirect: 'error'` on outbound fetch (prevents redirect token leaks).
 *  8. Strict payload schema/size validation for GCS bucket/object uploads and
 *     GCE instance creation (blocks attaching default or wizard orchestrator
 *     service accounts, restricts metadata strictly to `startup-script`).
 *  9. Explicit response header allowlisting (prevents CORS/Set-Cookie/framing
 *     header smuggling from upstream responses).
 * 10. Per-process sliding-window rate limiting and sanitized logging.
 */

import crypto from 'node:crypto';

export const CSRF_HEADER_NAME = 'x-setup-wizard-csrf';
export const CSRF_META_NAME = 'wizard-csrf-token';

export const STORAGE_ORIGIN = 'https://storage.googleapis.com';
export const COMPUTE_ORIGIN = 'https://compute.googleapis.com';

const ORCHESTRATOR_SA_PREFIX = 'sap-collector-wizard-sa@';

const ALLOWED_GCS_UPLOAD_OBJECTS = new Set([
  'config/collector_config.json',
  'jco/',
  'state/',
]);

const GCP_PROJECT_ID_RE = /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/;
const GCS_BUCKET_NAME_RE = /^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$/;
const IPV4_RE = /^\d{1,3}(\.\d{1,3}){3}$/;
const GCP_LOCATION_RE = /^[a-z][a-z0-9-]{1,31}$/;
const GCP_ZONE_RE = /^[a-z]+-[a-z]+[0-9]+-[a-z]$/;
const GCE_NAME_RE = /^[a-z]([-a-z0-9]{0,61}[a-z0-9])?$/;
const SA_EMAIL_RE = /^[a-z][a-z0-9-]{4,28}[a-z0-9]@[a-z][a-z0-9.-]{4,62}[a-z0-9]\.iam\.gserviceaccount\.com$/;
const MACHINE_TYPE_RE = /^zones\/[a-z0-9-]+\/machineTypes\/[a-z0-9-]+$/;
const SOURCE_IMAGE_RE = /^projects\/[a-z0-9-]+\/global\/images\/family\/[a-z0-9-]+$/;
const NETWORK_RE = /^global\/networks\/[a-z]([-a-z0-9]{0,61}[a-z0-9])?$/;
const SUBNETWORK_RE = /^regions\/[a-z0-9-]+\/subnetworks\/[a-z]([-a-z0-9]{0,61}[a-z0-9])?$/;
const HOST_HEADER_RE = /^(?:localhost|127\.0\.0\.1|\[::1\]|[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*)(?::[0-9]{1,5})?$/i;
const LOOPBACK_ORIGIN_RE = /^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?$/i;
const UINT_RE = /^[0-9]{1,12}$/;
const TAG_RE = /^[a-z]([-a-z0-9]{0,61}[a-z0-9])?$/;
const SCOPE_PREFIX = 'https://www.googleapis.com/auth/';
const ALLOWED_SCOPES = new Set([
  'https://www.googleapis.com/auth/cloud-platform',
  'https://www.googleapis.com/auth/devstorage.read_only',
  'https://www.googleapis.com/auth/devstorage.read_write',
  'https://www.googleapis.com/auth/logging.write',
  'https://www.googleapis.com/auth/monitoring.write',
]);

const DEFAULT_MAX_BODY_BYTES = 256 * 1024; // 256 KiB
const MAX_BUCKET_BODY_BYTES = 16 * 1024; // 16 KiB
const MAX_LOG_BODY_BYTES = 4 * 1024; // 4 KiB
const MAX_DISK_SIZE_GB = 2048;
const MIN_DISK_SIZE_GB = 10;
const FETCH_TIMEOUT_MS = 30_000;
const DEFAULT_RATE_LIMIT_MAX = 60;
const DEFAULT_RATE_LIMIT_WINDOW_MS = 60_000;

/**
 * Normalizes a potentially header-array Node.js request header into a single
 * lowercase/trimmed string or undefined.
 */
function readHeader(req, name) {
  const val = req.headers?.[name.toLowerCase()];
  if (Array.isArray(val)) {
    return val.length === 1 ? String(val[0]).trim() : undefined;
  }
  if (typeof val === 'string') {
    return val.trim();
  }
  return undefined;
}

/**
 * Generates a cryptographically strong random CSRF secret or synchronizer token.
 */
export function generateCsrfToken() {
  return crypto.randomBytes(32).toString('hex');
}

/**
 * Creates a CSRF token manager. Supports both stateless single-instance
 * comparison and optional HMAC-signed tokens when `secret` is supplied.
 */
export function createCsrfManager(secret = undefined) {
  if (secret && typeof secret === 'string' && secret.trim().length >= 32) {
    const key = Buffer.from(secret.trim(), 'utf8');
    return {
      issueToken() {
        const nonce = crypto.randomBytes(16).toString('hex');
        const sig = crypto.createHmac('sha256', key).update(nonce).digest('hex');
        return `${nonce}.${sig}`;
      },
      verifyToken(candidate) {
        if (typeof candidate !== 'string') return false;
        const parts = candidate.split('.');
        if (parts.length !== 2) return false;
        const [nonce, providedSig] = parts;
        if (!/^[a-f0-9]{32}$/.test(nonce) || !/^[a-f0-9]{64}$/.test(providedSig)) {
          return false;
        }
        const expectedSig = crypto.createHmac('sha256', key).update(nonce).digest('hex');
        const a = Buffer.from(providedSig, 'utf8');
        const b = Buffer.from(expectedSig, 'utf8');
        return a.length === b.length && crypto.timingSafeEqual(a, b);
      },
    };
  }

  const instanceToken = generateCsrfToken();
  const expectedBuf = Buffer.from(instanceToken, 'utf8');
  return {
    issueToken() {
      return instanceToken;
    },
    verifyToken(candidate) {
      if (typeof candidate !== 'string' || !/^[a-f0-9]{64}$/.test(candidate)) {
        return false;
      }
      const actualBuf = Buffer.from(candidate, 'utf8');
      return actualBuf.length === expectedBuf.length && crypto.timingSafeEqual(actualBuf, expectedBuf);
    },
  };
}

/**
 * Injects the CSRF synchronizer token as a `<meta>` element into `index.html`.
 */
export function injectCsrfMetaTag(html, csrfToken) {
  if (!/^[a-f0-9.]{32,128}$/.test(csrfToken)) {
    throw new Error('Invalid CSRF token format.');
  }
  const metaTag = `<meta name="${CSRF_META_NAME}" content="${csrfToken}" />`;
  const existingRe = new RegExp(`<meta\\s+name="${CSRF_META_NAME}"[^>]*>`, 'i');
  if (existingRe.test(html)) {
    return html.replace(existingRe, metaTag);
  }
  if (html.includes('</head>')) {
    return html.replace('</head>', `    ${metaTag}\n  </head>`);
  }
  return `${metaTag}\n${html}`;
}

/**
 * Creates a simple sliding-window rate limiter keyed by fixed bucket or client key.
 */
export function createRateLimiter({
  maxRequests = DEFAULT_RATE_LIMIT_MAX,
  windowMs = DEFAULT_RATE_LIMIT_WINDOW_MS,
} = {}) {
  const buckets = new Map();
  return {
    allow(key = 'global', now = Date.now()) {
      const cutoff = now - windowMs;
      let timestamps = buckets.get(key);
      if (!timestamps) {
        timestamps = [];
        buckets.set(key, timestamps);
      }
      while (timestamps.length > 0 && timestamps[0] <= cutoff) {
        timestamps.shift();
      }
      if (timestamps.length >= maxRequests) {
        return false;
      }
      timestamps.push(now);
      // Bound map growth if keyed per IP.
      if (buckets.size > 1000) {
        for (const [k, list] of buckets.entries()) {
          if (list.length === 0 || list[list.length - 1] <= cutoff) {
            buckets.delete(k);
          }
        }
      }
      return true;
    },
  };
}

/**
 * Sets baseline HTTP security headers suitable for the setup wizard responses.
 */
export function applySecurityHeaders(res, { includeCsp = false, isApi = false } = {}) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow');

  if (isApi) {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Pragma', 'no-cache');
  }

  if (includeCsp) {
    res.setHeader(
      'Content-Security-Policy',
      [
        "default-src 'none'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self' data:",
        "font-src 'self'",
        "connect-src 'self' https://storage.googleapis.com https://compute.googleapis.com",
        "base-uri 'self'",
        "form-action 'self'",
        "frame-ancestors 'none'",
        "object-src 'none'",
      ].join('; ')
    );
  }
}

/**
 * Writes a JSON error payload with safe security headers.
 */
export function sendJsonError(res, statusCode, message) {
  applySecurityHeaders(res, { isApi: true });
  res.statusCode = statusCode;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.end(JSON.stringify({ error: message }));
}

/**
 * Validates HTTP Host header against expected loopback (local mode) or
 * configured/Cloud Run hostnames (cloudrun mode) to defend against DNS rebinding.
 */
export function isAllowedHost(hostHeader, { mode = 'local', port = 3000, allowedHosts = [] } = {}) {
  if (!hostHeader || typeof hostHeader !== 'string') {
    return false;
  }
  const normalized = hostHeader.trim().toLowerCase();
  if (!HOST_HEADER_RE.test(normalized)) {
    return false;
  }
  if (mode === 'local') {
    const portStr = String(port);
    const localSet = new Set([
      `localhost:${portStr}`,
      `127.0.0.1:${portStr}`,
      `[::1]:${portStr}`,
    ]);
    if (portStr === '80') {
      localSet.add('localhost');
      localSet.add('127.0.0.1');
      localSet.add('[::1]');
    }
    return localSet.has(normalized);
  }
  if (allowedHosts && allowedHosts.length > 0) {
    return allowedHosts.map(h => h.trim().toLowerCase()).includes(normalized);
  }
  // In Cloud Run, Google Front End validates Host to the service domain or
  // custom domain; also allow loopback host for local container execution.
  const hostOnly = normalized.startsWith('[::1]')
    ? '[::1]'
    : normalized.replace(/:[0-9]{1,5}$/, '');
  return (
    hostOnly === 'localhost' ||
    hostOnly === '127.0.0.1' ||
    hostOnly === '[::1]' ||
    hostOnly.endsWith('.run.app')
  );
}

/**
 * Validates the HTTP Origin header for browser API requests.
 *
 * When `allowedOrigins` is explicitly configured (via `ALLOWED_ORIGINS`), it
 * replaces the default origin rules (matching `isAllowedHost` / `ALLOWED_HOSTS`).
 * Otherwise, on Cloud Run behind `gcloud run services proxy`, both the Cloud Run
 * `https://<host>` origin and loopback proxy origins (e.g. `http://127.0.0.1:8080`)
 * are permitted.
 */
export function isAllowedOrigin(originHeader, hostHeader, { mode = 'local', allowedOrigins = [] } = {}) {
  if (!originHeader || typeof originHeader !== 'string') {
    return false;
  }
  const normalizedOrigin = originHeader.trim().toLowerCase();
  if (normalizedOrigin === 'null') {
    return false;
  }
  const normalizedHost = (hostHeader || '').trim().toLowerCase();
  if (mode === 'local') {
    return normalizedOrigin === `http://${normalizedHost}`;
  }
  if (allowedOrigins && allowedOrigins.length > 0) {
    return allowedOrigins.map(o => o.trim().toLowerCase()).includes(normalizedOrigin);
  }
  if (normalizedOrigin === `https://${normalizedHost}`) {
    return true;
  }
  // Support `gcloud run services proxy` and local Docker container testing.
  return LOOPBACK_ORIGIN_RE.test(normalizedOrigin);
}

/**
 * Enforces Host, Fetch Metadata, Origin, and CSRF token checks on `/api/*`
 * requests. Returns `{ ok: true }` or `{ ok: false, status, reason }`.
 */
export function validateIncomingApiRequest(req, options) {
  const {
    mode = 'local',
    port = 3000,
    allowedHosts = [],
    allowedOrigins = [],
    csrfManager,
  } = options;

  const method = (req.method || '').toUpperCase();
  if (method !== 'GET' && method !== 'POST') {
    return { ok: false, status: 405, reason: 'Method not allowed.' };
  }

  // 1. Strict Host header check (OR logic: ANY failing condition rejects!).
  const host = readHeader(req, 'host');
  if (!isAllowedHost(host, { mode, port, allowedHosts })) {
    return { ok: false, status: 403, reason: 'Forbidden: invalid Host header.' };
  }

  // 2. Fetch Metadata guard against cross-site browser requests and simple tags.
  const secFetchSite = readHeader(req, 'sec-fetch-site')?.toLowerCase();
  if (secFetchSite !== 'same-origin') {
    return { ok: false, status: 403, reason: 'Forbidden: cross-site or missing Sec-Fetch-Site header.' };
  }

  const secFetchMode = readHeader(req, 'sec-fetch-mode')?.toLowerCase();
  if (secFetchMode && (secFetchMode === 'navigate' || secFetchMode === 'no-cors')) {
    return { ok: false, status: 403, reason: 'Forbidden: disallowed Sec-Fetch-Mode.' };
  }

  // 3. Origin validation (mandatory on state-changing POST; checked if present on GET).
  const origin = readHeader(req, 'origin');
  if (method === 'POST') {
    if (!isAllowedOrigin(origin, host, { mode, allowedOrigins })) {
      return { ok: false, status: 403, reason: 'Forbidden: missing or disallowed Origin header.' };
    }
  } else if (origin !== undefined && !isAllowedOrigin(origin, host, { mode, allowedOrigins })) {
    return { ok: false, status: 403, reason: 'Forbidden: disallowed Origin header.' };
  }

  // 4. Synchronizer CSRF token (non-CORS-safelisted custom header).
  const csrfToken = readHeader(req, CSRF_HEADER_NAME);
  if (!csrfManager || !csrfManager.verifyToken(csrfToken)) {
    return { ok: false, status: 403, reason: 'Forbidden: missing or invalid CSRF token.' };
  }

  return { ok: true };
}

/**
 * Checks whether a string looks like a valid raw bucket name without traversal
 * sequences, protocol prefixes, or IP addresses.
 */
function isValidBucketName(bucket) {
  return (
    typeof bucket === 'string' &&
    GCS_BUCKET_NAME_RE.test(bucket) &&
    !bucket.includes('..') &&
    !IPV4_RE.test(bucket)
  );
}

/**
 * Splits a raw sub-path into `{ pathname, searchParams }` while rejecting any
 * authority override (`//host`, `/\host`, backslashes, schemes, encoded slash,
 * dot segments, or control characters).
 */
function parseSafeSubPath(rawUrl) {
  if (typeof rawUrl !== 'string' || rawUrl.length === 0 || rawUrl.length > 2048) {
    return null;
  }
  // Block protocol-relative URLs (`//evil.com`), backslash tricks (`/\evil.com`),
  // control characters, and raw URLs lacking a leading slash.
  if (
    !rawUrl.startsWith('/') ||
    rawUrl.startsWith('//') ||
    rawUrl.includes('\\') ||
    /[\x00-\x1f\x7f]/.test(rawUrl)
  ) {
    return null;
  }

  const qIdx = rawUrl.indexOf('?');
  const rawPath = qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;
  const rawQuery = qIdx >= 0 ? rawUrl.slice(qIdx + 1) : '';

  // Reject encoded slashes, encoded dots, duplicate slashes, and traversal segments.
  if (
    rawPath.includes('//') ||
    /%2f|%5c|%2e/i.test(rawPath)
  ) {
    return null;
  }

  const segments = rawPath.split('/');
  for (const seg of segments) {
    if (seg === '.' || seg === '..') {
      return null;
    }
  }

  let searchParams;
  try {
    searchParams = new URLSearchParams(rawQuery);
  } catch {
    return null;
  }

  return { rawPath, searchParams };
}

/**
 * Rejects extra/unexpected query parameters.
 */
function hasOnlyAllowedQueryKeys(searchParams, allowedKeys) {
  for (const key of searchParams.keys()) {
    if (!allowedKeys.has(key)) {
      return false;
    }
  }
  return true;
}

/**
 * Safely verifies that a target project ID matches regex and optional pinned
 * `allowedProjectId`.
 */
function validateProjectId(projectId, allowedProjectId) {
  if (!projectId || !GCP_PROJECT_ID_RE.test(projectId)) {
    return { ok: false, status: 400, reason: 'Invalid GCP project ID.' };
  }
  if (allowedProjectId && projectId !== allowedProjectId) {
    return {
      ok: false,
      status: 403,
      reason: 'Forbidden: project ID does not match the configured deployment project.',
    };
  }
  return { ok: true };
}

/**
 * Validates and reconstructs an allowlisted Cloud Storage API request.
 * Only allows:
 *   1. `POST /storage/v1/b?project=<projectId>` (bucket creation)
 *   2. `POST /upload/storage/v1/b/<bucket>/o?uploadType=media&name=<allowed>[&ifGenerationMatch=0]`
 */
export function validateStorageRoute(method, subPath, { allowedProjectId = undefined } = {}) {
  const upperMethod = (method || '').toUpperCase();
  if (upperMethod !== 'POST') {
    return { ok: false, status: 405, reason: 'Only POST requests are permitted for GCS provisioning.' };
  }

  const parsed = parseSafeSubPath(subPath);
  if (!parsed) {
    return { ok: false, status: 403, reason: 'Forbidden: invalid or unsafe storage path.' };
  }

  const { rawPath, searchParams } = parsed;

  // Route 1: Create bucket
  if (rawPath === '/storage/v1/b') {
    if (!hasOnlyAllowedQueryKeys(searchParams, new Set(['project']))) {
      return { ok: false, status: 400, reason: 'Disallowed query parameter.' };
    }
    const projectValues = searchParams.getAll('project');
    if (projectValues.length !== 1) {
      return { ok: false, status: 400, reason: 'Missing or duplicate project query parameter.' };
    }
    const projectId = projectValues[0];
    const projCheck = validateProjectId(projectId, allowedProjectId);
    if (!projCheck.ok) return projCheck;

    const url = new URL('/storage/v1/b', STORAGE_ORIGIN);
    url.searchParams.set('project', projectId);
    return {
      ok: true,
      action: 'create_bucket',
      method: 'POST',
      targetUrl: url.toString(),
      expectedOrigin: STORAGE_ORIGIN,
      maxBodyBytes: MAX_BUCKET_BODY_BYTES,
    };
  }

  // Route 2: Upload allowlisted object (`config/collector_config.json`, `jco/`, `state/`)
  const uploadMatch = /^\/upload\/storage\/v1\/b\/([^/]+)\/o$/.exec(rawPath);
  if (uploadMatch) {
    let bucketName;
    try {
      bucketName = decodeURIComponent(uploadMatch[1]);
    } catch {
      return { ok: false, status: 400, reason: 'Invalid bucket name encoding.' };
    }
    if (!isValidBucketName(bucketName)) {
      return { ok: false, status: 400, reason: 'Invalid GCS bucket name.' };
    }
    if (!hasOnlyAllowedQueryKeys(searchParams, new Set(['uploadType', 'name', 'ifGenerationMatch']))) {
      return { ok: false, status: 400, reason: 'Disallowed query parameter.' };
    }
    const uploadType = searchParams.get('uploadType');
    const objectName = searchParams.get('name');
    if (uploadType !== 'media' || searchParams.getAll('uploadType').length !== 1) {
      return { ok: false, status: 400, reason: 'Invalid uploadType parameter.' };
    }
    if (!objectName || !ALLOWED_GCS_UPLOAD_OBJECTS.has(objectName) || searchParams.getAll('name').length !== 1) {
      return {
        ok: false,
        status: 403,
        reason: 'Forbidden: object name is not in the setup wizard allowlist.',
      };
    }
    const ifGenMatch = searchParams.get('ifGenerationMatch');
    if (ifGenMatch !== null && ifGenMatch !== '0') {
      return { ok: false, status: 400, reason: 'Invalid ifGenerationMatch parameter.' };
    }

    const url = new URL(`/upload/storage/v1/b/${encodeURIComponent(bucketName)}/o`, STORAGE_ORIGIN);
    url.searchParams.set('uploadType', 'media');
    url.searchParams.set('name', objectName);
    if (ifGenMatch === '0') {
      url.searchParams.set('ifGenerationMatch', '0');
    }

    return {
      ok: true,
      action: 'upload_object',
      objectName,
      method: 'POST',
      targetUrl: url.toString(),
      expectedOrigin: STORAGE_ORIGIN,
      maxBodyBytes: objectName === 'config/collector_config.json' ? DEFAULT_MAX_BODY_BYTES : 0,
    };
  }

  return { ok: false, status: 403, reason: 'Forbidden: storage endpoint is not allowlisted.' };
}

/**
 * Validates and reconstructs an allowlisted Compute Engine API request.
 * Only allows:
 *   1. `POST /compute/v1/projects/<projectId>/zones/<zone>/instances`
 *   2. `GET /compute/v1/projects/<projectId>/zones/<zone>/instances/<vm>/serialPort?port=1[&start=<uint>]`
 */
export function validateComputeRoute(method, subPath, { allowedProjectId = undefined } = {}) {
  const upperMethod = (method || '').toUpperCase();
  const parsed = parseSafeSubPath(subPath);
  if (!parsed) {
    return { ok: false, status: 403, reason: 'Forbidden: invalid or unsafe compute path.' };
  }

  const { rawPath, searchParams } = parsed;

  // Route 1: Create GCE VM instance
  const createMatch = /^\/compute\/v1\/projects\/([^/]+)\/zones\/([^/]+)\/instances$/.exec(rawPath);
  if (createMatch) {
    if (upperMethod !== 'POST') {
      return { ok: false, status: 405, reason: 'Only POST is permitted for creating instances.' };
    }
    if ([...searchParams.keys()].length > 0) {
      return { ok: false, status: 400, reason: 'Unexpected query parameters.' };
    }
    let projectId;
    let zone;
    try {
      projectId = decodeURIComponent(createMatch[1]);
      zone = decodeURIComponent(createMatch[2]);
    } catch {
      return { ok: false, status: 400, reason: 'Invalid URL encoding.' };
    }
    const projCheck = validateProjectId(projectId, allowedProjectId);
    if (!projCheck.ok) return projCheck;
    if (!GCP_ZONE_RE.test(zone)) {
      return { ok: false, status: 400, reason: 'Invalid GCP zone.' };
    }

    const url = new URL(
      `/compute/v1/projects/${encodeURIComponent(projectId)}/zones/${encodeURIComponent(zone)}/instances`,
      COMPUTE_ORIGIN
    );
    return {
      ok: true,
      action: 'create_instance',
      method: 'POST',
      projectId,
      zone,
      targetUrl: url.toString(),
      expectedOrigin: COMPUTE_ORIGIN,
      maxBodyBytes: DEFAULT_MAX_BODY_BYTES,
    };
  }

  // Route 2: Read serial port 1 output
  const serialMatch = /^\/compute\/v1\/projects\/([^/]+)\/zones\/([^/]+)\/instances\/([^/]+)\/serialPort$/.exec(rawPath);
  if (serialMatch) {
    if (upperMethod !== 'GET') {
      return { ok: false, status: 405, reason: 'Only GET is permitted for reading serial port output.' };
    }
    if (!hasOnlyAllowedQueryKeys(searchParams, new Set(['port', 'start']))) {
      return { ok: false, status: 400, reason: 'Disallowed query parameter.' };
    }
    const portVal = searchParams.get('port');
    if (portVal !== '1' || searchParams.getAll('port').length !== 1) {
      return { ok: false, status: 400, reason: 'Only serial port 1 is permitted.' };
    }
    const startVal = searchParams.get('start');
    if (startVal !== null && (!UINT_RE.test(startVal) || searchParams.getAll('start').length !== 1)) {
      return { ok: false, status: 400, reason: 'Invalid start offset.' };
    }

    let projectId;
    let zone;
    let instanceName;
    try {
      projectId = decodeURIComponent(serialMatch[1]);
      zone = decodeURIComponent(serialMatch[2]);
      instanceName = decodeURIComponent(serialMatch[3]);
    } catch {
      return { ok: false, status: 400, reason: 'Invalid URL encoding.' };
    }
    const projCheck = validateProjectId(projectId, allowedProjectId);
    if (!projCheck.ok) return projCheck;
    if (!GCP_ZONE_RE.test(zone)) {
      return { ok: false, status: 400, reason: 'Invalid GCP zone.' };
    }
    if (!GCE_NAME_RE.test(instanceName)) {
      return { ok: false, status: 400, reason: 'Invalid GCE instance name.' };
    }

    const url = new URL(
      `/compute/v1/projects/${encodeURIComponent(projectId)}/zones/${encodeURIComponent(zone)}/instances/${encodeURIComponent(instanceName)}/serialPort`,
      COMPUTE_ORIGIN
    );
    url.searchParams.set('port', '1');
    if (startVal !== null) {
      url.searchParams.set('start', startVal);
    }

    return {
      ok: true,
      action: 'get_serial_port',
      method: 'GET',
      targetUrl: url.toString(),
      expectedOrigin: COMPUTE_ORIGIN,
      maxBodyBytes: 0,
    };
  }

  return { ok: false, status: 403, reason: 'Forbidden: compute endpoint is not allowlisted.' };
}

/**
 * Validates and re-serializes the GCS bucket creation body to drop unknown fields
 * and enforce Uniform Bucket-Level Access (UBLA).
 */
export function sanitizeCreateBucketBody(rawBodyBuffer) {
  let payload;
  try {
    payload = JSON.parse(rawBodyBuffer.toString('utf8'));
  } catch {
    return { ok: false, status: 400, reason: 'Request body must be valid JSON.' };
  }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return { ok: false, status: 400, reason: 'Bucket payload must be a JSON object.' };
  }
  if (!isValidBucketName(payload.name)) {
    return { ok: false, status: 400, reason: 'Invalid GCS bucket name.' };
  }
  const location = typeof payload.location === 'string' && payload.location.trim()
    ? payload.location.trim().toLowerCase()
    : 'us-central1';
  if (!GCP_LOCATION_RE.test(location)) {
    return { ok: false, status: 400, reason: 'Invalid GCS bucket location.' };
  }

  return {
    ok: true,
    contentType: 'application/json',
    body: JSON.stringify({
      name: payload.name,
      location,
      iamConfiguration: {
        uniformBucketLevelAccess: { enabled: true },
        publicAccessPrevention: 'enforced',
      },
    }),
  };
}

/**
 * Validates a GCS object upload body for the 3 allowed object names.
 */
export function sanitizeUploadObjectBody(objectName, rawBodyBuffer) {
  if (objectName === 'jco/' || objectName === 'state/') {
    if (rawBodyBuffer.length > 0) {
      return { ok: false, status: 400, reason: 'Folder marker upload body must be empty.' };
    }
    return { ok: true, contentType: 'text/plain', body: '' };
  }

  if (objectName === 'config/collector_config.json') {
    let parsed;
    try {
      parsed = JSON.parse(rawBodyBuffer.toString('utf8'));
    } catch {
      return { ok: false, status: 400, reason: 'collector_config.json must be valid JSON.' };
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { ok: false, status: 400, reason: 'collector_config.json must be a JSON object.' };
    }
    return {
      ok: true,
      contentType: 'application/json',
      body: JSON.stringify(parsed, null, 2),
    };
  }

  return { ok: false, status: 403, reason: 'Forbidden: disallowed object name.' };
}

/**
 * Validates and re-serializes the GCE `instances.insert` payload to prevent
 * attaching privileged/orchestrator/default service accounts or injecting
 * unrelated instance metadata (e.g. `ssh-keys`).
 */
export function sanitizeCreateInstanceBody(rawBodyBuffer, { allowedVmServiceAccount = undefined } = {}) {
  let payload;
  try {
    payload = JSON.parse(rawBodyBuffer.toString('utf8'));
  } catch {
    return { ok: false, status: 400, reason: 'Request body must be valid JSON.' };
  }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return { ok: false, status: 400, reason: 'Instance payload must be a JSON object.' };
  }

  if (typeof payload.name !== 'string' || !GCE_NAME_RE.test(payload.name)) {
    return { ok: false, status: 400, reason: 'Invalid GCE instance name.' };
  }
  if (typeof payload.machineType !== 'string' || !MACHINE_TYPE_RE.test(payload.machineType)) {
    return { ok: false, status: 400, reason: 'Invalid GCE machineType.' };
  }

  // Single boot disk only.
  if (!Array.isArray(payload.disks) || payload.disks.length !== 1) {
    return { ok: false, status: 400, reason: 'Exactly one boot disk must be specified.' };
  }
  const disk = payload.disks[0];
  const initParams = disk?.initializeParams;
  if (
    !initParams ||
    typeof initParams.sourceImage !== 'string' ||
    !SOURCE_IMAGE_RE.test(initParams.sourceImage)
  ) {
    return { ok: false, status: 400, reason: 'Invalid boot disk sourceImage.' };
  }
  const diskSizeGb = Number(initParams.diskSizeGb ?? 50);
  if (!Number.isInteger(diskSizeGb) || diskSizeGb < MIN_DISK_SIZE_GB || diskSizeGb > MAX_DISK_SIZE_GB) {
    return {
      ok: false,
      status: 400,
      reason: `diskSizeGb must be an integer between ${MIN_DISK_SIZE_GB} and ${MAX_DISK_SIZE_GB}.`,
    };
  }

  // Single network interface only.
  if (!Array.isArray(payload.networkInterfaces) || payload.networkInterfaces.length !== 1) {
    return { ok: false, status: 400, reason: 'Exactly one network interface must be specified.' };
  }
  const nic = payload.networkInterfaces[0];
  if (typeof nic?.network !== 'string' || !NETWORK_RE.test(nic.network)) {
    return { ok: false, status: 400, reason: 'Invalid VPC network reference.' };
  }
  if (typeof nic?.subnetwork !== 'string' || !SUBNETWORK_RE.test(nic.subnetwork)) {
    return { ok: false, status: 400, reason: 'Invalid subnetwork reference.' };
  }
  const accessConfigs = [];
  if (Array.isArray(nic.accessConfigs) && nic.accessConfigs.length > 0) {
    if (nic.accessConfigs.length !== 1 || nic.accessConfigs[0]?.type !== 'ONE_TO_ONE_NAT') {
      return { ok: false, status: 400, reason: 'Invalid network accessConfigs.' };
    }
    accessConfigs.push({ type: 'ONE_TO_ONE_NAT', name: 'External NAT' });
  }

  // Strict service account validation: never allow attaching the wizard's own
  // orchestrator SA or the legacy Compute Engine default SA.
  if (!Array.isArray(payload.serviceAccounts) || payload.serviceAccounts.length !== 1) {
    return { ok: false, status: 400, reason: 'Exactly one VM service account must be specified.' };
  }
  const sa = payload.serviceAccounts[0];
  const saEmail = typeof sa?.email === 'string' ? sa.email.trim().toLowerCase() : '';
  if (!saEmail || saEmail === 'default') {
    return {
      ok: false,
      status: 403,
      reason: 'Forbidden: attaching the default Compute Engine service account is not allowed. Configure a dedicated least-privilege VM service account.',
    };
  }
  if (saEmail.startsWith(ORCHESTRATOR_SA_PREFIX)) {
    return {
      ok: false,
      status: 403,
      reason: 'Forbidden: attaching the Cloud Run wizard orchestrator service account to a VM is not allowed.',
    };
  }
  if (!SA_EMAIL_RE.test(saEmail) || saEmail.includes('..')) {
    return { ok: false, status: 400, reason: 'Invalid VM service account email format.' };
  }
  if (allowedVmServiceAccount && saEmail !== allowedVmServiceAccount.trim().toLowerCase()) {
    return {
      ok: false,
      status: 403,
      reason: 'Forbidden: VM service account does not match ALLOWED_VM_SERVICE_ACCOUNT.',
    };
  }

  const rawScopes = Array.isArray(sa.scopes) ? sa.scopes : [];
  if (rawScopes.length === 0 || rawScopes.length > 5) {
    return { ok: false, status: 400, reason: 'Invalid OAuth scopes for VM service account.' };
  }
  const scopes = [];
  for (const scope of rawScopes) {
    if (typeof scope !== 'string' || !scope.startsWith(SCOPE_PREFIX) || !ALLOWED_SCOPES.has(scope)) {
      return { ok: false, status: 400, reason: 'Disallowed OAuth scope on VM service account.' };
    }
    scopes.push(scope);
  }

  // Metadata allowlist: permit ONLY `startup-script` (reject ssh-keys, etc.).
  const metadataItems = [];
  if (payload.metadata?.items !== undefined) {
    if (!Array.isArray(payload.metadata.items) || payload.metadata.items.length > 1) {
      return { ok: false, status: 400, reason: 'Only startup-script metadata item is permitted.' };
    }
    for (const item of payload.metadata.items) {
      if (item?.key !== 'startup-script' || typeof item?.value !== 'string') {
        return { ok: false, status: 403, reason: 'Forbidden: disallowed metadata key.' };
      }
      metadataItems.push({ key: 'startup-script', value: item.value });
    }
  }

  // Network tags allowlist validation.
  const tags = [];
  if (payload.tags?.items !== undefined) {
    if (!Array.isArray(payload.tags.items) || payload.tags.items.length > 16) {
      return { ok: false, status: 400, reason: 'Invalid tags list.' };
    }
    for (const t of payload.tags.items) {
      if (typeof t !== 'string' || !TAG_RE.test(t)) {
        return { ok: false, status: 400, reason: 'Invalid network tag value.' };
      }
      tags.push(t);
    }
  }

  const sanitized = {
    name: payload.name,
    machineType: payload.machineType,
    disks: [
      {
        boot: true,
        autoDelete: true,
        initializeParams: {
          sourceImage: initParams.sourceImage,
          diskSizeGb: String(diskSizeGb),
        },
      },
    ],
    networkInterfaces: [
      {
        network: nic.network,
        subnetwork: nic.subnetwork,
        accessConfigs,
      },
    ],
    serviceAccounts: [{ email: saEmail, scopes }],
    metadata: { items: metadataItems },
    tags: { items: tags },
  };

  return {
    ok: true,
    contentType: 'application/json',
    body: JSON.stringify(sanitized),
  };
}

/**
 * Reads the HTTP request body up to `maxBytes`, aborting early if exceeded.
 */
async function readBoundedBody(req, maxBytes) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
    total += buf.length;
    if (total > maxBytes) {
      return { ok: false, tooLarge: true };
    }
    chunks.push(buf);
  }
  return { ok: true, buffer: Buffer.concat(chunks) };
}

/**
 * Sanitizes an untrusted string before writing it to server stdout/logs so
 * attackers cannot forge log lines or inject terminal control sequences.
 */
export function sanitizeLogLine(input, maxLen = 512) {
  return String(input ?? '')
    .replace(/[\r\n\t\x00-\x1f\x7f]/g, ' ')
    .slice(0, maxLen)
    .trim();
}

/**
 * Handles a validated GCP REST proxy request for either `storage` or `compute`.
 */
export async function handleGcpProxyRequest(req, res, service, options) {
  const {
    mode = 'local',
    port = 3000,
    allowedHosts = [],
    allowedOrigins = [],
    allowedProjectId,
    allowedVmServiceAccount,
    csrfManager,
    rateLimiter,
    getAccessToken,
    fetchImpl = fetch,
    logger = console.error,
    subPath: explicitSubPath,
  } = options;

  // Enforce ingress authz/CSRF headers BEFORE touching credentials or body.
  const headerCheck = validateIncomingApiRequest(req, {
    mode,
    port,
    allowedHosts,
    allowedOrigins,
    csrfManager,
  });
  if (!headerCheck.ok) {
    sendJsonError(res, headerCheck.status, headerCheck.reason);
    return;
  }

  if (rateLimiter && !rateLimiter.allow('gcp-api')) {
    sendJsonError(res, 429, 'Too many requests. Please wait and try again.');
    return;
  }

  const subPath = explicitSubPath !== undefined ? explicitSubPath : (req.url || '');
  const routeCheck = service === 'storage'
    ? validateStorageRoute(req.method, subPath, { allowedProjectId })
    : validateComputeRoute(req.method, subPath, { allowedProjectId });

  if (!routeCheck.ok) {
    sendJsonError(res, routeCheck.status, routeCheck.reason);
    return;
  }

  // Read & validate payload against strict route schema.
  let body;
  let contentType;
  if (routeCheck.method === 'POST') {
    const readRes = await readBoundedBody(req, Math.max(routeCheck.maxBodyBytes, 1));
    if (!readRes.ok) {
      sendJsonError(res, 413, 'Request body exceeds maximum allowed size.');
      return;
    }
    let sanitized;
    if (routeCheck.action === 'create_bucket') {
      sanitized = sanitizeCreateBucketBody(readRes.buffer);
    } else if (routeCheck.action === 'upload_object') {
      sanitized = sanitizeUploadObjectBody(routeCheck.objectName, readRes.buffer);
    } else if (routeCheck.action === 'create_instance') {
      sanitized = sanitizeCreateInstanceBody(readRes.buffer, { allowedVmServiceAccount });
    } else {
      sendJsonError(res, 403, 'Forbidden.');
      return;
    }
    if (!sanitized.ok) {
      sendJsonError(res, sanitized.status, sanitized.reason);
      return;
    }
    body = sanitized.body;
    contentType = sanitized.contentType;
  }

  // Belt-and-suspenders SSRF check right before acquiring credentials/sending.
  let parsedTarget;
  try {
    parsedTarget = new URL(routeCheck.targetUrl);
  } catch {
    sendJsonError(res, 403, 'Blocked invalid target URL.');
    return;
  }
  if (parsedTarget.protocol !== 'https:' || parsedTarget.origin !== routeCheck.expectedOrigin) {
    sendJsonError(res, 403, 'Blocked outbound request to disallowed origin.');
    return;
  }

  let token;
  try {
    token = await getAccessToken();
  } catch (err) {
    logger(
      `[SAP Telemetry Wizard BFF] Access token acquisition failed: ` +
      `${sanitizeLogLine(err instanceof Error ? err.message : String(err))}`
    );
    sendJsonError(res, 502, 'Failed to acquire GCP access token.');
    return;
  }
  if (!token || typeof token !== 'string') {
    sendJsonError(res, 502, 'Failed to acquire GCP access token.');
    return;
  }

  const outboundHeaders = {
    'Authorization': `Bearer ${token}`,
  };
  if (contentType) {
    outboundHeaders['Content-Type'] = contentType;
  }

  try {
    const gcpRes = await fetchImpl(parsedTarget.toString(), {
      method: routeCheck.method,
      headers: outboundHeaders,
      body,
      redirect: 'error',
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });

    const responseBytes = Buffer.from(await gcpRes.arrayBuffer());
    applySecurityHeaders(res, { isApi: true });
    res.statusCode = gcpRes.status;

    // Allowlist only safe content-type header back to client; never mirror
    // upstream CORS, Set-Cookie, or hop-by-hop framing headers.
    const upstreamCt = gcpRes.headers?.get?.('content-type');
    if (upstreamCt && /^(?:application\/json|text\/plain)(?:\s*;|$)/i.test(upstreamCt)) {
      res.setHeader('Content-Type', upstreamCt);
    } else {
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
    }
    res.setHeader('Content-Length', String(responseBytes.length));
    res.end(responseBytes);
  } catch (err) {
    logger(
      `[SAP Telemetry Wizard BFF] Upstream GCP API request failed (${routeCheck.action}): ` +
      `${sanitizeLogLine(err instanceof Error ? err.message : String(err))}`
    );
    sendJsonError(res, 502, 'Upstream GCP API request failed.');
  }
}

/**
 * Handles the validated `/api/log` POST endpoint (CSRF/origin guarded, bounded
 * payload, sanitized stdout logging).
 */
export async function handleLogRequest(req, res, options) {
  const {
    mode = 'local',
    port = 3000,
    allowedHosts = [],
    allowedOrigins = [],
    csrfManager,
    rateLimiter,
    logger = console.log,
  } = options;

  if ((req.method || '').toUpperCase() !== 'POST') {
    sendJsonError(res, 405, 'Only POST is permitted for /api/log.');
    return;
  }

  const headerCheck = validateIncomingApiRequest(req, {
    mode,
    port,
    allowedHosts,
    allowedOrigins,
    csrfManager,
  });
  if (!headerCheck.ok) {
    sendJsonError(res, headerCheck.status, headerCheck.reason);
    return;
  }

  if (rateLimiter && !rateLimiter.allow('log-api')) {
    sendJsonError(res, 429, 'Too many log requests.');
    return;
  }

  const readRes = await readBoundedBody(req, MAX_LOG_BODY_BYTES);
  if (!readRes.ok) {
    sendJsonError(res, 413, 'Log payload exceeds 4 KiB limit.');
    return;
  }

  const rawText = readRes.buffer.toString('utf8');
  let logText = rawText;
  try {
    const parsed = JSON.parse(rawText);
    if (parsed && typeof parsed.log === 'string') {
      logText = parsed.log;
    }
  } catch {
    // Log sanitized plain text fallback.
  }

  const clean = sanitizeLogLine(logText);
  if (clean) {
    logger(`[Cloud Run Stream Log] ${clean}`);
  }

  applySecurityHeaders(res, { isApi: true });
  res.statusCode = 200;
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.end('OK\n');
}

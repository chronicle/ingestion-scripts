/**
 * Zero-dependency production HTTP server & hardened Backend-for-Frontend (BFF)
 * for the SAP Telemetry Collector Setup Wizard on Google Cloud Run.
 *
 * Replaces the previous Nginx wildcard proxy + disk-backed token_refresher.sh
 * script:
 *  - Acquires Cloud Run service account access tokens in memory from the GCE
 *    metadata server with automatic TTL-based refresh (never written to disk,
 *    never stalls during Cloud Run idle CPU throttling).
 *  - Serves built SPA static files from ./dist with path-confinement checks
 *    and strict security headers (CSP, X-Frame-Options, nosniff, etc.).
 *  - Dynamically injects a cryptographic CSRF synchronizer token `<meta>` tag
 *    into `index.html` and enforces Host/Origin/Sec-Fetch-Site/CSRF checks +
 *    strict 4-endpoint allowlisting via `gcp_bff_proxy.mjs`.
 */

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  applySecurityHeaders,
  createCsrfManager,
  createRateLimiter,
  handleGcpProxyRequest,
  handleLogRequest,
  injectCsrfMetaTag,
  isAllowedHost,
  sanitizeLogLine,
  sendJsonError,
} from './gcp_bff_proxy.mjs';

const METADATA_TOKEN_URL =
  'http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token';
const TOKEN_REFRESH_SKEW_MS = 120_000; // Refresh 2 min before expiry.
const METADATA_TIMEOUT_MS = 5_000;
const STORAGE_PREFIX = '/api/gcp/storage';
const COMPUTE_PREFIX = '/api/gcp/compute';

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
};

/**
 * Resolves a request pathname safely inside `distDir`, returning null if the
 * requested path tries to escape `distDir`.
 */
export function resolveStaticAssetPath(distDir, requestPathname) {
  let decoded;
  try {
    decoded = decodeURIComponent(requestPathname);
  } catch {
    return null;
  }
  if (decoded.includes('\0') || decoded.includes('\\')) {
    return null;
  }
  const normalizedRoot = path.resolve(distDir);
  const relPath = decoded.replace(/^\/+/, '');
  if (!relPath) {
    return null;
  }
  const resolved = path.resolve(normalizedRoot, relPath);
  if (!resolved.startsWith(normalizedRoot + path.sep)) {
    return null;
  }
  return resolved;
}

/**
 * In-memory Cloud Run metadata server access token cache with concurrent-fetch
 * deduplication (no tokens written to disk).
 */
export function createMetadataTokenProvider(fetchImpl = fetch) {
  let cachedToken = '';
  let expiresAtMs = 0;
  let inflight = null;

  return async function getMetadataAccessToken(now = Date.now()) {
    if (cachedToken && now < expiresAtMs - TOKEN_REFRESH_SKEW_MS) {
      return cachedToken;
    }
    if (inflight) {
      return inflight;
    }
    inflight = (async () => {
      try {
        const res = await fetchImpl(METADATA_TOKEN_URL, {
          method: 'GET',
          headers: { 'Metadata-Flavor': 'Google' },
          redirect: 'error',
          signal: AbortSignal.timeout(METADATA_TIMEOUT_MS),
        });
        if (!res.ok) {
          throw new Error(`Metadata server returned HTTP ${res.status}`);
        }
        const data = await res.json();
        const token = typeof data?.access_token === 'string' ? data.access_token.trim() : '';
        const expiresInSec = Number(data?.expires_in);
        if (!token || !/^[A-Za-z0-9._~+/=-]+$/.test(token)) {
          throw new Error('Metadata server returned an invalid access token.');
        }
        const ttlMs = Number.isFinite(expiresInSec) && expiresInSec > 0
          ? expiresInSec * 1000
          : 300_000;
        cachedToken = token;
        expiresAtMs = Date.now() + ttlMs;
        return cachedToken;
      } finally {
        inflight = null;
      }
    })();
    return inflight;
  };
}

/**
 * Creates the hardened production HTTP request handler for Cloud Run.
 */
export function createWizardServer(config = {}) {
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const distDir = path.resolve(config.distDir || path.join(__dirname, 'dist'));
  const indexHtmlPath = path.join(distDir, 'index.html');
  const indexHtmlTemplate = config.indexHtmlTemplate ?? fs.readFileSync(indexHtmlPath, 'utf8');

  const allowedHosts = config.allowedHosts ?? (
    process.env.ALLOWED_HOSTS
      ? process.env.ALLOWED_HOSTS.split(',').map(s => s.trim()).filter(Boolean)
      : []
  );
  const allowedOrigins = config.allowedOrigins ?? (
    process.env.ALLOWED_ORIGINS
      ? process.env.ALLOWED_ORIGINS.split(',').map(s => s.trim()).filter(Boolean)
      : []
  );
  const allowedProjectId = config.allowedProjectId ?? (
    process.env.ALLOWED_GCP_PROJECT_ID?.trim() || undefined
  );
  const allowedVmServiceAccount = config.allowedVmServiceAccount ?? (
    process.env.ALLOWED_VM_SERVICE_ACCOUNT?.trim() || undefined
  );
  const csrfManager = config.csrfManager || createCsrfManager(process.env.WIZARD_CSRF_SECRET);
  const rateLimiter = config.rateLimiter || createRateLimiter({ maxRequests: 120, windowMs: 60_000 });
  const getAccessToken = config.getAccessToken || createMetadataTokenProvider(config.fetchImpl);
  const fetchImpl = config.fetchImpl || fetch;
  const logger = config.logger || console.log;

  const baseOptions = {
    mode: 'cloudrun',
    allowedHosts,
    allowedOrigins,
    allowedProjectId,
    allowedVmServiceAccount,
    csrfManager,
    rateLimiter,
    getAccessToken,
    fetchImpl,
    logger,
  };

  return http.createServer(async (req, res) => {
    try {
      const rawUrl = req.url || '/';
      const method = (req.method || 'GET').toUpperCase();
      const qIdx = rawUrl.indexOf('?');
      const rawPath = qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;

      // Cloud Run startup / liveness probe endpoint.
      if (rawPath === '/healthz' && (method === 'GET' || method === 'HEAD')) {
        applySecurityHeaders(res, { isApi: true });
        res.statusCode = 200;
        res.setHeader('Content-Type', 'text/plain; charset=utf-8');
        res.end(method === 'HEAD' ? undefined : 'ok\n');
        return;
      }

      // Enforce Host validation on all routes (DNS rebinding guard).
      const hostHeader = typeof req.headers?.host === 'string' ? req.headers.host : '';
      if (!isAllowedHost(hostHeader, { mode: 'cloudrun', allowedHosts })) {
        sendJsonError(res, 403, 'Forbidden: invalid Host header.');
        return;
      }

      // Hardened GCP Storage BFF route (exact prefix check matching both
      // `/api/gcp/storage/...` and malformed `/api/gcp/storage//...`).
      if (rawPath === STORAGE_PREFIX || rawPath.startsWith(`${STORAGE_PREFIX}/`)) {
        const subPath = rawUrl.slice(STORAGE_PREFIX.length);
        await handleGcpProxyRequest(req, res, 'storage', { ...baseOptions, subPath });
        return;
      }

      // Hardened GCP Compute BFF route.
      if (rawPath === COMPUTE_PREFIX || rawPath.startsWith(`${COMPUTE_PREFIX}/`)) {
        const subPath = rawUrl.slice(COMPUTE_PREFIX.length);
        await handleGcpProxyRequest(req, res, 'compute', { ...baseOptions, subPath });
        return;
      }

      // Validated client log forwarding route.
      if (rawPath === '/api/log') {
        await handleLogRequest(req, res, baseOptions);
        return;
      }

      // Reject unknown /api/* paths rather than falling through to SPA HTML.
      if (rawPath === '/api' || rawPath.startsWith('/api/')) {
        sendJsonError(res, 404, 'Not found.');
        return;
      }

      // Static frontend requests only permit GET / HEAD.
      if (method !== 'GET' && method !== 'HEAD') {
        sendJsonError(res, 405, 'Method not allowed.');
        return;
      }

      // Attempt to serve a static file inside `distDir`.
      if (rawPath !== '/' && rawPath !== '/index.html') {
        if (rawPath.includes('..') || rawPath.includes('\\') || /%2e%2e|%5c|%00/i.test(rawPath)) {
          sendJsonError(res, 403, 'Forbidden path.');
          return;
        }
        const assetPath = resolveStaticAssetPath(distDir, rawPath);
        if (!assetPath) {
          sendJsonError(res, 403, 'Forbidden path.');
          return;
        }
        if (fs.existsSync(assetPath)) {
          const realRoot = fs.realpathSync(distDir);
          const realAsset = fs.realpathSync(assetPath);
          if (!realAsset.startsWith(realRoot + path.sep)) {
            sendJsonError(res, 403, 'Forbidden path.');
            return;
          }
          const stat = fs.statSync(realAsset);
          if (stat.isFile()) {
            const ext = path.extname(realAsset).toLowerCase();
            const contentType = MIME_TYPES[ext];
            if (!contentType) {
              sendJsonError(res, 403, 'Forbidden asset type.');
              return;
            }
            applySecurityHeaders(res);
            res.statusCode = 200;
            res.setHeader('Content-Type', contentType);
            res.setHeader('Content-Length', String(stat.size));
            if (rawPath.startsWith('/assets/')) {
              res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
            } else {
              res.setHeader('Cache-Control', 'no-cache');
            }
            if (method === 'HEAD') {
              res.end();
            } else {
              const stream = fs.createReadStream(realAsset);
              stream.on('error', () => {
                if (!res.headersSent) {
                  sendJsonError(res, 500, 'Failed to read static asset.');
                } else {
                  res.destroy();
                }
              });
              stream.pipe(res);
            }
            return;
          }
        }
      }

      // Serve SPA index.html with injected cryptographic CSRF token and no-store
      // caching so intermediaries never cache the token across sessions.
      const renderedHtml = injectCsrfMetaTag(indexHtmlTemplate, csrfManager.issueToken());
      const bodyBuf = Buffer.from(renderedHtml, 'utf8');
      applySecurityHeaders(res, { includeCsp: true });
      res.statusCode = 200;
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
      res.setHeader('Pragma', 'no-cache');
      res.setHeader('Expires', '0');
      res.setHeader('Content-Length', String(bodyBuf.length));
      res.end(method === 'HEAD' ? undefined : bodyBuf);
    } catch (err) {
      logger(
        `[SAP Telemetry Wizard BFF] Unexpected server error: ` +
        `${sanitizeLogLine(err instanceof Error ? err.message : String(err))}`
      );
      if (!res.headersSent) {
        sendJsonError(res, 500, 'Internal server error.');
      }
    }
  });
}

// Start the server only when executed directly (`node server.mjs`).
const isMain = process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
  const port = Number(process.env.PORT || 8080);
  // Cloud Run requires listening on 0.0.0.0:$PORT inside the container sandbox;
  // default to 127.0.0.1 outside Cloud Run (when K_SERVICE is unset) to avoid
  // unintended network exposure during local execution.
  const defaultHost = process.env.K_SERVICE ? '0.0.0.0' : '127.0.0.1';
  const bindHost = process.env.HOST || defaultHost;

  const server = createWizardServer();
  server.requestTimeout = 35_000;
  server.headersTimeout = 10_000;
  server.listen(port, bindHost, () => {
    console.log(
      `[SAP Telemetry Wizard BFF] Listening on ${bindHost}:${port} ` +
      `(project=${sanitizeLogLine(process.env.ALLOWED_GCP_PROJECT_ID || 'unpinned')})`
    );
  });
}

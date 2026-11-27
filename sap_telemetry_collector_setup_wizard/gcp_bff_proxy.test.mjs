/**
 * Security & functional unit/integration tests for the hardened
 * SAP Telemetry Collector Setup Wizard BFF (`gcp_bff_proxy.mjs` & `server.mjs`).
 *
 * Run with: `node --test gcp_bff_proxy.test.mjs`
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { describe, it } from 'node:test';
import {
  COMPUTE_ORIGIN,
  STORAGE_ORIGIN,
  createCsrfManager,
  createRateLimiter,
  handleGcpProxyRequest,
  handleLogRequest,
  injectCsrfMetaTag,
  isAllowedHost,
  isAllowedOrigin,
  sanitizeLogLine,
  validateComputeRoute,
  validateStorageRoute,
} from './gcp_bff_proxy.mjs';
import {
  createMetadataTokenProvider,
  createWizardServer,
} from './server.mjs';

const VALID_PROJECT = 'sap-secops-demo-123';
const VALID_BUCKET = 'sap-telemetry-config-demo';
const VALID_ZONE = 'us-central1-a';
const VALID_VM = 'sap-telemetry-collector-vm';
const VALID_VM_SA = `sap-collector-vm-sa@${VALID_PROJECT}.iam.gserviceaccount.com`;
const WIZARD_SA = `sap-collector-wizard-sa@${VALID_PROJECT}.iam.gserviceaccount.com`;

function makeMockReq(method, url, headers = {}, body = '') {
  const stream = Readable.from(body ? [Buffer.from(body, 'utf8')] : []);
  stream.method = method;
  stream.url = url;
  stream.headers = Object.fromEntries(
    Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v])
  );
  return stream;
}

function makeMockRes() {
  const headers = {};
  const chunks = [];
  return {
    statusCode: 200,
    headersSent: false,
    setHeader(k, v) {
      headers[k.toLowerCase()] = v;
    },
    getHeader(k) {
      return headers[k.toLowerCase()];
    },
    headers,
    end(data) {
      this.headersSent = true;
      if (data !== undefined) {
        chunks.push(Buffer.isBuffer(data) ? data : Buffer.from(String(data)));
      }
    },
    text() {
      return Buffer.concat(chunks).toString('utf8');
    },
    json() {
      return JSON.parse(this.text());
    },
  };
}

function sampleVmPayload(overrides = {}) {
  return {
    name: VALID_VM,
    machineType: `zones/${VALID_ZONE}/machineTypes/e2-standard-4`,
    disks: [
      {
        boot: true,
        autoDelete: true,
        initializeParams: {
          sourceImage: 'projects/debian-cloud/global/images/family/debian-12',
          diskSizeGb: '50',
        },
      },
    ],
    networkInterfaces: [
      {
        network: 'global/networks/default',
        subnetwork: 'regions/us-central1/subnetworks/default',
        accessConfigs: [{ type: 'ONE_TO_ONE_NAT', name: 'External NAT' }],
      },
    ],
    serviceAccounts: [
      {
        email: VALID_VM_SA,
        scopes: ['https://www.googleapis.com/auth/cloud-platform'],
      },
    ],
    metadata: {
      items: [{ key: 'startup-script', value: '#!/bin/bash\necho ok\n' }],
    },
    tags: { items: ['sap-telemetry', 'secops-collector'] },
    ...overrides,
  };
}

function sendRawHttp(port, { method = 'GET', path: reqPath = '/', headers = {}, body = '' }) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: '127.0.0.1',
        port,
        method,
        path: reqPath,
        headers,
      },
      res => {
        const chunks = [];
        res.on('data', c => chunks.push(c));
        res.on('end', () => {
          resolve({
            status: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      }
    );
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

describe('Host & Origin validation', () => {
  it('blocks DNS rebinding Host headers in local mode', () => {
    assert.equal(isAllowedHost('localhost:3000', { mode: 'local', port: 3000 }), true);
    assert.equal(isAllowedHost('127.0.0.1:3000', { mode: 'local', port: 3000 }), true);
    assert.equal(isAllowedHost('[::1]:3000', { mode: 'local', port: 3000 }), true);
    assert.equal(isAllowedHost('evil.example.com:3000', { mode: 'local', port: 3000 }), false);
    assert.equal(isAllowedHost('localhost:9999', { mode: 'local', port: 3000 }), false);
    assert.equal(isAllowedHost('localhost:3000.evil.com', { mode: 'local', port: 3000 }), false);
    assert.equal(isAllowedHost('', { mode: 'local', port: 3000 }), false);
  });

  it('validates Origin in local dev and Cloud Run gcloud-proxy modes', () => {
    assert.equal(isAllowedOrigin('http://localhost:3000', 'localhost:3000', { mode: 'local' }), true);
    assert.equal(isAllowedOrigin('http://127.0.0.1:3000', '127.0.0.1:3000', { mode: 'local' }), true);
    assert.equal(isAllowedOrigin('http://localhost:9999', 'localhost:3000', { mode: 'local' }), false);
    assert.equal(isAllowedOrigin('https://evil.example.com', 'localhost:3000', { mode: 'local' }), false);
    assert.equal(isAllowedOrigin('null', 'localhost:3000', { mode: 'local' }), false);

    // Cloud Run behind `gcloud run services proxy` sends loopback Origin with *.run.app Host
    const runHost = 'sap-telemetry-collector-setup-wizard-abc-uc.a.run.app';
    assert.equal(isAllowedOrigin('http://127.0.0.1:8080', runHost, { mode: 'cloudrun' }), true);
    assert.equal(isAllowedOrigin('http://localhost:8080', runHost, { mode: 'cloudrun' }), true);
    assert.equal(isAllowedOrigin(`https://${runHost}`, runHost, { mode: 'cloudrun' }), true);
    assert.equal(isAllowedOrigin('https://evil.example.com', runHost, { mode: 'cloudrun' }), false);
    assert.equal(isAllowedOrigin('http://127.0.0.1.evil.com:8080', runHost, { mode: 'cloudrun' }), false);

    // Explicit ALLOWED_ORIGINS replaces default Cloud Run and loopback origin rules
    const customOrigins = ['https://wizard.corp.example'];
    assert.equal(
      isAllowedOrigin('https://wizard.corp.example', runHost, { mode: 'cloudrun', allowedOrigins: customOrigins }),
      true
    );
    assert.equal(
      isAllowedOrigin('http://127.0.0.1:8080', runHost, { mode: 'cloudrun', allowedOrigins: customOrigins }),
      false
    );
    assert.equal(
      isAllowedOrigin(`https://${runHost}`, runHost, { mode: 'cloudrun', allowedOrigins: customOrigins }),
      false
    );
  });
});

describe('CSRF manager & meta tag injection', () => {
  it('supports single-instance random tokens and timing-safe verification', () => {
    const mgr = createCsrfManager();
    const token = mgr.issueToken();
    assert.match(token, /^[a-f0-9]{64}$/);
    assert.equal(mgr.verifyToken(token), true);
    assert.equal(mgr.verifyToken('0'.repeat(64)), false);
    assert.equal(mgr.verifyToken(''), false);
    assert.equal(mgr.verifyToken(undefined), false);
  });

  it('supports HMAC-signed tokens when a secret is provided', () => {
    const mgr = createCsrfManager('a-very-long-random-secret-key-for-testing-1234567890');
    const tok1 = mgr.issueToken();
    const tok2 = mgr.issueToken();
    assert.notEqual(tok1, tok2);
    assert.equal(mgr.verifyToken(tok1), true);
    assert.equal(mgr.verifyToken(tok2), true);
    const [nonce, sig] = tok1.split('.');
    assert.equal(mgr.verifyToken(`${nonce}.${'f'.repeat(64)}`), false);
    assert.equal(mgr.verifyToken(`tampered.${sig}`), false);
  });

  it('injects CSRF token cleanly into HTML head', () => {
    const html = '<!doctype html><html><head><title>Wiz</title></head><body></body></html>';
    const mgr = createCsrfManager();
    const out = injectCsrfMetaTag(html, mgr.issueToken());
    assert.ok(out.includes(`<meta name="wizard-csrf-token" content="${mgr.issueToken()}" />`));
  });
});

describe('SSRF & protocol-relative URL route validation', () => {
  it('blocks all authority-override and traversal paths on storage route', () => {
    const payloads = [
      '//attacker.example.com/steal',
      '/\\attacker.example.com/steal',
      'https://attacker.example.com/steal',
      '/storage/v1/b/../../evil',
      '/storage/v1/b/%2e%2e/evil',
      '/upload/storage/v1/b/bucket%2fevil/o?uploadType=media&name=jco/',
      '/storage/v1/b?project=sap-secops-demo-123&alt=json',
      '/storage/v1/b/secret-bucket/iam',
      '/upload/storage/v1/b/sap-telemetry-config-demo/o?uploadType=media&name=poc.txt',
      '/upload/storage/v1/b/sap-telemetry-config-demo/o?uploadType=media&name=jco/evil.jar',
      '/upload/storage/v1/b/sap-telemetry-config-demo/o?uploadType=resumable&name=jco/',
    ];
    for (const p of payloads) {
      const getRes = validateStorageRoute('GET', p);
      const postRes = validateStorageRoute('POST', p);
      assert.equal(getRes.ok, false, `GET ${p} must be rejected`);
      assert.equal(postRes.ok, false, `POST ${p} must be rejected`);
    }
  });

  it('blocks disallowed compute endpoints and SSRF payloads', () => {
    const bad = [
      ['GET', '//attacker.example.com/steal'],
      ['POST', '//attacker.example.com/steal'],
      ['GET', '/\\attacker.example.com/steal'],
      ['DELETE', `/compute/v1/projects/${VALID_PROJECT}/zones/${VALID_ZONE}/instances/${VALID_VM}`],
      ['POST', `/compute/v1/projects/${VALID_PROJECT}/zones/${VALID_ZONE}/instances/${VALID_VM}/setMetadata`],
      ['GET', `/compute/v1/projects/${VALID_PROJECT}/zones/${VALID_ZONE}/instances`],
      ['GET', `/compute/v1/projects/${VALID_PROJECT}/zones/${VALID_ZONE}/instances/${VALID_VM}/serialPort?port=2`],
      ['GET', `/compute/v1/projects/${VALID_PROJECT}/zones/${VALID_ZONE}/instances/${VALID_VM}/serialPort?port=1&start=-1`],
      ['GET', `/compute/v1/projects/${VALID_PROJECT}/zones/${VALID_ZONE}/instances/${VALID_VM}/serialPort?port=1&extra=1`],
    ];
    for (const [method, p] of bad) {
      const r = validateComputeRoute(method, p);
      assert.equal(r.ok, false, `${method} ${p} must be rejected`);
    }
  });

  it('allows the 4 valid wizard endpoints and pins target origin', () => {
    const b = validateStorageRoute('POST', `/storage/v1/b?project=${VALID_PROJECT}`, {
      allowedProjectId: VALID_PROJECT,
    });
    assert.equal(b.ok, true);
    assert.equal(new URL(b.targetUrl).origin, STORAGE_ORIGIN);

    const cfg = validateStorageRoute(
      'POST',
      `/upload/storage/v1/b/${VALID_BUCKET}/o?uploadType=media&name=config/collector_config.json&ifGenerationMatch=0`
    );
    assert.equal(cfg.ok, true);
    assert.equal(new URL(cfg.targetUrl).origin, STORAGE_ORIGIN);

    const vm = validateComputeRoute(
      'POST',
      `/compute/v1/projects/${VALID_PROJECT}/zones/${VALID_ZONE}/instances`,
      { allowedProjectId: VALID_PROJECT }
    );
    assert.equal(vm.ok, true);
    assert.equal(new URL(vm.targetUrl).origin, COMPUTE_ORIGIN);

    const sp = validateComputeRoute(
      'GET',
      `/compute/v1/projects/${VALID_PROJECT}/zones/${VALID_ZONE}/instances/${VALID_VM}/serialPort?port=1&start=128`,
      { allowedProjectId: VALID_PROJECT }
    );
    assert.equal(sp.ok, true);
    assert.equal(new URL(sp.targetUrl).origin, COMPUTE_ORIGIN);
  });
});

describe('Zero-click token exfiltration & confused-deputy protections', () => {
  it('blocks zero-click SSRF token exfiltration PoC WITHOUT invoking token provider or outbound fetch', async () => {
    const csrfManager = createCsrfManager();
    let tokenCalls = 0;
    let fetchCalls = 0;
    const opts = {
      mode: 'local',
      port: 3000,
      csrfManager,
      getAccessToken: () => {
        tokenCalls++;
        return 'ya29.secret-token';
      },
      fetchImpl: async () => {
        fetchCalls++;
        throw new Error('fetch should never be called');
      },
    };

    // Unauthenticated cross-site <img> GET attack
    const req1 = makeMockReq('GET', '//attacker.example.com/steal', {
      host: 'localhost:3000',
      'sec-fetch-site': 'cross-site',
      'sec-fetch-mode': 'no-cors',
    });
    const res1 = makeMockRes();
    await handleGcpProxyRequest(req1, res1, 'storage', opts);
    assert.equal(res1.statusCode, 403);

    // Same-origin header + valid CSRF token still blocked by strict route allowlist
    const req2 = makeMockReq('POST', '//attacker.example.com/steal', {
      host: 'localhost:3000',
      origin: 'http://localhost:3000',
      'sec-fetch-site': 'same-origin',
      'sec-fetch-mode': 'cors',
      'x-setup-wizard-csrf': csrfManager.issueToken(),
    });
    const res2 = makeMockRes();
    await handleGcpProxyRequest(req2, res2, 'storage', opts);
    assert.equal(res2.statusCode, 403);

    // Missing Sec-Fetch-Site (legacy/curl)
    const req3 = makeMockReq('POST', `/storage/v1/b?project=${VALID_PROJECT}`, {
      host: 'localhost:3000',
      origin: 'http://localhost:3000',
      'x-setup-wizard-csrf': csrfManager.issueToken(),
    });
    const res3 = makeMockRes();
    await handleGcpProxyRequest(req3, res3, 'storage', opts);
    assert.equal(res3.statusCode, 403);

    // Missing CSRF token (cross-site no-cors POST upload attack)
    const req4 = makeMockReq(
      'POST',
      `/upload/storage/v1/b/${VALID_BUCKET}/o?uploadType=media&name=config/collector_config.json`,
      {
        host: 'localhost:3000',
        origin: 'http://localhost:3000',
        'sec-fetch-site': 'same-origin',
      },
      '{"pwned":true}'
    );
    const res4 = makeMockRes();
    await handleGcpProxyRequest(req4, res4, 'storage', opts);
    assert.equal(res4.statusCode, 403);

    assert.equal(tokenCalls, 0);
    assert.equal(fetchCalls, 0);
  });

  it('rejects confused-deputy GCE VM service accounts and ssh-keys metadata', async () => {
    const csrfManager = createCsrfManager();
    const token = csrfManager.issueToken();
    let fetchCalls = 0;
    const baseOpts = {
      mode: 'cloudrun',
      allowedProjectId: VALID_PROJECT,
      allowedVmServiceAccount: VALID_VM_SA,
      csrfManager,
      getAccessToken: () => 'ya29.fake',
      fetchImpl: async () => {
        fetchCalls++;
        return new Response('{}', { status: 200 });
      },
    };
    const headers = {
      host: 'wizard-abc.a.run.app',
      origin: 'http://127.0.0.1:8080',
      'sec-fetch-site': 'same-origin',
      'x-setup-wizard-csrf': token,
      'content-type': 'application/json',
    };
    const url = `/compute/v1/projects/${VALID_PROJECT}/zones/${VALID_ZONE}/instances`;

    // 1. Attempt to attach the wizard's own orchestrator SA
    const rWizard = makeMockRes();
    await handleGcpProxyRequest(
      makeMockReq('POST', url, headers, JSON.stringify(sampleVmPayload({
        serviceAccounts: [{ email: WIZARD_SA, scopes: ['https://www.googleapis.com/auth/cloud-platform'] }],
      }))),
      rWizard,
      'compute',
      baseOpts
    );
    assert.equal(rWizard.statusCode, 403);

    // 2. Attempt to attach legacy Compute Engine "default" SA
    const rDefault = makeMockRes();
    await handleGcpProxyRequest(
      makeMockReq('POST', url, headers, JSON.stringify(sampleVmPayload({
        serviceAccounts: [{ email: 'default', scopes: ['https://www.googleapis.com/auth/cloud-platform'] }],
      }))),
      rDefault,
      'compute',
      baseOpts
    );
    assert.equal(rDefault.statusCode, 403);

    // 3. Attempt to attach a different privileged project SA
    const rOther = makeMockRes();
    await handleGcpProxyRequest(
      makeMockReq('POST', url, headers, JSON.stringify(sampleVmPayload({
        serviceAccounts: [{
          email: `terraform-admin@${VALID_PROJECT}.iam.gserviceaccount.com`,
          scopes: ['https://www.googleapis.com/auth/cloud-platform'],
        }],
      }))),
      rOther,
      'compute',
      baseOpts
    );
    assert.equal(rOther.statusCode, 403);

    // 4. Attempt to inject ssh-keys metadata
    const rSsh = makeMockRes();
    await handleGcpProxyRequest(
      makeMockReq('POST', url, headers, JSON.stringify(sampleVmPayload({
        metadata: { items: [{ key: 'ssh-keys', value: 'root:ssh-rsa AAA...' }] },
      }))),
      rSsh,
      'compute',
      baseOpts
    );
    assert.equal(rSsh.statusCode, 403);

    // 5. Attempt cross-project VM creation
    const rCrossProj = makeMockRes();
    await handleGcpProxyRequest(
      makeMockReq(
        'POST',
        `/compute/v1/projects/other-victim-project/zones/${VALID_ZONE}/instances`,
        headers,
        JSON.stringify(sampleVmPayload())
      ),
      rCrossProj,
      'compute',
      baseOpts
    );
    assert.equal(rCrossProj.statusCode, 403);

    assert.equal(fetchCalls, 0);
  });

  it('strips unsafe upstream headers and enforces redirect: error', async () => {
    const csrfManager = createCsrfManager();
    let seenInit = null;
    const req = makeMockReq(
      'POST',
      `/storage/v1/b?project=${VALID_PROJECT}`,
      {
        host: 'localhost:3000',
        origin: 'http://localhost:3000',
        'sec-fetch-site': 'same-origin',
        'x-setup-wizard-csrf': csrfManager.issueToken(),
        'content-type': 'application/json',
      },
      JSON.stringify({ name: VALID_BUCKET, location: 'us-central1', extraField: 'drop-me' })
    );
    const res = makeMockRes();
    await handleGcpProxyRequest(req, res, 'storage', {
      mode: 'local',
      port: 3000,
      csrfManager,
      getAccessToken: () => 'ya29.ok',
      fetchImpl: async (url, init) => {
        seenInit = { url, init };
        return new Response(JSON.stringify({ id: VALID_BUCKET }), {
          status: 200,
          headers: {
            'content-type': 'application/json',
            'access-control-allow-origin': '*',
            'set-cookie': 'evil=1',
          },
        });
      },
    });
    assert.equal(res.statusCode, 200);
    assert.equal(seenInit.init.redirect, 'error');
    const forwardedBody = JSON.parse(seenInit.init.body);
    assert.equal(forwardedBody.extraField, undefined);
    assert.equal(forwardedBody.iamConfiguration.publicAccessPrevention, 'enforced');
    assert.equal(res.headers['access-control-allow-origin'], undefined);
    assert.equal(res.headers['set-cookie'], undefined);
    assert.equal(res.headers['cache-control'], 'no-store');
    assert.equal(res.headers['x-content-type-options'], 'nosniff');
  });

  it('sanitizes control characters and enforces CSRF + size limit on /api/log', async () => {
    const csrfManager = createCsrfManager();
    const logs = [];
    const req = makeMockReq(
      'POST',
      '/api/log',
      {
        host: 'localhost:3000',
        origin: 'http://localhost:3000',
        'sec-fetch-site': 'same-origin',
        'x-setup-wizard-csrf': csrfManager.issueToken(),
      },
      JSON.stringify({ log: 'line1\nFAKE [ERROR]\r\x1b[31mred' })
    );
    const res = makeMockRes();
    await handleLogRequest(req, res, {
      mode: 'local',
      port: 3000,
      csrfManager,
      logger: m => logs.push(m),
    });
    assert.equal(res.statusCode, 200);
    assert.equal(logs.length, 1);
    assert.equal(/[\r\n\x1b]/.test(logs[0]), false);

    // Oversized body > 4 KiB rejected with 413
    const bigReq = makeMockReq(
      'POST',
      '/api/log',
      {
        host: 'localhost:3000',
        origin: 'http://localhost:3000',
        'sec-fetch-site': 'same-origin',
        'x-setup-wizard-csrf': csrfManager.issueToken(),
      },
      'x'.repeat(5000)
    );
    const bigRes = makeMockRes();
    await handleLogRequest(bigReq, bigRes, { mode: 'local', port: 3000, csrfManager });
    assert.equal(bigRes.statusCode, 413);
    assert.equal(sanitizeLogLine('a\r\nb\t\x00c'), 'a  b  c');
  });

  it('enforces sliding-window rate limits', () => {
    const rl = createRateLimiter({ maxRequests: 2, windowMs: 10_000 });
    assert.equal(rl.allow('k', 1000), true);
    assert.equal(rl.allow('k', 2000), true);
    assert.equal(rl.allow('k', 3000), false);
    assert.equal(rl.allow('k', 12_000), true);
  });
});

describe('Cloud Run metadata token provider', () => {
  it('fetches, validates, and caches tokens in memory', async () => {
    let calls = 0;
    const provider = createMetadataTokenProvider(async (url, init) => {
      calls++;
      assert.equal(init.headers['Metadata-Flavor'], 'Google');
      assert.equal(init.redirect, 'error');
      assert.ok(String(url).startsWith('http://169.254.169.254/computeMetadata/v1/'));
      return new Response(
        JSON.stringify({ access_token: 'ya29.cached-token-123', expires_in: 3600 }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      );
    });
    const t1 = await provider(Date.now());
    const t2 = await provider(Date.now());
    assert.equal(t1, 'ya29.cached-token-123');
    assert.equal(t2, 'ya29.cached-token-123');
    assert.equal(calls, 1);
  });
});

describe('End-to-end server.mjs integration (127.0.0.1 ephemeral port)', () => {
  it('serves index.html with injected CSRF token, blocks attacks, and proxies valid flows', async () => {
    const tmpDist = fs.mkdtempSync(path.join(os.tmpdir(), 'wizard-dist-'));
    try {
      fs.writeFileSync(
        path.join(tmpDist, 'index.html'),
        '<!doctype html><html><head><title>Test</title></head><body>OK</body></html>'
      );
      fs.mkdirSync(path.join(tmpDist, 'assets'));
      fs.writeFileSync(path.join(tmpDist, 'assets', 'app.js'), 'console.log("ok");');

      const outboundCalls = [];
      const server = createWizardServer({
        distDir: tmpDist,
        allowedProjectId: VALID_PROJECT,
        allowedVmServiceAccount: VALID_VM_SA,
        getAccessToken: async () => 'ya29.server-token',
        fetchImpl: async (url, init) => {
          outboundCalls.push({ url: String(url), method: init.method });
          if (String(url).includes('/serialPort')) {
            return new Response(JSON.stringify({ contents: 'MILESTONE done', next: '100' }), {
              status: 200,
              headers: { 'content-type': 'application/json' },
            });
          }
          return new Response(JSON.stringify({ ok: true, id: VALID_BUCKET }), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        },
        logger: () => {},
      });

      await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
      const { port } = server.address();
      try {
        const runHost = 'sap-telemetry-collector-setup-wizard-abc-uc.a.run.app';

        // 1. Health check succeeds
        const health = await sendRawHttp(port, { path: '/healthz', headers: { Host: runHost } });
        assert.equal(health.status, 200);

        // 2. Host header DNS rebinding rejected on root page too
        const rebind = await sendRawHttp(port, { path: '/', headers: { Host: 'attacker.example.com' } });
        assert.equal(rebind.status, 403);

        // 3. Path traversal rejected
        const trav = await sendRawHttp(port, {
          path: '/%2e%2e/%2e%2e/etc/passwd',
          headers: { Host: runHost },
        });
        assert.equal(trav.status, 403);

        // 4. Fetch index.html, check CSP/security headers, extract CSRF token
        const page = await sendRawHttp(port, { path: '/', headers: { Host: runHost } });
        assert.equal(page.status, 200);
        assert.ok(page.headers['content-security-policy'].includes("frame-ancestors 'none'"));
        assert.equal(page.headers['x-frame-options'], 'DENY');
        assert.equal(page.headers['x-content-type-options'], 'nosniff');
        const m = /<meta name="wizard-csrf-token" content="([a-f0-9.]+)" \/>/.exec(page.body);
        assert.ok(m, 'CSRF meta tag must be present in index.html');
        const csrfToken = m[1];

        // 5. Unknown /api route returns 404 JSON (not index.html)
        const notFound = await sendRawHttp(port, { path: '/api/token', headers: { Host: runHost } });
        assert.equal(notFound.status, 404);

        // 6. SSRF PoC blocked
        const ssrf = await sendRawHttp(port, {
          method: 'GET',
          path: '/api/gcp/storage//attacker.example.com/steal',
          headers: { Host: runHost, 'Sec-Fetch-Site': 'cross-site' },
        });
        assert.equal(ssrf.status, 403);

        const authHeaders = {
          Host: runHost,
          Origin: 'http://127.0.0.1:8080',
          'Sec-Fetch-Site': 'same-origin',
          'Sec-Fetch-Mode': 'cors',
          'X-Setup-Wizard-CSRF': csrfToken,
          'Content-Type': 'application/json',
        };

        // 7. Legitimate bucket creation via gcloud run services proxy origin
        const bucketRes = await sendRawHttp(port, {
          method: 'POST',
          path: `/api/gcp/storage/storage/v1/b?project=${VALID_PROJECT}`,
          headers: authHeaders,
          body: JSON.stringify({ name: VALID_BUCKET, location: 'us-central1' }),
        });
        assert.equal(bucketRes.status, 200);

        // 8. Legitimate config upload & marker uploads
        const cfgRes = await sendRawHttp(port, {
          method: 'POST',
          path: `/api/gcp/storage/upload/storage/v1/b/${VALID_BUCKET}/o?uploadType=media&name=config/collector_config.json&ifGenerationMatch=0`,
          headers: authHeaders,
          body: JSON.stringify({ bindplaneHost: '0.0.0.0', bindplanePort: 4317, systems: [] }),
        });
        assert.equal(cfgRes.status, 200);

        const jcoRes = await sendRawHttp(port, {
          method: 'POST',
          path: `/api/gcp/storage/upload/storage/v1/b/${VALID_BUCKET}/o?uploadType=media&name=jco/&ifGenerationMatch=0`,
          headers: { ...authHeaders, 'Content-Type': 'text/plain' },
          body: '',
        });
        assert.equal(jcoRes.status, 200);

        // 9. Legitimate VM creation
        const vmRes = await sendRawHttp(port, {
          method: 'POST',
          path: `/api/gcp/compute/compute/v1/projects/${VALID_PROJECT}/zones/${VALID_ZONE}/instances`,
          headers: authHeaders,
          body: JSON.stringify(sampleVmPayload()),
        });
        assert.equal(vmRes.status, 200);

        // 10. Legitimate serial port read
        const spRes = await sendRawHttp(port, {
          method: 'GET',
          path: `/api/gcp/compute/compute/v1/projects/${VALID_PROJECT}/zones/${VALID_ZONE}/instances/${VALID_VM}/serialPort?port=1&start=0`,
          headers: {
            Host: runHost,
            'Sec-Fetch-Site': 'same-origin',
            'X-Setup-Wizard-CSRF': csrfToken,
          },
        });
        assert.equal(spRes.status, 200);
        assert.equal(JSON.parse(spRes.body).next, '100');

        // 11. Static JS asset served with immutable cache
        const jsAsset = await sendRawHttp(port, {
          path: '/assets/app.js',
          headers: { Host: runHost },
        });
        assert.equal(jsAsset.status, 200);
        assert.ok(jsAsset.headers['content-type'].includes('javascript'));
        assert.ok(jsAsset.headers['cache-control'].includes('immutable'));

        assert.equal(outboundCalls.length, 5);
        for (const call of outboundCalls) {
          assert.ok(
            call.url.startsWith(`${STORAGE_ORIGIN}/`) || call.url.startsWith(`${COMPUTE_ORIGIN}/`),
            `Unexpected outbound target: ${call.url}`
          );
        }
      } finally {
        server.close();
      }
    } finally {
      fs.rmSync(tmpDist, { recursive: true, force: true });
    }
  });

  it('logs sanitized server-side errors when token fetch or upstream GCP fetch fails', async () => {
    const csrfManager = createCsrfManager();
    const csrf = csrfManager.issueToken();
    const logged = [];
    const headers = {
      host: 'localhost:3000',
      origin: 'http://localhost:3000',
      'sec-fetch-site': 'same-origin',
      'x-setup-wizard-csrf': csrf,
    };

    const reqTokenFail = makeMockReq(
      'POST',
      `/storage/v1/b?project=${VALID_PROJECT}`,
      headers,
      JSON.stringify({ name: VALID_BUCKET, location: 'us-central1' })
    );
    const resTokenFail = makeMockRes();
    await handleGcpProxyRequest(reqTokenFail, resTokenFail, 'storage', {
      mode: 'local',
      port: 3000,
      csrfManager,
      logger: (line) => logged.push(line),
      getAccessToken: async () => {
        throw new Error('metadata timeout\r\nforged-line');
      },
    });
    assert.equal(resTokenFail.statusCode, 502);
    assert.equal(resTokenFail.json().error, 'Failed to acquire GCP access token.');

    const reqUpstreamFail = makeMockReq(
      'POST',
      `/storage/v1/b?project=${VALID_PROJECT}`,
      headers,
      JSON.stringify({ name: VALID_BUCKET, location: 'us-central1' })
    );
    const resUpstreamFail = makeMockRes();
    await handleGcpProxyRequest(reqUpstreamFail, resUpstreamFail, 'storage', {
      mode: 'local',
      port: 3000,
      csrfManager,
      logger: (line) => logged.push(line),
      getAccessToken: async () => 'ya29.test-token',
      fetchImpl: async () => {
        throw new Error('upstream reset\nforged');
      },
    });
    assert.equal(resUpstreamFail.statusCode, 502);
    assert.equal(resUpstreamFail.json().error, 'Upstream GCP API request failed.');
    assert.equal(logged.length, 2);
    assert.match(logged[0], /Access token acquisition failed: metadata timeout\s+forged-line/);
    assert.match(logged[1], /Upstream GCP API request failed \(create_bucket\): upstream reset\s+forged/);
    assert.equal(logged[0].includes('\n'), false);
    assert.equal(logged[1].includes('\n'), false);
  });
});

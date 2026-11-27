import assert from 'node:assert/strict';
import {afterEach, beforeEach, describe, it} from 'node:test';
import {INITIAL_APP_STATE} from '../data/defaults';
import {AppState} from '../types';
import {
  createGceInstance,
  createGcsBucketAndFolders,
  getGceSerialPortOutput,
  getWizardCsrfHeaders,
  getWizardCsrfToken,
  resolveGcpApiTarget,
  resolveVmServiceAccount,
} from './gcpApi';

interface RecordedFetchCall {
  readonly url: string;
  readonly init?: RequestInit;
}

function makeTestState(overrides?: Partial<AppState>): AppState {
  return {
    ...INITIAL_APP_STATE,
    gcs: {
      ...INITIAL_APP_STATE.gcs,
      projectId: 'demo-project-123',
      location: 'us-central1',
      bucketName: 'sap-telemetry-collector-config',
      ...(overrides?.gcs ?? {}),
    },
    gce: {
      ...INITIAL_APP_STATE.gce,
      projectId: 'demo-project-123',
      zone: 'us-central1-a',
      vmName: 'sap-telemetry-collector-vm',
      ...(overrides?.gce ?? {}),
    },
  };
}

function setCsrfMetaToken(token: string): void {
  const fakeDocument = {
    querySelector: (selector: string) =>
      selector === 'meta[name="wizard-csrf-token"]'
        ? {getAttribute: (name: string) => (name === 'content' ? token : null)}
        : null,
  };
  Object.defineProperty(globalThis, 'document', {
    value: fakeDocument,
    configurable: true,
    writable: true,
  });
}

function restoreGlobalDocument(hadDocument: boolean, originalDocument: Document): void {
  if (hadDocument) {
    Object.defineProperty(globalThis, 'document', {
      value: originalDocument,
      configurable: true,
      writable: true,
    });
  } else {
    Reflect.deleteProperty(globalThis, 'document');
  }
}

describe('gcpApi helpers', () => {
  const originalFetch = globalThis.fetch;
  const hadDocument = Object.prototype.hasOwnProperty.call(globalThis, 'document');
  const originalDocument = globalThis.document;

  beforeEach(() => {
    setCsrfMetaToken('test-csrf-token-abc');
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    restoreGlobalDocument(hadDocument, originalDocument);
  });

  it('reads the injected CSRF meta token and builds the custom header', () => {
    setCsrfMetaToken('  signed-token-123  ');

    const token = getWizardCsrfToken();
    const headers = getWizardCsrfHeaders();

    assert.equal(token, 'signed-token-123');
    assert.deepEqual(headers, {'X-Setup-Wizard-CSRF': 'signed-token-123'});
  });

  it('returns empty CSRF headers when document is unavailable', () => {
    Reflect.deleteProperty(globalThis, 'document');

    const token = getWizardCsrfToken();
    const headers = getWizardCsrfHeaders();

    assert.equal(token, '');
    assert.deepEqual(headers, {});
  });

  it('resolves the dedicated VM service account and blocks default or orchestrator SAs', () => {
    const fromEmpty = resolveVmServiceAccount('demo-proj', '');
    const fromDefault = resolveVmServiceAccount('demo-proj', 'default');
    const fromWizard = resolveVmServiceAccount(
      'demo-proj',
      'sap-collector-wizard-sa@demo-proj.iam.gserviceaccount.com',
    );
    const fromCustom = resolveVmServiceAccount(
      'demo-proj',
      '  custom-vm-sa@demo-proj.iam.gserviceaccount.com  ',
    );

    assert.equal(fromEmpty, 'sap-collector-vm-sa@demo-proj.iam.gserviceaccount.com');
    assert.equal(fromDefault, 'sap-collector-vm-sa@demo-proj.iam.gserviceaccount.com');
    assert.equal(fromWizard, 'sap-collector-vm-sa@demo-proj.iam.gserviceaccount.com');
    assert.equal(fromCustom, 'custom-vm-sa@demo-proj.iam.gserviceaccount.com');
  });

  it('routes GCP URLs through the BFF with CSRF headers and omits CSRF for direct bearer tokens', () => {
    const storageTarget = resolveGcpApiTarget('https://storage.googleapis.com/storage/v1/b?project=p');
    const computeTarget = resolveGcpApiTarget('https://compute.googleapis.com/compute/v1/projects/p/zones/z/instances');
    const directTarget = resolveGcpApiTarget(
      'https://storage.googleapis.com/storage/v1/b?project=p',
      'direct-oauth-token',
    );

    assert.equal(storageTarget.url, '/api/gcp/storage/storage/v1/b?project=p');
    assert.deepEqual(storageTarget.headers, {'X-Setup-Wizard-CSRF': 'test-csrf-token-abc'});
    assert.equal(computeTarget.url, '/api/gcp/compute/compute/v1/projects/p/zones/z/instances');
    assert.deepEqual(computeTarget.headers, {'X-Setup-Wizard-CSRF': 'test-csrf-token-abc'});
    assert.equal(directTarget.url, 'https://storage.googleapis.com/storage/v1/b?project=p');
    assert.deepEqual(directTarget.headers, {'Authorization': 'Bearer direct-oauth-token'});
  });

  it('rejects empty or whitespace projectId in createGcsBucketAndFolders without calling fetch', async () => {
    const calls: RecordedFetchCall[] = [];
    globalThis.fetch = async (input, init) => {
      calls.push({url: String(input), init});
      return new Response('{}', {status: 200});
    };

    const result = await createGcsBucketAndFolders('   ', 'my-bucket', 'us-central1', '{}');

    assert.equal(result.success, false);
    assert.equal(result.error, 'Project ID is required for GCS provisioning.');
    assert.equal(calls.length, 0);
  });

  it('provisions bucket with UBLA/PAP, handles 412 existing objects, and prints scoped IAM command', async () => {
    const calls: RecordedFetchCall[] = [];
    const responses = [
      new Response(JSON.stringify({id: 'sap-cfg-bucket'}), {status: 200}),
      new Response('', {status: 412}),
      new Response('', {status: 200}),
      new Response('', {status: 412}),
    ];
    let idx = 0;
    globalThis.fetch = async (input, init) => {
      calls.push({url: String(input), init});
      return responses[idx++];
    };

    const result = await createGcsBucketAndFolders(
      '  demo-project-123  ',
      'sap-cfg-bucket',
      'us-central1',
      '{"systems":[]}',
    );

    assert.equal(result.success, true);
    assert.equal(calls.length, 4);
    assert.equal(calls[0].url, '/api/gcp/storage/storage/v1/b?project=demo-project-123');
    const bucketBody = JSON.parse(String(calls[0].init?.body)) as {
      iamConfiguration: {
        uniformBucketLevelAccess: {enabled: boolean};
        publicAccessPrevention: string;
      };
    };
    assert.equal(bucketBody.iamConfiguration.uniformBucketLevelAccess.enabled, true);
    assert.equal(bucketBody.iamConfiguration.publicAccessPrevention, 'enforced');
    assert.match(calls[1].url, /name=config\/collector_config\.json&ifGenerationMatch=0$/);
    assert.match(calls[2].url, /name=jco\/&ifGenerationMatch=0$/);
    assert.match(calls[3].url, /name=state\/&ifGenerationMatch=0$/);
    assert.equal(
      result.logs.some(
        (line) =>
          line.includes('sap-collector-vm-sa@demo-project-123.iam.gserviceaccount.com') &&
          line.includes('roles/storage.objectUser'),
      ),
      true,
    );
  });

  it('extracts structured API error messages from failed JSON responses', async () => {
    globalThis.fetch = async () =>
      new Response(JSON.stringify({error: {message: 'Bucket name already taken'}}), {status: 403});

    const result = await createGcsBucketAndFolders(
      'demo-project-123',
      'sap-cfg-bucket',
      'us-central1',
      '{}',
    );

    assert.equal(result.success, false);
    assert.equal(result.error, 'Bucket name already taken');
  });

  it('falls back to HTTP status when a failed response is not valid JSON', async () => {
    globalThis.fetch = async () => new Response('not-json', {status: 502});

    const result = await createGcsBucketAndFolders(
      'demo-project-123',
      'sap-cfg-bucket',
      'us-central1',
      '{}',
    );

    assert.equal(result.success, false);
    assert.equal(result.error, 'HTTP 502');
  });

  it('rejects empty projectId in createGceInstance without calling fetch', async () => {
    const calls: RecordedFetchCall[] = [];
    globalThis.fetch = async (input, init) => {
      calls.push({url: String(input), init});
      return new Response('{}', {status: 200});
    };
    const state = makeTestState({
      gcs: {...INITIAL_APP_STATE.gcs, projectId: '  '},
      gce: {...INITIAL_APP_STATE.gce, projectId: ''},
    });

    const result = await createGceInstance(state);

    assert.equal(result.success, false);
    assert.equal(result.error, 'Project ID is required for GCE provisioning.');
    assert.equal(calls.length, 0);
  });

  it('creates GCE VM attached to sap-collector-vm-sa even if state contains default SA', async () => {
    const calls: RecordedFetchCall[] = [];
    globalThis.fetch = async (input, init) => {
      calls.push({url: String(input), init});
      return new Response(JSON.stringify({name: 'op-123'}), {status: 200});
    };
    const state = makeTestState({
      gce: {...INITIAL_APP_STATE.gce, projectId: 'demo-project-123', zone: 'us-central1-a', serviceAccount: 'default'},
    });

    const result = await createGceInstance(state);

    assert.equal(result.success, true);
    assert.equal(calls.length, 1);
    assert.equal(
      calls[0].url,
      '/api/gcp/compute/compute/v1/projects/demo-project-123/zones/us-central1-a/instances',
    );
    const instanceBody = JSON.parse(String(calls[0].init?.body)) as {
      serviceAccounts: Array<{email: string}>;
    };
    assert.equal(
      instanceBody.serviceAccounts[0].email,
      'sap-collector-vm-sa@demo-project-123.iam.gserviceaccount.com',
    );
  });

  it('returns empty serial output when projectId is blank and builds URLSearchParams when valid', async () => {
    const calls: RecordedFetchCall[] = [];
    globalThis.fetch = async (input, init) => {
      calls.push({url: String(input), init});
      return new Response(JSON.stringify({contents: 'MILESTONE ready', next: '42'}), {status: 200});
    };

    const skipped = await getGceSerialPortOutput('  ', '', '', 10);
    const fetched = await getGceSerialPortOutput('demo-project-123', '', '', 15.9);

    assert.deepEqual(skipped, {contents: '', nextOffset: 10});
    assert.deepEqual(fetched, {contents: 'MILESTONE ready', nextOffset: 42});
    assert.equal(calls.length, 1);
    assert.equal(
      calls[0].url,
      '/api/gcp/compute/compute/v1/projects/demo-project-123/zones/us-central1-a/instances/sap-telemetry-collector-vm/serialPort?port=1&start=15',
    );
  });
});

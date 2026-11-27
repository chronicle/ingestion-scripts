import assert from 'node:assert/strict';
import {describe, it} from 'node:test';
import {INITIAL_APP_STATE} from '../data/defaults';
import {AppState} from '../types';
import {generateGceCommand, generatePurgeScript} from './cliGenerator';
import {generateTfVars, generateVariablesTf} from './terraformGenerator';

function makeState(serviceAccount: string): AppState {
  return {
    ...INITIAL_APP_STATE,
    gcs: {
      ...INITIAL_APP_STATE.gcs,
      projectId: 'secops-demo-01',
      location: 'us-central1',
      bucketName: 'sap-telemetry-collector-config',
    },
    gce: {
      ...INITIAL_APP_STATE.gce,
      projectId: 'secops-demo-01',
      zone: 'us-central1-a',
      vmName: 'sap-telemetry-collector-vm',
      serviceAccount,
    },
  };
}

describe('cliGenerator and terraformGenerator VM service account resolution', () => {
  const disallowedCases = [
    {label: 'empty serviceAccount', value: ''},
    {label: 'whitespace-only serviceAccount', value: '   '},
    {label: 'legacy default serviceAccount', value: 'default'},
    {
      label: 'Cloud Run orchestrator serviceAccount',
      value: 'sap-collector-wizard-sa@secops-demo-01.iam.gserviceaccount.com',
    },
  ];

  for (const tc of disallowedCases) {
    it(`falls back to sap-collector-vm-sa for ${tc.label}`, () => {
      const state = makeState(tc.value);

      const gceCmd = generateGceCommand(state);
      const varsTf = generateVariablesTf(state);
      const tfVars = generateTfVars(state);

      assert.match(
        gceCmd,
        /--service-account=sap-collector-vm-sa@secops-demo-01\.iam\.gserviceaccount\.com/,
      );
      assert.match(
        varsTf,
        /default\s+= "sap-collector-vm-sa@secops-demo-01\.iam\.gserviceaccount\.com"/,
      );
      assert.match(
        tfVars,
        /service_account\s+= "sap-collector-vm-sa@secops-demo-01\.iam\.gserviceaccount\.com"/,
      );
    });
  }

  it('preserves an explicit custom VM service account in CLI and Terraform outputs', () => {
    const customSa = 'custom-collector-sa@secops-demo-01.iam.gserviceaccount.com';
    const state = makeState(customSa);

    const gceCmd = generateGceCommand(state);
    const varsTf = generateVariablesTf(state);
    const tfVars = generateTfVars(state);

    assert.match(
      gceCmd,
      /--service-account=custom-collector-sa@secops-demo-01\.iam\.gserviceaccount\.com/,
    );
    assert.match(
      varsTf,
      /default\s+= "custom-collector-sa@secops-demo-01\.iam\.gserviceaccount\.com"/,
    );
    assert.match(
      tfVars,
      /service_account\s+= "custom-collector-sa@secops-demo-01\.iam\.gserviceaccount\.com"/,
    );
  });

  it('generates a purge script that revokes current and legacy bindings for both service accounts', () => {
    const state = makeState('');

    const purgeScript = generatePurgeScript(state);

    assert.match(purgeScript, /sap-collector-wizard-sa@secops-demo-01\.iam\.gserviceaccount\.com/);
    assert.match(purgeScript, /sap-collector-vm-sa@secops-demo-01\.iam\.gserviceaccount\.com/);
    assert.match(purgeScript, /roles\/storage\.editor/);
    assert.match(purgeScript, /roles\/storage\.objectCreator/);
    assert.match(purgeScript, /roles\/secretmanager\.secretAccessor/);
    assert.match(purgeScript, /roles\/monitoring\.metricWriter/);
    assert.match(purgeScript, /roles\/iam\.serviceAccountUser/);
    assert.match(purgeScript, /projects\/secops-demo-01\/roles\/sapTelemetryWizardProvisioner/);
  });

  it('single-quotes wizard fields in generatePurgeScript to prevent shell expansion', () => {
    const state: AppState = {
      ...makeState(''),
      gcs: {
        ...INITIAL_APP_STATE.gcs,
        projectId: 'proj-$(id)',
        location: 'us-central1',
        bucketName: 'bucket `uname` name',
      },
      gce: {
        ...INITIAL_APP_STATE.gce,
        projectId: 'proj-$(id)',
        zone: 'us-central1-a',
        vmName: "vm'quote",
        serviceAccount: '',
      },
    };

    const purgeScript = generatePurgeScript(state);

    assert.equal(purgeScript.includes("PROJECT_ID='proj-$(id)'"), true);
    assert.equal(purgeScript.includes("BUCKET_NAME='bucket `uname` name'"), true);
    assert.equal(purgeScript.includes("VM_NAME='vm'\\''quote'"), true);
  });
});

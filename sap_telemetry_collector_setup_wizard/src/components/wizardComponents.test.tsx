import assert from 'node:assert/strict';
import {describe, it} from 'node:test';
import React from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {INITIAL_APP_STATE} from '../data/defaults';
import {AppState} from '../types';
import {ArchitectureDiagram} from './ArchitectureDiagram';
import {Step3GceConfig} from './Step3GceConfig';
import {Step6TerraformExecution} from './Step6TerraformExecution';

function makeWizardState(serviceAccount = '', bucketName = 'sap-telemetry-config'): AppState {
  return {
    ...INITIAL_APP_STATE,
    gcs: {
      ...INITIAL_APP_STATE.gcs,
      projectId: 'secops-demo-01',
      location: 'us-central1',
      bucketName,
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

describe('Wizard GCE and IAM UI components', () => {
  it('renders auto-managed sap-collector-vm-sa in Step3GceConfig by default and ignores legacy default SA', () => {
    const state = makeWizardState('default');

    const html = renderToStaticMarkup(
      React.createElement(Step3GceConfig, {
        gce: state.gce,
        onChange: () => {},
        fullState: state,
      }),
    );

    assert.match(html, /sap-collector-vm-sa@secops-demo-01\.iam\.gserviceaccount\.com/);
    assert.match(html, /Auto-Managed by Deploy Script/);
  });

  it('renders the custom override badge and input in Step3GceConfig when a custom SA is configured', () => {
    const customSa = 'custom-vm-sa@secops-demo-01.iam.gserviceaccount.com';
    const state = makeWizardState(customSa);

    const html = renderToStaticMarkup(
      React.createElement(Step3GceConfig, {
        gce: state.gce,
        onChange: () => {},
        fullState: state,
      }),
    );

    assert.match(html, /Custom Override/);
    assert.match(html, /custom-vm-sa@secops-demo-01\.iam\.gserviceaccount\.com/);
  });

  it('renders standard predefined roles and bucket-scoped VM IAM command in Step6TerraformExecution', () => {
    const state = makeWizardState('', 'sap-telemetry-config');

    const html = renderToStaticMarkup(
      React.createElement(Step6TerraformExecution, {state}),
    );

    assert.match(html, /roles\/compute\.instanceAdmin\.v1/);
    assert.match(html, /roles\/storage\.editor/);
    assert.match(html, /roles\/storage\.objectCreator/);
    assert.match(html, /roles\/iam\.serviceAccountUser/);
    assert.match(html, /roles\/storage\.objectUser/);
    assert.match(html, /gs:\/\/sap-telemetry-config/);
    assert.match(html, /sap-collector-vm-sa@secops-demo-01\.iam\.gserviceaccount\.com/);
  });

  it('renders sap-collector-vm-sa in ArchitectureDiagram when serviceAccount is unset or default', () => {
    const state = makeWizardState('default');

    const html = renderToStaticMarkup(
      React.createElement(ArchitectureDiagram, {state}),
    );

    assert.match(html, /sap-collector-vm-sa@secops-demo-01\.iam\.gserviceaccount\.com/);
  });

  it('filters out sap-collector-wizard-sa and whitespace in Step3GceConfig and ArchitectureDiagram', () => {
    const wizardSaState = makeWizardState(
      '  sap-collector-wizard-sa@secops-demo-01.iam.gserviceaccount.com  ',
    );

    const step3Html = renderToStaticMarkup(
      React.createElement(Step3GceConfig, {
        gce: wizardSaState.gce,
        onChange: () => {},
        fullState: wizardSaState,
      }),
    );
    const diagramHtml = renderToStaticMarkup(
      React.createElement(ArchitectureDiagram, {state: wizardSaState}),
    );

    assert.match(step3Html, /Auto-Managed by Deploy Script/);
    assert.equal(step3Html.includes('Custom Override'), false);
    assert.match(diagramHtml, /sap-collector-vm-sa@secops-demo-01\.iam\.gserviceaccount\.com/);
    assert.equal(diagramHtml.includes('sap-collector-wizard-sa@'), false);
  });
});

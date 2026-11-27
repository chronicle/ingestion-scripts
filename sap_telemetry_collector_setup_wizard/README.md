# SAP Telemetry Collector Setup Wizard

An interactive deployment wizard and configuration hub for setting up the
**SAP Telemetry Collector for Google Cloud SecOps**. It guides administrators
through configuring, provisioning, and deploying telemetry ingestion pipelines
from SAP NetWeaver systems into Google Cloud SecOps.

> [!IMPORTANT]
> **Disclaimer**: This is not an officially supported Google product. This
> project is open source software provided as-is without SLA or technical
> support from Google Cloud Support. The Cloud Run instance and related
> resources created in the customer GCP environment to host this wizard are
> owned and managed by the customer.

---

## Security Architecture

This wizard serves a React SPA backed by a hardened, zero-dependency Node.js
Backend-for-Frontend (BFF) (`server.mjs` and `gcp_bff_proxy.mjs`).

- **No open wildcard proxy**: Only the 4 specific Google Cloud REST API
  endpoints used by the wizard are permitted (bucket creation, uploading
  `config/collector_config.json` / `jco/` / `state/` markers, GCE instance
  creation, and reading serial port 1 logs). Outbound requests are pinned to
  `https://storage.googleapis.com` and `https://compute.googleapis.com` with
  redirects disabled (`redirect: 'error'`).
- **CSRF & cross-site request guards**: All `/api/*` requests fail-closed unless
  they pass `Host` validation, `Sec-Fetch-Site: same-origin`, `Origin`
  validation, and a per-instance cryptographic `X-Setup-Wizard-CSRF` token
  injected into `index.html`.
- **Dual service accounts (standard predefined IAM roles)**:
  - **Wizard orchestrator SA**
    (`sap-collector-wizard-sa@<PROJECT_ID>.iam.gserviceaccount.com`): Attached
    to Cloud Run with standard predefined provisioning roles only
    (`roles/compute.instanceAdmin.v1`, `roles/storage.editor`, and
    `roles/storage.objectCreator` — no `roles/storage.admin`, IAM policy admin,
    or Secret Manager admin).
  - **Collector VM runtime SA**
    (`sap-collector-vm-sa@<PROJECT_ID>.iam.gserviceaccount.com`): Dedicated
    identity attached to the provisioned GCE VM with
    `roles/secretmanager.secretAccessor` and `roles/monitoring.metricWriter`.
    `roles/iam.serviceAccountUser` is bound to `sap-collector-wizard-sa`
    **exclusively on this single service account** (never project-wide).
- **In-memory tokens only**: Access tokens are fetched from the GCE metadata
  server in memory with TTL-based refresh and are never written to disk.
- **Authorization boundary**: Only grant `roles/run.invoker` on the Cloud Run
  service to trusted administrators authorized to provision collector
  infrastructure in the target project.

---

## Automated Deployment to Google Cloud Run

To deploy the wizard as a web application on Google Cloud Run inside your
GCP project:

### Prerequisites

- [Google Cloud CLI (`gcloud`)](https://cloud.google.com/sdk/docs/install)
  installed and authenticated (`gcloud auth login`).
- A GCP project with permissions to create Cloud Run services, service
  accounts, and IAM policy bindings (no custom IAM role creation required).

### Deployment Steps

```bash
# 1. Clone the repository and navigate to the wizard directory
git clone https://github.com/chronicle/ingestion-scripts.git
cd ingestion-scripts/sap_telemetry_collector_setup_wizard

# 2. Make the deployment script executable and run
chmod +x deploy_wizard_cloud_run.sh
./deploy_wizard_cloud_run.sh
```

**What the deployment script does automatically:**
1. **Detects GCP Project**: Identifies the active project from `gcloud config`
   or prompts you to enter the target GCP Project ID.
2. **Enables APIs**: Activates required Google Cloud APIs (`run.googleapis.com`,
   `cloudbuild.googleapis.com`, `compute.googleapis.com`,
   `storage.googleapis.com`, `secretmanager.googleapis.com`,
   `iam.googleapis.com`).
3. **Creates Dedicated Service Accounts**: Provisions both the Cloud Run
   orchestrator SA (`sap-collector-wizard-sa@<PROJECT_ID>.iam.gserviceaccount.com`)
   and the collector VM runtime SA (`sap-collector-vm-sa@<PROJECT_ID>.iam.gserviceaccount.com`).
4. **Applies Standard IAM Bindings & Cleans Legacy Roles**: Binds
   `roles/compute.instanceAdmin.v1`, `roles/storage.editor`, and
   `roles/storage.objectCreator` to `sap-collector-wizard-sa`, scopes
   `roles/iam.serviceAccountUser` strictly to `sap-collector-vm-sa`, binds
   `roles/secretmanager.secretAccessor` and `roles/monitoring.metricWriter` to
   `sap-collector-vm-sa`, and revokes any legacy broad project-level admin
   roles from previous deployments.
5. **Builds & Deploys**: Builds the non-root Node.js container via Cloud Build
   and deploys `sap-telemetry-collector-setup-wizard` to Cloud Run with
   `--no-allow-unauthenticated`, `--max-instances=1`, environment pins
   (`ALLOWED_GCP_PROJECT_ID`, `ALLOWED_VM_SERVICE_ACCOUNT`), and a
   per-deployment HMAC secret (`WIZARD_CSRF_SECRET`) so CSRF tokens remain valid
   across Cloud Run scale-to-zero cold starts.
6. **Outputs Connection Details**: Displays the deployed service URL and proxy
   access instructions.

### Accessing the Deployed Wizard

The wizard is deployed with Cloud Run IAM authentication enforced
(`--no-allow-unauthenticated`) to protect the service from unauthorized
access.

To access the web interface securely from your local workstation, run Google
Cloud's built-in authenticated proxy:

```bash
# 1. Start the local authenticated proxy
gcloud run services proxy sap-telemetry-collector-setup-wizard \
  --region us-central1 --port 8080

# 2. Open the wizard in your web browser
http://127.0.0.1:8080
```

The proxy attaches your active `gcloud` identity credentials to requests,
allowing you to securely navigate the wizard in your browser without exposing
the service to unauthenticated public traffic.

### Granting Collector VM Bucket Access (Before Step 6 Install)

After the wizard creates your GCS configuration bucket in **Step 2** (and you
upload your SAP JCo files to `gs://<BUCKET_NAME>/jco/`), grant bucket-scoped
storage access to the dedicated **collector VM service account**
(`sap-collector-vm-sa`) before running VM installation in **Step 6**:

```bash
# Bucket-scoped access for reading config/JCo and writing collector state
gcloud storage buckets add-iam-policy-binding gs://<BUCKET_NAME> \
  --member="serviceAccount:sap-collector-vm-sa@<PROJECT_ID>.iam.gserviceaccount.com" \
  --role="roles/storage.objectUser"
```

> [!NOTE]
> `deploy_wizard_cloud_run.sh` already grants
> `roles/secretmanager.secretAccessor` and `roles/monitoring.metricWriter` to
> `sap-collector-vm-sa` at the project level. For stricter Secret Manager
> isolation, revoke the project-level binding and bind
> `roles/secretmanager.secretAccessor` directly on each SAP credential secret
> instead.

### Local Development & Unit Tests

When developing UI changes locally, Vite binds strictly to loopback
(`127.0.0.1:3000`) with no local GCP credential proxy (live provisioning runs
exclusively via the deployed Cloud Run BFF server):

```bash
npm ci
npm run dev
```

To run the BFF security unit tests:

```bash
npm test
```

### Upgrading Existing Deployments

If you previously deployed an earlier version of this wizard, re-run
`./deploy_wizard_cloud_run.sh` to automatically re-deploy the hardened image
and revoke legacy broad project-level IAM bindings (`roles/storage.admin`,
`roles/iam.serviceAccountAdmin`, `roles/iam.securityAdmin`,
`roles/iam.serviceAccountUser`, `roles/secretmanager.admin`, and
`roles/logging.logWriter`) from `sap-collector-wizard-sa`. To revoke them
manually without redeploying:

```bash
for ROLE in \
  roles/storage.admin \
  roles/iam.serviceAccountAdmin \
  roles/iam.securityAdmin \
  roles/iam.serviceAccountUser \
  roles/secretmanager.admin \
  roles/logging.logWriter; do
  gcloud projects remove-iam-policy-binding <PROJECT_ID> \
    --member="serviceAccount:sap-collector-wizard-sa@<PROJECT_ID>.iam.gserviceaccount.com" \
    --role="${ROLE}" --quiet || true
done
```

### Teardown and Cleanup

Because the wizard is a provisioning tool and not a long-lived service, delete
the Cloud Run service once SAP Telemetry Collector setup is complete:

```bash
chmod +x purge_wizard_artifacts.sh
./purge_wizard_artifacts.sh
```

> [!NOTE]
> `purge_wizard_artifacts.sh` removes the Cloud Run service, GCE VM, IAM
> bindings, service accounts, and GCS bucket (plus any legacy custom role if
> present). To delete **only** the temporary Cloud Run wizard service while
> keeping your running collector VM and bucket intact, run:
>
> ```bash
> gcloud run services delete sap-telemetry-collector-setup-wizard \
>   --region us-central1 --project <PROJECT_ID>
> ```

---

## License

This project is licensed under the
[Apache 2.0 License](https://www.apache.org/licenses/LICENSE-2.0).

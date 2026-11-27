#!/bin/bash
# ==============================================================================
# SAP Telemetry Collector Setup Wizard - Cloud Run Deployment Script
# Uses "gcloud run deploy --source ." for zero-config managed source build &
# deploys the wizard with least-privilege, dual-service-account IAM bindings.
# ==============================================================================
set -euo pipefail

GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

echo -e "${BLUE}==============================================================================${NC}"
echo -e "${BLUE}  SAP Telemetry Collector Setup Wizard - Cloud Run Automated Deployment  ${NC}"
echo -e "${BLUE}==============================================================================${NC}"

# 1. Detect Active GCP Project
PROJECT_ID=""
CURRENT_PROJECT=$(gcloud config get-value project 2>/dev/null || true)
if [ -n "$CURRENT_PROJECT" ] && [ "$CURRENT_PROJECT" != "(unset)" ]; then
  read -r -p "Use active GCP Project [${CURRENT_PROJECT}]? (Y/n): " USE_ACTIVE
  USE_ACTIVE=${USE_ACTIVE:-Y}
  if [[ "$USE_ACTIVE" =~ ^[Yy]$ ]]; then
    PROJECT_ID="$CURRENT_PROJECT"
  fi
fi

if [ -z "$PROJECT_ID" ]; then
  read -r -p "Enter Google Cloud Project ID: " PROJECT_ID
fi

if [ -z "$PROJECT_ID" ]; then
  echo -e "${RED}[ERROR] GCP Project ID is required. Exiting.${NC}"
  exit 1
fi

if [[ ! "$PROJECT_ID" =~ ^[a-z][a-z0-9-]{4,28}[a-z0-9]$ ]]; then
  echo -e "${RED}[ERROR] Invalid GCP Project ID format: '${PROJECT_ID}'. Exiting.${NC}"
  exit 1
fi

gcloud config set project "$PROJECT_ID" --quiet

REGION="${REGION:-us-central1}"
SERVICE_NAME="sap-telemetry-collector-setup-wizard"
WIZARD_SA_NAME="sap-collector-wizard-sa"
WIZARD_SA_EMAIL="${WIZARD_SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
VM_SA_NAME="sap-collector-vm-sa"
VM_SA_EMAIL="${VM_SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
LEGACY_CUSTOM_ROLE_ID="sapTelemetryWizardProvisioner"
LEGACY_CUSTOM_ROLE_NAME="projects/${PROJECT_ID}/roles/${LEGACY_CUSTOM_ROLE_ID}"

echo -e "\n${BLUE}[1/4] Enabling required Google Cloud APIs...${NC}"
gcloud services enable \
  run.googleapis.com \
  cloudbuild.googleapis.com \
  compute.googleapis.com \
  storage.googleapis.com \
  secretmanager.googleapis.com \
  iam.googleapis.com \
  --project="${PROJECT_ID}"
echo -e "${GREEN}[OK] Required Google Cloud APIs enabled successfully.${NC}"

echo -e "\n${BLUE}[2/4] Configuring separate Service Accounts (Wizard SA & Collector VM SA)...${NC}"
ensure_service_account() {
  local sa_name="$1"
  local sa_email="$2"
  local display_name="$3"
  if gcloud iam service-accounts describe "${sa_email}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    echo -e "${GREEN}[OK] Service account ${sa_email} already exists.${NC}"
  else
    echo -e "${YELLOW}Creating Service Account ${sa_email}...${NC}"
    gcloud iam service-accounts create "${sa_name}" \
      --display-name="${display_name}" \
      --project="${PROJECT_ID}"
    echo -e "${GREEN}[OK] Service account ${sa_email} created successfully.${NC}"
    echo -e "${YELLOW}Waiting 5s for service account propagation across GCP IAM...${NC}"
    sleep 5
  fi
}

ensure_service_account "${WIZARD_SA_NAME}" "${WIZARD_SA_EMAIL}" "SAP Telemetry Collector Wizard Service Account"
ensure_service_account "${VM_SA_NAME}" "${VM_SA_EMAIL}" "SAP Telemetry Collector VM Runtime Service Account"

echo -e "\n${BLUE}[3/4] Applying standard IAM role bindings & revoking any legacy admin roles...${NC}"
# Revoke broad legacy project-level bindings if upgrading an existing deployment.
LEGACY_ROLES=(
  "roles/storage.admin"
  "roles/iam.serviceAccountAdmin"
  "roles/iam.securityAdmin"
  "roles/iam.serviceAccountUser"
  "roles/secretmanager.admin"
  "roles/logging.logWriter"
  "${LEGACY_CUSTOM_ROLE_NAME}"
)
for LEGACY_ROLE in "${LEGACY_ROLES[@]}"; do
  if gcloud projects remove-iam-policy-binding "${PROJECT_ID}" \
    --member="serviceAccount:${WIZARD_SA_EMAIL}" \
    --role="${LEGACY_ROLE}" \
    --quiet >/dev/null 2>&1; then
    echo -e "${YELLOW}  -> [CLEANED] Revoked legacy role ${LEGACY_ROLE} from ${WIZARD_SA_EMAIL}${NC}"
  fi
done

if gcloud projects remove-iam-policy-binding "${PROJECT_ID}" \
  --member="serviceAccount:${VM_SA_EMAIL}" \
  --role="roles/logging.logWriter" \
  --quiet >/dev/null 2>&1; then
  echo -e "${YELLOW}  -> [CLEANED] Revoked legacy role roles/logging.logWriter from ${VM_SA_EMAIL}${NC}"
fi

LEGACY_ROLE_STATE=$(gcloud iam roles describe "${LEGACY_CUSTOM_ROLE_ID}" --project="${PROJECT_ID}" --format='value(deleted)' 2>/dev/null || echo "MISSING")
if [ "${LEGACY_ROLE_STATE}" != "MISSING" ] && [ "${LEGACY_ROLE_STATE}" != "True" ] && [ "${LEGACY_ROLE_STATE}" != "true" ]; then
  if gcloud iam roles delete "${LEGACY_CUSTOM_ROLE_ID}" --project="${PROJECT_ID}" --quiet >/dev/null 2>&1; then
    echo -e "${YELLOW}  -> [CLEANED] Deleted unused legacy custom role ${LEGACY_CUSTOM_ROLE_ID}${NC}"
  fi
fi

IAM_FAILED=0
bind_project_role() {
  local member_email="$1"
  local role="$2"
  local err_out=""
  echo -e "Binding project role: ${YELLOW}${role}${NC} -> ${member_email}"
  if err_out=$(gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
    --member="serviceAccount:${member_email}" \
    --role="${role}" \
    --quiet 2>&1 >/dev/null); then
    echo -e "${GREEN}  -> [OK] Bound ${role}${NC}"
  else
    sleep 3
    if err_out=$(gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
      --member="serviceAccount:${member_email}" \
      --role="${role}" \
      --quiet 2>&1 >/dev/null); then
      echo -e "${GREEN}  -> [OK] Bound ${role} (on retry)${NC}"
    else
      IAM_FAILED=1
      echo -e "${YELLOW}  -> [NOTE] Failed to bind ${role} on ${PROJECT_ID}: ${err_out}${NC}"
    fi
  fi
}

# Cloud Run wizard SA bindings (standard predefined compute & bucket/object creation roles).
bind_project_role "${WIZARD_SA_EMAIL}" "roles/compute.instanceAdmin.v1"
bind_project_role "${WIZARD_SA_EMAIL}" "roles/storage.editor"
bind_project_role "${WIZARD_SA_EMAIL}" "roles/storage.objectCreator"

# Scope iam.serviceAccountUser ONLY to the dedicated collector VM SA resource
# (never project-wide!) so the wizard cannot attach itself or other privileged SAs.
echo -e "Binding resource-scoped ${YELLOW}roles/iam.serviceAccountUser${NC} on ${VM_SA_EMAIL} -> ${WIZARD_SA_EMAIL}"
SA_BIND_ERR=""
if SA_BIND_ERR=$(gcloud iam service-accounts add-iam-policy-binding "${VM_SA_EMAIL}" \
  --project="${PROJECT_ID}" \
  --member="serviceAccount:${WIZARD_SA_EMAIL}" \
  --role="roles/iam.serviceAccountUser" \
  --quiet 2>&1 >/dev/null); then
  echo -e "${GREEN}  -> [OK] Bound scoped roles/iam.serviceAccountUser on ${VM_SA_EMAIL}${NC}"
else
  sleep 3
  if SA_BIND_ERR=$(gcloud iam service-accounts add-iam-policy-binding "${VM_SA_EMAIL}" \
    --project="${PROJECT_ID}" \
    --member="serviceAccount:${WIZARD_SA_EMAIL}" \
    --role="roles/iam.serviceAccountUser" \
    --quiet 2>&1 >/dev/null); then
    echo -e "${GREEN}  -> [OK] Bound scoped roles/iam.serviceAccountUser on ${VM_SA_EMAIL} (on retry)${NC}"
  else
    IAM_FAILED=1
    echo -e "${YELLOW}  -> [NOTE] Failed to bind roles/iam.serviceAccountUser on ${VM_SA_EMAIL}: ${SA_BIND_ERR}${NC}"
  fi
fi

# Dedicated collector VM SA standard runtime roles (Secret Manager read + heartbeat metrics).
bind_project_role "${VM_SA_EMAIL}" "roles/secretmanager.secretAccessor"
bind_project_role "${VM_SA_EMAIL}" "roles/monitoring.metricWriter"

if [ $IAM_FAILED -eq 1 ]; then
  echo -e "\n${YELLOW}==============================================================================${NC}"
  echo -e "${YELLOW}[NOTE] If any IAM steps were skipped, ask a GCP Project Admin to run:${NC}"
  echo -e "  gcloud projects add-iam-policy-binding ${PROJECT_ID} --member=\"serviceAccount:${WIZARD_SA_EMAIL}\" --role=\"roles/compute.instanceAdmin.v1\""
  echo -e "  gcloud projects add-iam-policy-binding ${PROJECT_ID} --member=\"serviceAccount:${WIZARD_SA_EMAIL}\" --role=\"roles/storage.editor\""
  echo -e "  gcloud projects add-iam-policy-binding ${PROJECT_ID} --member=\"serviceAccount:${WIZARD_SA_EMAIL}\" --role=\"roles/storage.objectCreator\""
  echo -e "  gcloud iam service-accounts add-iam-policy-binding ${VM_SA_EMAIL} --project=${PROJECT_ID} --member=\"serviceAccount:${WIZARD_SA_EMAIL}\" --role=\"roles/iam.serviceAccountUser\""
  echo -e "  gcloud projects add-iam-policy-binding ${PROJECT_ID} --member=\"serviceAccount:${VM_SA_EMAIL}\" --role=\"roles/secretmanager.secretAccessor\""
  echo -e "  gcloud projects add-iam-policy-binding ${PROJECT_ID} --member=\"serviceAccount:${VM_SA_EMAIL}\" --role=\"roles/monitoring.metricWriter\""
  echo -e "${YELLOW}==============================================================================${NC}\n"
else
  echo -e "${GREEN}[OK] All IAM bindings configured successfully.${NC}"
fi

echo -e "\n${BLUE}[4/4] Building & Deploying Setup Wizard Service to Cloud Run...${NC}"
# Stage files into a temporary directory to normalize timestamps (avoids
# Python zipfile errors with 1970 timestamps) and strip local untracked files.
STAGING_DIR=$(mktemp -d /tmp/wizard_deploy.XXXXXX)
ENV_VARS_DIR=$(mktemp -d /tmp/wizard_env.XXXXXX)
chmod 700 "${ENV_VARS_DIR}"
ENV_VARS_FILE="${ENV_VARS_DIR}/env.yaml"
trap 'rm -rf "${STAGING_DIR}" "${ENV_VARS_DIR}"' EXIT

cp -r . "${STAGING_DIR}"
rm -rf "${STAGING_DIR}/.git" "${STAGING_DIR}/node_modules" "${STAGING_DIR}/dist" \
  "${STAGING_DIR}/.env" "${STAGING_DIR}/.env."* 2>/dev/null || true
find "${STAGING_DIR}" -type f \
  \( -name '*.test.mjs' -o -name '*.test.ts' -o -name '*.test.tsx' \) \
  -delete 2>/dev/null || true

# Reuse existing WIZARD_CSRF_SECRET (so open browser tabs survive cold starts)
# and preserve any operator-customized ALLOWED_* overrides across redeploys.
EXISTING_ENV_JSON=$(gcloud run services describe "${SERVICE_NAME}" \
  --region="${REGION}" \
  --project="${PROJECT_ID}" \
  --format="json(spec.template.spec.containers[0].env)" 2>/dev/null || true)

get_existing_env_var() {
  local var_name="$1"
  if [[ -z "${EXISTING_ENV_JSON}" ]] || ! command -v python3 >/dev/null 2>&1; then
    return 0
  fi
  EXISTING_ENV_JSON="${EXISTING_ENV_JSON}" TARGET_VAR="${var_name}" python3 -c '
import json, os
data = json.loads(os.environ.get("EXISTING_ENV_JSON", "{}"))
target = os.environ.get("TARGET_VAR", "")
for c in data.get("spec", {}).get("template", {}).get("spec", {}).get("containers", []):
    for env in c.get("env", []):
        if env.get("name") == target:
            print(env.get("value", ""))
            raise SystemExit(0)
' 2>/dev/null || true
}

WIZARD_CSRF_SECRET=$(get_existing_env_var "WIZARD_CSRF_SECRET")
EXISTING_ALLOWED_VM_SA=$(get_existing_env_var "ALLOWED_VM_SERVICE_ACCOUNT")
EXISTING_ALLOWED_HOSTS=$(get_existing_env_var "ALLOWED_HOSTS")
EXISTING_ALLOWED_ORIGINS=$(get_existing_env_var "ALLOWED_ORIGINS")
EFFECTIVE_ALLOWED_VM_SA="${EXISTING_ALLOWED_VM_SA:-${VM_SA_EMAIL}}"

if [ -z "${WIZARD_CSRF_SECRET}" ] || [ "${#WIZARD_CSRF_SECRET}" -lt 32 ]; then
  if command -v openssl >/dev/null 2>&1; then
    WIZARD_CSRF_SECRET=$(openssl rand -hex 32)
  elif command -v python3 >/dev/null 2>&1; then
    WIZARD_CSRF_SECRET=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
  else
    WIZARD_CSRF_SECRET=$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')
  fi
fi

# Write env vars to a 0600 file OUTSIDE STAGING_DIR so the secret is never
# uploaded into the Cloud Build source archive or exposed in process listings.
(
  umask 077
  if command -v python3 >/dev/null 2>&1; then
    ENV_VARS_FILE="${ENV_VARS_FILE}" \
    VAL_PROJECT_ID="${PROJECT_ID}" \
    VAL_VM_SA="${EFFECTIVE_ALLOWED_VM_SA}" \
    VAL_CSRF="${WIZARD_CSRF_SECRET}" \
    VAL_HOSTS="${EXISTING_ALLOWED_HOSTS}" \
    VAL_ORIGINS="${EXISTING_ALLOWED_ORIGINS}" \
    python3 -c '
import json, os
entries = [
    ("ALLOWED_GCP_PROJECT_ID", os.environ["VAL_PROJECT_ID"]),
    ("ALLOWED_VM_SERVICE_ACCOUNT", os.environ["VAL_VM_SA"]),
    ("WIZARD_CSRF_SECRET", os.environ["VAL_CSRF"]),
]
if os.environ.get("VAL_HOSTS"):
    entries.append(("ALLOWED_HOSTS", os.environ["VAL_HOSTS"]))
if os.environ.get("VAL_ORIGINS"):
    entries.append(("ALLOWED_ORIGINS", os.environ["VAL_ORIGINS"]))
with open(os.environ["ENV_VARS_FILE"], "w", encoding="utf-8") as f:
    for k, v in entries:
        f.write(f"{k}: {json.dumps(v)}\n")
'
  else
    cat > "${ENV_VARS_FILE}" <<EOF
ALLOWED_GCP_PROJECT_ID: "${PROJECT_ID}"
ALLOWED_VM_SERVICE_ACCOUNT: "${EFFECTIVE_ALLOWED_VM_SA}"
WIZARD_CSRF_SECRET: "${WIZARD_CSRF_SECRET}"
EOF
  fi
)

# Deploy with --no-allow-unauthenticated and enforce project/VM-SA pinning.
gcloud run deploy "${SERVICE_NAME}" \
  --source "${STAGING_DIR}" \
  --region="${REGION}" \
  --service-account="${WIZARD_SA_EMAIL}" \
  --port=8080 \
  --max-instances=1 \
  --no-allow-unauthenticated \
  --env-vars-file="${ENV_VARS_FILE}" \
  --project="${PROJECT_ID}"

SERVICE_URL=$(gcloud run services describe "${SERVICE_NAME}" --region="${REGION}" --project="${PROJECT_ID}" --format='value(status.url)')

echo -e "\n${GREEN}==============================================================================${NC}"
echo -e "${GREEN}  SAP Telemetry Collector Setup Wizard Deployed Successfully to Cloud Run!  ${NC}"
echo -e "${GREEN}==============================================================================${NC}"
echo -e "  Cloud Run Service Name : ${SERVICE_NAME}"
echo -e "  GCP Region             : ${REGION}"
echo -e "  Wizard Orchestrator SA : ${WIZARD_SA_EMAIL} (standard compute/storage roles + scoped serviceAccountUser)"
echo -e "  Collector VM Runtime SA: ${VM_SA_EMAIL} (secretAccessor + metricWriter)"
echo -e "  Wizard Service URL     : ${SERVICE_URL}"
echo -e "  Security Policy        : IAM Authenticated (--no-allow-unauthenticated)"
echo -e "${GREEN}==============================================================================${NC}"
echo -e "\n${YELLOW}[SECURITY REMINDER]${NC}"
echo -e "  1. Only grant 'roles/run.invoker' on '${SERVICE_NAME}' to trusted administrators"
echo -e "     authorized to provision SAP collector infrastructure in '${PROJECT_ID}'."
echo -e "  2. Grant bucket-scoped storage access to '${VM_SA_EMAIL}' after creating your GCS bucket:"
echo -e "       gcloud storage buckets add-iam-policy-binding gs://<BUCKET_NAME> --member=\"serviceAccount:${VM_SA_EMAIL}\" --role=\"roles/storage.objectUser\""
echo -e "     (Optional: for stricter Secret Manager isolation, revoke project-level 'roles/secretmanager.secretAccessor'"
echo -e "      from '${VM_SA_EMAIL}' and bind it per-secret instead.)"
echo -e "  3. Delete this setup wizard service once collector provisioning is complete."
echo -e "\n${BLUE}[Access Instructions]${NC}"
echo -e "To access the web interface securely from your local workstation:"
echo -e "\n1. Run the local authenticated proxy:"
echo -e "   ${YELLOW}gcloud run services proxy ${SERVICE_NAME} --region ${REGION} --port 8080${NC}"
echo -e "\n2. Open the wizard in your web browser:"
echo -e "   ${GREEN}http://127.0.0.1:8080${NC}"
echo -e "${GREEN}==============================================================================${NC}"

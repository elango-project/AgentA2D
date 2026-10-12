# AgentA2D Cloud Run Deployment Plan

## 1. Google Cloud Setup & API Requirements
- Ensure `gcloud` CLI is installed and authenticated.
- **Select Project**: `gcloud config set project [YOUR_PROJECT_ID]`
- **Enable APIs**: 
  - `gcloud services enable run.googleapis.com`
  - `gcloud services enable artifactregistry.googleapis.com`
  - `gcloud services enable aiplatform.googleapis.com` (Vertex AI)

## 2. Artifact Registry Preparation
Create an Artifact Registry repository for the Docker image:
```bash
gcloud artifacts repositories create agenta2d-repo \
  --repository-format=docker \
  --location=us-central1 \
  --description="AgentA2D Container Registry"
```

## 3. Dedicated IAM Service Account
Never use the default compute service account or a personal developer account.
```bash
# Create runtime identity
gcloud iam service-accounts create agenta2d-runtime \
  --display-name="AgentA2D Cloud Run Runtime"

# Grant MINIMUM required permission (Vertex AI User) to call Gemini
gcloud projects add-iam-policy-binding [YOUR_PROJECT_ID] \
  --member="serviceAccount:agenta2d-runtime@[YOUR_PROJECT_ID].iam.gserviceaccount.com" \
  --role="roles/aiplatform.user"
```
*Note: Do NOT grant roles/editor or roles/owner.*

## 4. Build and Push Container
```bash
gcloud builds submit --tag us-central1-docker.pkg.dev/[YOUR_PROJECT_ID]/agenta2d-repo/agent-a2d:prod .
```
*(Alternatively, use `docker build` locally and `docker push` after running `gcloud auth configure-docker us-central1-docker.pkg.dev`)*

## 5. Cloud Run Deployment Command
Deploy the service with highly restrictive cost controls and concurrency constraints.
```bash
gcloud run deploy agenta2d-demo \
  --image us-central1-docker.pkg.dev/[YOUR_PROJECT_ID]/agenta2d-repo/agent-a2d:prod \
  --region us-central1 \
  --service-account agenta2d-runtime@[YOUR_PROJECT_ID].iam.gserviceaccount.com \
  --allow-unauthenticated \
  --min-instances 0 \
  --max-instances 5 \
  --concurrency 10 \
  --timeout 30s \
  --memory 512Mi \
  --set-env-vars AGENTA2D_ALLOWED_ORIGINS="https://your-frontend-domain.com" \
  --set-env-vars GOOGLE_CLOUD_PROJECT="[YOUR_PROJECT_ID]"
```
*Scaling rationale*: `max-instances=5` and `timeout=30s` rigidly bounds potential Gemini cost abuse while `min-instances=0` ensures $0 idle cost.

## 6. Logs & Rollback Procedures
- **Logs Inspection**: 
  `gcloud beta run services logs read agenta2d-demo --region us-central1 --limit 50`
- **Identifying Revisions**:
  `gcloud run revisions list --service agenta2d-demo --region us-central1`
- **Rollback / Traffic Splitting**:
  If a bad deployment occurs, revert traffic to the previous known-good revision:
  `gcloud run services update-traffic agenta2d-demo --region us-central1 --to-revisions=agenta2d-demo-[PREVIOUS_REVISION]=100`
- **Emergency Disable**:
  Remove public ingress immediately:
  `gcloud run services remove-iam-policy-binding agenta2d-demo --region us-central1 --member="allUsers" --role="roles/run.invoker"`

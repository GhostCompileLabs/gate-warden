# Deploy without Render

Gate Warden exposes two distinct demos:

- **Free public Space:** A browser-only static simulator with the same curated cases and a reference implementation of the deterministic screening and tool policy. No live model, API keys, real actions, or server-side audit storage.
- **Python backend:** Run FastAPI locally or on a Docker host. This is the implementation with a server-side security boundary, SQLite audit, atomic approval consumption, optional learned detector, and Claude/OpenAI adapters.

Hugging Face rejected Docker Space creation for this account with HTTP 402 because Docker/Gradio CPU Basic requires PRO on the account. The GitHub deployment workflow therefore publishes only the free static version. The Dockerfile and server implementation remain available.

## Deploy from GitHub

Add a Hugging Face write token to GitHub repository Settings > Secrets and variables > Actions as the repository secret HF_TOKEN. Grant only permissions needed to create/write the intended Space. Default target: CodeAntidote/gate-warden (override with repository variable HF_SPACE_ID if necessary).

Run Actions > Deploy Hugging Face Space > Run workflow. Changes to static-demo or the workflow on main also trigger deployment. The workflow validates the browser benchmark before uploading an allowlist of public static files. No environment files, databases, API keys, or provider credentials are uploaded.

Verify the Space displays the lab, test a clean resume, indirect injection, unauthorized record, simulated approval, and benchmark. Public holdout figures are measured by the Python evaluation harness and displayed in the static simulator. Never submit real personal data.

Run the actual backend separately with the instructions in the repository root README. Keep any paid model behind authenticated access.

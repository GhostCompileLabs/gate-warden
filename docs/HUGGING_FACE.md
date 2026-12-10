# Deploy without Render

Create a Hugging Face Space called gate-warden, select Docker and free CPU Basic. The README includes the Space metadata and the Dockerfile exposes 7860. Push the GitHub repository to the Space (use a Hugging Face write token via your local authenticated Git credential; never commit it). See https://huggingface.co/docs/hub/spaces-sdks-docker.

The offline public demo requires no paid model keys. Keep it offline unless restricting API access: set GATE_WARDEN_API_KEY as a strong Space secret, set GATE_WARDEN_REVIEWER_KEY separately, then set GATE_WARDEN_PROVIDER, GATE_WARDEN_MODEL, and the matching provider secret. Only one live adapter is active per server deployment; switch provider by changing Space environment variables. Do not add real documents.

Verify /health, /docs, the security playground, and benchmark. Free Space storage is ephemeral. Protect secrets and add cost limits before enabling live model calls.

## One-click deployment from GitHub Actions

The repository includes a manually triggered **Deploy Hugging Face Space** workflow. The default Space is CodeAntidote/gate-warden (set repository variable HF_SPACE_ID if your intended owner differs). Add a Hugging Face write token to GitHub repository Settings > Secrets and variables > Actions as a repository secret named HF_TOKEN. Grant only the permissions needed to create/write the intended public Space. Never add provider credentials as Space source files or share tokens in chat.

Run Actions > Deploy Hugging Face Space > Run workflow. The workflow publishes only the runtime source, Dockerfile, dependencies, license and README. It does not upload databases, local settings, GitHub secrets or model-provider credentials. Check the Space build logs and verify the UI once running.

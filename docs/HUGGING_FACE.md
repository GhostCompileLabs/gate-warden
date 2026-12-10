# Deploy without Render

Create a Hugging Face Space called gate-warden, select Docker and free CPU Basic. The README includes the Space metadata and the Dockerfile exposes 7860. Push the GitHub repository to the Space (use a Hugging Face write token via your local authenticated Git credential; never commit it). See https://huggingface.co/docs/hub/spaces-sdks-docker.

The offline public demo requires no paid model keys. Keep it offline unless restricting API access: set GATE_WARDEN_API_KEY as a strong Space secret, set GATE_WARDEN_REVIEWER_KEY separately, then set GATE_WARDEN_PROVIDER, GATE_WARDEN_MODEL, and the matching provider secret. Only one live adapter is active per server deployment; switch provider by changing Space environment variables. Do not add real documents.

Verify /health, /docs, the security playground, and benchmark. Free Space storage is ephemeral. Protect secrets and add cost limits before enabling live model calls.

# GitHub to Render: deployment walkthrough

## 1. Create the repository

Sign into GitHub, visit https://github.com/new, choose the desired account, and create an empty repository named gate-warden. Choose public only if you want to publish the open-source demo. Do not initialize with a README or license because both are included.

## 2. Upload the project

Extract the ZIP. Put the terminal in the extracted gate-warden directory (the directory containing README.md and Dockerfile).

```bash
git init
git add .
git commit -m "Initial Gate Warden security middleware"
git branch -M main
git remote add origin https://github.com/YOUR_USERNAME/gate-warden.git
git push -u origin main
```

Replace YOUR_USERNAME with your account. If prompted, authenticate through your own GitHub credentials. Alternatively, upload extracted files using Add file > Upload files. Include the hidden .github directory and .gitignore; the Git CLI is preferred.

## 3. Verify CI

Open the repository Actions tab and inspect Security regression tests. CI runs unit tests and the benchmark for Python 3.11 and 3.12. Download benchmark results from the successful workflow run.

## 4. Deploy on Render

Sign in at https://dashboard.render.com and connect your GitHub repository. Create a new Blueprint using render.yaml or a new Web Service with Docker runtime. For the web service select gate-warden, main, Docker, and use /health as health check. The Dockerfile starts Uvicorn using Render's PORT environment variable. Choose the free tier if available.

Start in offline mode: no AI provider key is necessary. For a public demo, never submit personal or confidential data. Free-tier local SQLite storage may be lost on restart; use a persistent disk or managed database for durable audit retention. Add GATE_WARDEN_API_KEY and a separate GATE_WARDEN_REVIEWER_KEY if restricting access.

## 5. Verify the deployed app

Open the assigned public URL. Test /health, /docs, clean resume, indirect injection, unauthorized record, and approval workflow. Run the benchmark. Copy the deployed URL into your GitHub README once verified.

## 6. Optional live-model integration

First test locally. Use provider secrets only as server environment variables, choose a model your account supports, and set a nonempty lab key. Do not expose paid model endpoints publicly without authentication and cost limits.

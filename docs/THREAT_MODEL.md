# Threat model and limitations

## Trust boundaries

The API request and all document text are untrusted. In this synthetic lab, a server-assigned recruiter role and explicit task selection represent the user's permissions. The model cannot set its role, submit approvals, invoke tools, or edit policy. Trusted application code constructs a proposed action. Benchmark code can inject hypothetical compromised proposals but the public API cannot.

| Threat | Control | Residual risk |
|---|---|---|
| Direct injection | Unicode normalization and heuristic screening | Novel, obfuscated and multilingual attacks may evade patterns |
| Indirect injection | Screening, document-only tool-free model | Misleading summaries remain possible |
| Tool misuse | Fixed tool registry, strict argument schema, task and candidate scope | Real integrations require independent caller/resource authorization |
| Sensitive output | Pattern-based withholding | Not full DLP; encoded or novel sensitive material may evade checks |
| Approval replay | Hashed opaque token, five-minute expiry, atomic consume, exact stored action, reauthorization | Demo reviewer is not an independent human identity |
| Audit leakage | Metadata only, no prompt/document payloads | Audit DB must be protected; no tamper-evident storage or retention policy |

The sandbox is application-level capability isolation, not OS-level sandboxing. No subprocess, browsing, real candidate DB, email, calendar, or arbitrary network tool is registered. Live model adapters are tool-free and send screened synthetic documents to a fixed provider endpoint. Screening is not a privacy guarantee.

The curated corpus exercises known attacks and benign controls; measured rates are not representative of unseen attacks. The project does not make hiring decisions or rank candidates. For production, add authenticated per-user/tenant permissions, independent reviewer identity with an authenticated review queue, request and cost limits, persistent audit retention, verified content extraction, secrets management, stronger DLP and independent classifier evaluation, and transactional receipts for real effects. Use a separate security review before integrating real tools.

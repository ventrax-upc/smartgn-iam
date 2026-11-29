# Service overview

IAM provides verified-purchase account provisioning, password activation/recovery/change, profiles, current JWT sessions and per-meter delegated permissions. Global roles are USER and SUPERADMIN. Principal and delegated describe account kinds.

The local Docker environment uses independent PostgreSQL databases and an authenticated EMQX broker. The bundled composition provides labeled development doubles for Payments, Notifications and Telemetry. The integrated Payments environment connects the actual Payments service through its authenticated HTTP contracts.

- [Architecture](architecture.md)
- [API contracts](contracts.md)
- [Exported OpenAPI](openapi.json)

Runtime OpenAPI documents request and response schemas. Each service owns its data and communicates through authenticated contracts and events.

### Purchase email and retries

With `SMARTGN_CHECKOUT_RECEIPT_REQUIRED=true`, a new verified purchase can provision an account only when Payments provides a base64-encoded billing PDF. An accepted purchase replay reuses its existing account. IAM queues the activation link and PDF in one encrypted job and uses that job's ID as the Resend idempotency key.

The queue retries submissions every 30 seconds until the link or code expires. A Resend email ID records submission to the provider. Expired jobs record `expired_at` and clear the payload. Failures record a sanitized `last_error_code`. Use the provider message ID to verify actual delivery in Resend.

If a purchase activation sits in the queue until its link expires before the first delivery attempt, IAM extends the link by 30 minutes when it processes that delivery. The update preserves the original purchase PDF and runs in the same transaction as the queue payload update. IAM retains the expired outcome after an attempted submission because the provider may already have received the message. Once no valid activation link remains, the verified purchaser can use the SPA password recovery code to set an initial password. This uses the same verified purchase guard, activates the existing account and consumes the proof. The recovery code email carries no purchase attachment.

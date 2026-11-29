package com.ventrax.iam.auth.infrastructure.notification;

import com.ventrax.iam.auth.application.port.out.*;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.client.RestClient;

import tools.jackson.databind.ObjectMapper;

import java.security.*;
import java.util.*;

import javax.crypto.*;
import javax.crypto.spec.*;

@Component
public class SecureDeliveryQueue implements PasswordResetNotifier {
    private static final org.slf4j.Logger log =
            org.slf4j.LoggerFactory.getLogger(SecureDeliveryQueue.class);
    private final JdbcTemplate db;
    private final ObjectMapper json;
    private final byte[] key;
    private final String url, token;
    private final boolean resend;
    private final String resendKey, from;
    private final RestClient http;
    private final ResetTokenCodec tokens;
    private final TransactionTemplate transactions;

    public SecureDeliveryQueue(
            JdbcTemplate db,
            ObjectMapper json,
            ResetTokenCodec tokens,
            PlatformTransactionManager transactionManager,
            @Value("${smartgn.delivery.key}") String key,
            @Value("${smartgn.delivery.url:}") String url,
            @Value("${smartgn.delivery.token:}") String token,
            @Value("${smartgn.delivery.mode:fixture}") String mode,
            @Value("${smartgn.delivery.resend-key:}") String resendKey,
            @Value("${smartgn.delivery.from:}") String from) {
        this.db = db;
        this.json = json;
        this.tokens = tokens;
        this.transactions = new TransactionTemplate(transactionManager);
        this.key = Base64.getDecoder().decode(key);
        if (this.key.length != 32)
            throw new IllegalArgumentException("Delivery encryption requires 32 bytes");
        this.url = url;
        this.token = token;
        this.resend = mode.equals("resend");
        this.resendKey = resendKey;
        this.from = from;
        if (resend && !isConfigured()) {
            log.warn("IAM Resend API key or sender is missing");
        }
        this.http =
                RestClient.builder()
                        .requestFactory(
                                new org.springframework.http.client.JdkClientHttpRequestFactory(
                                        java.net.http.HttpClient.newBuilder()
                                                .connectTimeout(java.time.Duration.ofSeconds(2))
                                                .build()) {
                                    {
                                        setReadTimeout(java.time.Duration.ofSeconds(2));
                                    }
                                })
                        .build();
    }

    public boolean isConfigured() {
        return resend ? !resendKey.isBlank() && !from.isBlank() : !url.isBlank() && !token.isBlank();
    }

    private String protect(String text, boolean encrypt) {
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            if (encrypt) {
                byte[] iv = new byte[12];
                new SecureRandom().nextBytes(iv);
                c.init(
                        Cipher.ENCRYPT_MODE,
                        new SecretKeySpec(key, "AES"),
                        new GCMParameterSpec(128, iv));
                byte[] data = c.doFinal(text.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                return Base64.getEncoder()
                        .encodeToString(
                                java.nio.ByteBuffer.allocate(iv.length + data.length)
                                        .put(iv)
                                        .put(data)
                                        .array());
            }
            byte[] data = Base64.getDecoder().decode(text);
            c.init(
                    Cipher.DECRYPT_MODE,
                    new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(128, Arrays.copyOf(data, 12)));
            return new String(
                    c.doFinal(Arrays.copyOfRange(data, 12, data.length)),
                    java.nio.charset.StandardCharsets.UTF_8);
        } catch (Exception ex) {
            throw new IllegalStateException("Secure delivery encryption failed");
        }
    }

    public void queue(Map<String, Object> request) {
        try {
            db.update(
                    "INSERT INTO"
                            + " iam.secure_deliveries(delivery_id,protected_payload,correlation_id)"
                            + " VALUES (?,?,?)",
                    UUID.randomUUID(),
                    protect(json.writeValueAsString(request), true),
                    org.slf4j.MDC.get("correlationId") == null
                            ? UUID.randomUUID()
                            : UUID.fromString(org.slf4j.MDC.get("correlationId")));
        } catch (tools.jackson.core.JacksonException ex) {
            throw new IllegalStateException("Invalid delivery request");
        }
    }

    public void send(PasswordResetNotification n) {
        queue(
                Map.of(
                        "purpose",
                        "RECOVERY",
                        "email",
                        n.email(),
                        "token",
                        n.token(),
                        "link",
                        n.link(),
                        "expiresAt",
                        n.expiresAt().toString()));
    }

    @Scheduled(fixedDelay = 1000)
    public void deliver() {
        if (!isConfigured()) return;
        UUID claim = UUID.randomUUID();
        var jobs =
                db.queryForList(
                        "UPDATE iam.secure_deliveries SET claim_id=?,lease_until=now()+interval '15"
                            + " seconds',attempts=attempts+1 WHERE delivery_id=(SELECT delivery_id"
                            + " FROM iam.secure_deliveries WHERE submitted_at IS NULL AND expired_at IS NULL AND"
                            + " available_at<=now() AND (lease_until IS NULL OR lease_until<now())"
                            + " ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING"
                            + " delivery_id,protected_payload,correlation_id,created_at,attempts",
                        claim);
        for (var job : jobs) {
            try {
                String payload = protect(job.get("protected_payload").toString(), false);
                var message = json.readTree(payload);
                var expiry = message.path("expiresAt").asText();
                var enqueuedAt = ((java.sql.Timestamp) job.get("created_at")).toInstant();
                var deadline = expiry.isEmpty()
                        ? enqueuedAt.plus(java.time.Duration.ofMinutes(30))
                        : java.time.Instant.parse(expiry);
                if (!deadline.isAfter(java.time.Instant.now())) {
                    // Refresh only before any attempt that might have reached the provider.
                    if (((Number) job.get("attempts")).intValue() == 1
                            && "ACTIVATION".equals(message.path("purpose").asText())
                            && !message.path("receiptPdf").asText().isBlank()) {
                        String renewed = renewUnsentPurchaseActivation(job, claim, payload);
                        if (renewed != null) {
                            payload = renewed;
                            message = json.readTree(payload);
                            deadline = java.time.Instant.parse(message.path("expiresAt").asText());
                        }
                    }
                }
                if (!deadline.isAfter(java.time.Instant.now())) {
                    db.update(
                            "UPDATE iam.secure_deliveries SET expired_at=now(),protected_payload='',"
                                    + " lease_until=NULL WHERE delivery_id=? AND claim_id=?",
                            job.get("delivery_id"), claim);
                    log.warn("IAM email submission expired (delivery {})", job.get("delivery_id"));
                    continue;
                }
                var request = http.post()
                        .uri(resend ? "https://api.resend.com/emails" : url)
                        .header("Authorization", "Bearer " + (resend ? resendKey : token))
                        .header("Idempotency-Key", job.get("delivery_id").toString())
                        .header("X-Correlation-ID", job.get("correlation_id").toString())
                        .contentType(org.springframework.http.MediaType.APPLICATION_JSON);
                Object requestBody = resend ? resendMessage(message) : payload;
                if (!resend && !message.path("receiptPdf").asText().isBlank()) {
                    var fixture = new HashMap<String, Object>(resendMessage(message));
                    for (String field : List.of("purpose", "email", "token", "link")) {
                        fixture.put(field, message.path(field).asText());
                    }
                    requestBody = fixture;
                }
                var response = request.body(requestBody).retrieve();
                String providerId = null;
                if (resend) {
                    var acknowledgment = response.body(tools.jackson.databind.JsonNode.class);
                    providerId = acknowledgment == null ? "" : acknowledgment.path("id").asText();
                    if (providerId.isBlank())
                        throw new IllegalStateException("Resend did not return an email ID");
                } else {
                    response.toBodilessEntity();
                }
                db.update(
                        "UPDATE iam.secure_deliveries SET"
                                + " submitted_at=now(),provider_message_id=?,protected_payload='',lease_until=NULL WHERE"
                                + " delivery_id=? AND claim_id=?",
                        providerId,
                        job.get("delivery_id"),
                        claim);
            } catch (Exception failure) {
                String reason = failure instanceof org.springframework.web.client.RestClientResponseException response
                        ? "HTTP_" + response.getStatusCode().value() : failure.getClass().getSimpleName();
                db.update(
                        "UPDATE iam.secure_deliveries SET available_at=now()+interval '30"
                                + " seconds',last_error_code=?,lease_until=NULL WHERE delivery_id=? AND claim_id=?",
                        reason,
                        job.get("delivery_id"),
                        claim);
                log.warn("IAM email submission failed (delivery {}, reason {})", job.get("delivery_id"), reason);
            }
        }
    }

    private String renewUnsentPurchaseActivation(Map<String, Object> job, UUID claim, String payload) {
        return transactions.execute(status -> {
            var message = (tools.jackson.databind.node.ObjectNode) json.readTree(payload);
            var expiry = db.queryForList(
                    """
                    UPDATE iam.one_time_tokens t SET expires_at=now()+interval '30 minutes'
                    WHERE token_hash=? AND purpose='ACTIVATION' AND used_at IS NULL
                      AND expires_at<=now()
                      AND EXISTS (SELECT 1 FROM iam.purchase_receipts p WHERE p.account_id=t.account_id)
                    RETURNING expires_at
                    """,
                    java.time.OffsetDateTime.class,
                    tokens.hash(message.path("token").asText()));
            if (expiry.isEmpty()) return null;
            message.put("expiresAt", expiry.getFirst().toInstant().toString());
            String renewed = json.writeValueAsString(message);
            int updated = db.update(
                    "UPDATE iam.secure_deliveries SET protected_payload=?"
                            + " WHERE delivery_id=? AND claim_id=? AND lease_until>now()",
                    protect(renewed, true), job.get("delivery_id"), claim);
            if (updated != 1) throw new IllegalStateException("Activation delivery lease expired");
            return renewed;
        });
    }

    private Map<String, ?> resendMessage(tools.jackson.databind.JsonNode message) {
        String purpose = message.path("purpose").asText();
        String receipt = message.path("receiptPdf").asText();
        if ("ACTIVATION".equals(purpose) && !receipt.isBlank()) {
            return Map.of(
                    "from", from,
                    "to", List.of(message.path("email").asText()),
                    "subject", "Pago confirmado y activación de tu cuenta SmartGN",
                    "text", "Tu pago de SmartGN se realizó correctamente. Adjuntamos tu comprobante.\n\n"
                            + "1. Abre " + message.path("link").asText() + "\n"
                            + "2. Crea y confirma tu contraseña.\n"
                            + "3. Inicia sesión y revisa tu solicitud de instalación.",
                    "attachments", List.of(Map.of("filename", "boleta-smartgn.pdf", "content", receipt)));
        }
        String text = switch (purpose) {
            case "RECOVERY_CODE" -> "Tu código de recuperación de SmartGN es " + message.path("code").asText()
                    + ". Vence en 10 minutos.";
            case "ACTIVATION" -> "Activa tu cuenta de SmartGN: " + message.path("link").asText();
            case "RECOVERY" -> "Restablece tu contraseña de SmartGN: " + message.path("link").asText();
            default -> throw new IllegalArgumentException("Unsupported IAM email purpose");
        };
        return Map.of("from", from, "to", List.of(message.path("email").asText()),
                "subject", "ACTIVATION".equals(purpose) ? "Activa tu cuenta de SmartGN" : "Recuperación de contraseña de SmartGN",
                "text", text);
    }
}

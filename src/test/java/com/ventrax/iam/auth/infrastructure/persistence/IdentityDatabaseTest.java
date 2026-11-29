package com.ventrax.iam.auth.infrastructure.persistence;

import static org.junit.jupiter.api.Assertions.*;

import com.ventrax.iam.IamServiceApplication;
import com.ventrax.iam.auth.application.port.in.IdentityOperations;
import com.ventrax.iam.auth.application.port.out.ResetTokenCodec;
import com.ventrax.iam.auth.infrastructure.notification.SecureDeliveryQueue;
import com.ventrax.iam.auth.infrastructure.security.JwtProvider;

import org.junit.jupiter.api.*;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;

@SpringBootTest(classes = IamServiceApplication.class)
@EnabledIfEnvironmentVariable(named = "SMARTGN_TEST_DATABASE_URL", matches = ".+")
class IdentityDatabaseTest {
    @Autowired IdentityOperations operations;
    @Autowired JdbcTemplate db;
    @Autowired JwtProvider jwt;
    @Autowired JdbcAccountRepository accounts;
    @Autowired ResetTokenCodec tokenCodec;
    @Autowired com.ventrax.iam.auth.application.port.out.OneTimeTokenRepository recoveryTokens;
    @Autowired tools.jackson.databind.ObjectMapper json;
    @Autowired org.springframework.transaction.PlatformTransactionManager transactions;

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry p) {
        p.add("spring.datasource.url", () -> System.getenv("SMARTGN_TEST_DATABASE_URL"));
        p.add("spring.datasource.username", () -> System.getenv("SMARTGN_TEST_DATABASE_USERNAME"));
        p.add("spring.datasource.password", () -> System.getenv("SMARTGN_TEST_DATABASE_PASSWORD"));
        p.add("smartgn.security.jwt.secret", () -> "isolated-database-test-jwt-key-0123456789");
        p.add("smartgn.internal.token", () -> "isolated-database-service-key-0123456789");
        p.add("smartgn.delivery.key", () -> "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    }

    IdentityOperations.Account pending() {
        UUID order = UUID.randomUUID();
        return operations.provision(
                new IdentityOperations.Purchase(
                        UUID.randomUUID(),
                        order,
                        "db-" + order + "@example.test",
                        "Database",
                        "Fixture",
                        true));
    }

    String activation(UUID account, boolean expired) {
        String plain = UUID.randomUUID().toString();
        String hash;
        try {
            hash =
                    java.util.HexFormat.of()
                            .formatHex(
                                    java.security.MessageDigest.getInstance("SHA-256")
                                            .digest(plain.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        db.update(
                "INSERT INTO iam.one_time_tokens(token_id,account_id,token_hash,purpose,expires_at)"
                        + " VALUES (?,?,?,'ACTIVATION',now()+(? * interval '1 minute'))",
                UUID.randomUUID(),
                account,
                hash,
                expired ? -1 : 10);
        return plain;
    }

    @Autowired com.ventrax.iam.auth.application.port.in.PasswordRecoveryUseCase recovery;

    @Test
    void expiredPurchaseActivationCanRecoverWithoutDuplicatingTheReceipt() throws Exception {
        var account = pending();
        var deliveries = new LinkedBlockingQueue<String>();
        var server = com.sun.net.httpserver.HttpServer.create(
                new java.net.InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/delivery", request -> {
            try (request) {
                deliveries.add(new String(request.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                request.sendResponseHeaders(204, -1);
            }
        });
        server.start();
        try {
            var queue = new SecureDeliveryQueue(db, json, tokenCodec, transactions,
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "http://127.0.0.1:" + server.getAddress().getPort() + "/delivery",
                    "fixture-token", "fixture", "", "");
            for (int priorAttempts : List.of(0, 1)) {
                String plain = activation(account.accountId(), true);
                var before = db.queryForList("SELECT delivery_id FROM iam.secure_deliveries", UUID.class);
                String pdf = Base64.getEncoder().encodeToString("%PDF-1.7".getBytes(StandardCharsets.UTF_8));
                queue.queue(Map.of("purpose", "ACTIVATION", "email", account.email(), "token", plain,
                        "link", "https://spa.example.test/activate-password?token=" + plain,
                        "expiresAt", java.time.Instant.EPOCH.toString(), "receiptPdf", pdf));
                var added = db.queryForList("SELECT delivery_id FROM iam.secure_deliveries", UUID.class)
                        .stream().filter(id -> !before.contains(id)).toList();
                assertEquals(1, added.size());
                UUID deliveryId = added.getFirst();
                db.update("""
                        UPDATE iam.secure_deliveries SET created_at=now()-interval '365 days', attempts=?
                        WHERE delivery_id=?
                        """, priorAttempts, deliveryId);
                queue.deliver();
                boolean current = Boolean.TRUE.equals(db.queryForObject(
                        "SELECT expires_at>now() FROM iam.one_time_tokens WHERE token_hash=?",
                        Boolean.class, tokenCodec.hash(plain)));
                var result = db.queryForMap(
                        "SELECT submitted_at, expired_at FROM iam.secure_deliveries WHERE delivery_id=?", deliveryId);
                if (priorAttempts == 0) {
                    assertTrue(current);
                    assertNotNull(result.get("submitted_at"));
                    String body = deliveries.poll();
                    assertNotNull(body);
                    assertEquals(pdf, json.readTree(body).path("attachments").get(0).path("content").asText());
                } else {
                    assertFalse(current);
                    assertNotNull(result.get("expired_at"));
                    assertNull(deliveries.poll());
                }
            }
            var codes = new com.ventrax.iam.auth.application.service.PasswordRecoveryCodes(
                    db, accounts, recoveryTokens, tokenCodec, queue,
                    java.time.Clock.systemUTC(), "isolated-database-service-key-0123456789");
            var transaction = new org.springframework.transaction.support.TransactionTemplate(transactions);
            var before = db.queryForList("SELECT delivery_id FROM iam.secure_deliveries", UUID.class);
            transaction.execute(status -> codes.send(account.email()));
            assertEquals(before, db.queryForList("SELECT delivery_id FROM iam.secure_deliveries", UUID.class));

            db.update("UPDATE iam.one_time_tokens SET expires_at=now()-interval '1 second'"
                    + " WHERE account_id=? AND purpose='ACTIVATION'", account.accountId());
            UUID challenge = transaction.execute(status -> codes.send(account.email()));
            var added = db.queryForList("SELECT delivery_id FROM iam.secure_deliveries", UUID.class)
                    .stream().filter(id -> !before.contains(id)).toList();
            assertEquals(1, added.size());
            db.update("UPDATE iam.secure_deliveries SET created_at=now()-interval '365 days'"
                    + " WHERE delivery_id=?", added.getFirst());
            queue.deliver();
            String body = deliveries.poll();
            assertNotNull(body);
            var recoveryEmail = json.readTree(body);
            assertEquals("RECOVERY_CODE", recoveryEmail.path("purpose").asText());
            assertFalse(recoveryEmail.has("attachments"));
            String proof = transaction.execute(status ->
                    codes.verify(challenge, recoveryEmail.path("code").asText()));
            assertNotNull(proof);
            recovery.resetPassword(proof, "RecoveredPassword123!");
            assertEquals("ACTIVE", operations.context(account.accountId()).status());
            assertThrows(com.ventrax.iam.auth.domain.exception.InvalidRecoveryTokenException.class,
                    () -> recovery.resetPassword(proof, "AnotherPassword123!"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void simultaneousRecoveryRequestsLeaveOnlyOneCurrentLink() throws Exception {
        var a = pending();
        operations.activate(activation(a.accountId(), false), "OldPassword123");
        try (var executor = Executors.newFixedThreadPool(2)) {
            CountDownLatch gate = new CountDownLatch(1);
            Callable<Void> request =
                    () -> {
                        gate.await();
                        recovery.requestRecovery(a.email());
                        return null;
                    };
            var first = executor.submit(request);
            var second = executor.submit(request);
            gate.countDown();
            first.get(15, TimeUnit.SECONDS);
            second.get(15, TimeUnit.SECONDS);
        }
        assertEquals(
                1,
                db.queryForObject(
                        "SELECT count(*) FROM iam.one_time_tokens WHERE account_id=? AND"
                                + " purpose='RECOVERY' AND used_at IS NULL",
                        Integer.class,
                        a.accountId()));
    }

    @Test
    void confirmedPurchaseIsIdempotentAndDoesNotStorePlaintextCredentials() {
        UUID event = UUID.randomUUID(), order = UUID.randomUUID();
        var p =
                new IdentityOperations.Purchase(
                        event, order, "order-" + order + "@example.test", "First", "Last", true);
        var first = operations.provision(p);
        assertEquals(first, operations.provision(p));
        assertEquals("PENDING_ACTIVATION", first.status());
        assertEquals(
                0,
                db.queryForObject(
                        "SELECT count(*) FROM iam.password_credentials WHERE account_id=?",
                        Integer.class,
                        first.accountId()));
        assertThrows(
                org.springframework.web.server.ResponseStatusException.class,
                () ->
                        operations.provision(
                                new IdentityOperations.Purchase(
                                        event,
                                        UUID.randomUUID(),
                                        p.email(),
                                        "First",
                                        "Last",
                                        true)));
        assertThrows(
                org.springframework.web.server.ResponseStatusException.class,
                () ->
                        operations.provision(
                                new IdentityOperations.Purchase(
                                        UUID.randomUUID(),
                                        UUID.randomUUID(),
                                        "unverified@example.test",
                                        "First",
                                        "Last",
                                        false)));
    }

    @Test
    void expiredActivationAndDisabledAccountNeverAuthorize() {
        var a = pending();
        assertThrows(
                org.springframework.web.server.ResponseStatusException.class,
                () -> operations.activate(activation(a.accountId(), true), "NewPassword123"));
        String token = activation(a.accountId(), false);
        operations.activate(token, "NewPassword123");
        String jwtToken = jwt.generateToken(accounts.findById(a.accountId()).orElseThrow());
        assertTrue(jwt.validate(jwtToken).isPresent());
        db.update(
                "UPDATE iam.user_accounts SET account_status='DISABLED' WHERE account_id=?",
                a.accountId());
        assertTrue(jwt.validate(jwtToken).isEmpty());
    }

    @Test
    void concurrentActivationConsumesTheTokenOnce() throws Exception {
        var a = pending();
        String token = activation(a.accountId(), false);
        try (var executor = Executors.newFixedThreadPool(2)) {
            CountDownLatch gate = new CountDownLatch(1);
            Callable<Boolean> activate =
                    () -> {
                        gate.await();
                        try {
                            operations.activate(token, "NewPassword123");
                            return true;
                        } catch (org.springframework.web.server.ResponseStatusException denied) {
                            return false;
                        }
                    };
            var first = executor.submit(activate);
            var second = executor.submit(activate);
            gate.countDown();
            assertNotEquals(first.get(15, TimeUnit.SECONDS), second.get(15, TimeUnit.SECONDS));
        }
        assertEquals(
                1,
                db.queryForObject(
                        "SELECT count(*) FROM iam.password_credentials WHERE account_id=?",
                        Integer.class,
                        a.accountId()));
    }

    @Test
    void changingPasswordInvalidatesSessionsAndRequiresTheCurrentPassword() {
        var a = pending();
        operations.activate(activation(a.accountId(), false), "OldPassword123");
        String token = jwt.generateToken(accounts.findById(a.accountId()).orElseThrow());
        assertThrows(
                org.springframework.web.server.ResponseStatusException.class,
                () -> operations.changePassword(a.accountId(), "incorrect", "NewPassword123"));
        assertTrue(jwt.validate(token).isPresent());
        operations.changePassword(a.accountId(), "OldPassword123", "NewPassword123");
        assertTrue(jwt.validate(token).isEmpty());
        assertEquals(1, operations.context(a.accountId()).sessionVersion());
    }

    @Test
    void subusersHaveNoDefaultGrantsAndCannotDelegate() {
        var a = pending();
        operations.activate(activation(a.accountId(), false), "OldPassword123");
        var sub =
                operations.createSubuser(
                        a.accountId(),
                        "sub-" + UUID.randomUUID() + "@example.test",
                        "Sub",
                        "Fixture");
        assertEquals("DELEGATED", sub.accountKind());
        assertEquals(a.accountId(), sub.principalAccountId());
        assertTrue(operations.meterGrants(a.accountId()).isEmpty());
        assertThrows(
                org.springframework.web.server.ResponseStatusException.class,
                () ->
                        operations.createSubuser(
                                sub.accountId(), "denied@example.test", "No", "Access"));
        assertEquals(
                0,
                db.queryForObject(
                        "SELECT count(*) FROM iam.meter_permission_grants g JOIN iam.delegations d"
                                + " USING(delegation_id) WHERE d.delegate_account_id=?",
                        Integer.class,
                        sub.accountId()));
    }
}

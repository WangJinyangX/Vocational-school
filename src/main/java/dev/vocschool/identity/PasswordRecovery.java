package dev.vocschool.identity;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.OffsetDateTime;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/** Administrator-assisted recovery. No unverified contact channel can authorize a reset. */
@Service
public class PasswordRecovery {
    public record Issued(String code, OffsetDateTime expiresAt) {
        @Override public String toString(){return "Issued[redacted]";}
    }
    private record Target(boolean active, String role, long version) {}
    private final JdbcClient db;
    private final Accounts accounts;
    private final PasswordEncoder passwords;
    private final SecureRandom random = new SecureRandom();

    public PasswordRecovery(JdbcClient db, Accounts accounts, PasswordEncoder passwords) {
        this.db = db; this.accounts = accounts; this.passwords = passwords;
    }

    private static ResponseStatusException invalid() {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid recovery request");
    }
    private static ResponseStatusException forbidden() {
        return new ResponseStatusException(HttpStatus.FORBIDDEN, "Recovery is not authorized");
    }
    private static boolean validPassword(String password) {
        return password != null && password.length() >= 12 &&
            password.getBytes(StandardCharsets.UTF_8).length <= 72;
    }
    private static String digest(String code) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("Required digest unavailable", e);
        }
    }
    private Target lockTarget(UUID id) {
        return db.sql("SELECT active,role,auth_version FROM account WHERE id=:id FOR UPDATE")
            .param("id",id).query((r,n)->new Target(r.getBoolean(1),r.getString(2),r.getLong(3)))
            .optional().orElseThrow(PasswordRecovery::invalid);
    }

    @Transactional
    public Issued issue(String actor, UUID target, String current, boolean identityVerified) {
        var admin=accounts.require(actor, Accounts.Role.ADMIN);
        // Reauthenticate the already-authorized administrator. Attestation is
        // mandatory, not an automated proof of the user's identity.
        if (!identityVerified || current==null || current.getBytes(StandardCharsets.UTF_8).length>72) throw forbidden();
        var verifier=db.sql("SELECT password_hash FROM account WHERE id=:id AND active AND role='ADMIN' FOR SHARE")
            .param("id",admin.id()).query(String.class).optional().orElseThrow(PasswordRecovery::forbidden);
        if (!passwords.matches(current,verifier)) throw forbidden();
        var a=lockTarget(target);
        if (!a.active() || a.role().equals("ADMIN")) throw forbidden();
        db.sql("UPDATE password_recovery SET revoked_at=clock_timestamp() WHERE account_id=:id AND used_at IS NULL AND revoked_at IS NULL")
            .param("id",target).update();
        byte[] bytes=new byte[32]; random.nextBytes(bytes);
        String code=Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        OffsetDateTime expiry=db.sql("""
            INSERT INTO password_recovery(id,account_id,issued_by,code_digest,auth_version,issued_at,expires_at)
            VALUES(:id,:target,:admin,:digest,:version,statement_timestamp(),statement_timestamp()+INTERVAL '15 minutes')
            RETURNING expires_at
            """).param("id",UUID.randomUUID()).param("target",target).param("admin",admin.id())
            .param("digest",digest(code)).param("version",a.version()).query(OffsetDateTime.class).single();
        return new Issued(code,expiry);
    }

    @Transactional
    public void complete(String code, String next) {
        if (code==null || !code.matches("[A-Za-z0-9_-]{43}") || !validPassword(next)) throw invalid();
        String hash=digest(code);
        UUID target=db.sql("SELECT account_id FROM password_recovery WHERE code_digest=:digest")
            .param("digest",hash).query(UUID.class).optional().orElseThrow(PasswordRecovery::invalid);
        // Both issuance and redemption serialize on the target account first.
        // The version also invalidates recovery after an ordinary password
        // change or account deactivation/reactivation.
        Target a=lockTarget(target);
        if (!a.active() || a.role().equals("ADMIN")) throw invalid();
        int consumed=db.sql("""
            UPDATE password_recovery SET used_at=clock_timestamp()
            WHERE account_id=:id AND code_digest=:digest AND auth_version=:version
              AND used_at IS NULL AND revoked_at IS NULL AND expires_at>clock_timestamp()
            """).param("id",target).param("digest",hash).param("version",a.version()).update();
        if(consumed!=1) throw invalid();
        int changed=db.sql("UPDATE account SET password_hash=:hash,auth_version=auth_version+1 WHERE id=:id AND auth_version=:version")
            .param("id",target).param("version",a.version()).param("hash",passwords.encode(next)).update();
        if(changed!=1) throw invalid();
        db.sql("UPDATE password_recovery SET revoked_at=clock_timestamp() WHERE account_id=:id AND used_at IS NULL AND revoked_at IS NULL")
            .param("id",target).update();
    }
}

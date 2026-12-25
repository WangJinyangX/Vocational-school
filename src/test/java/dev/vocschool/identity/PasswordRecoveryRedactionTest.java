package dev.vocschool.identity;

import java.time.OffsetDateTime;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class PasswordRecoveryRedactionTest {
    @Test void recoveryDtosDoNotExposeSyntheticSecretsInStringRepresentations() {
        var issue=new IdentityController.IssueRecovery("synthetic-current-secret",true);
        var complete=new IdentityController.CompleteRecovery("synthetic-code","synthetic-new-secret");
        var issued=new PasswordRecovery.Issued("synthetic-issued-code",OffsetDateTime.now());
        assertEquals("IssueRecovery[redacted]",issue.toString());
        assertEquals("CompleteRecovery[redacted]",complete.toString());
        assertEquals("Issued[redacted]",issued.toString());
        assertEquals("synthetic-current-secret",issue.current());
        assertEquals("synthetic-code",complete.code());
        assertEquals("synthetic-new-secret",complete.next());
        assertEquals("synthetic-issued-code",issued.code());
    }
}

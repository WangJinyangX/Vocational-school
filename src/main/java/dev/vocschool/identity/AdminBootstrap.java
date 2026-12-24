package dev.vocschool.identity;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.simple.JdbcClient;

@Configuration
class AdminBootstrap {
    @Bean ApplicationRunner provisionFirstAdmin(Accounts accounts,JdbcClient db,
        @Value("${BOOTSTRAP_ADMIN_USERNAME:}") String username,@Value("${BOOTSTRAP_ADMIN_PASSWORD:}") String password){
        return args->{
            if(username.isEmpty()&&password.isEmpty())return;
            if(username.isEmpty()||password.isEmpty())throw new IllegalArgumentException("Both bootstrap admin settings required");
            if(db.sql("SELECT EXISTS(SELECT 1 FROM account WHERE role='ADMIN')").query(Boolean.class).single())return;
            accounts.create(username,password,Accounts.Role.ADMIN);
        };
    }
}

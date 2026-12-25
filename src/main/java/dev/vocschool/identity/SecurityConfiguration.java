package dev.vocschool.identity;
import org.springframework.context.annotation.*;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.*;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.www.BasicAuthenticationFilter;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;
import jakarta.servlet.*;
import jakarta.servlet.http.*;
import java.io.IOException;
import java.util.UUID;

@Configuration
class SecurityConfiguration {
    static final class Identity implements UserDetails,org.springframework.security.core.CredentialsContainer {
        private final UUID id;
        private final String username,role;
        private final boolean enabled;
        private final long version;
        private String password;
        Identity(UUID id,String username,String password,String role,boolean enabled,long version){
            this.id=id;this.username=username;this.password=password;this.role=role;this.enabled=enabled;this.version=version;
        }
        UUID id(){return id;} String username(){return username;} String role(){return role;} long version(){return version;}
        public java.util.Collection<? extends org.springframework.security.core.GrantedAuthority> getAuthorities(){
            return java.util.List.of(new org.springframework.security.core.authority.SimpleGrantedAuthority("ROLE_"+role));
        }
        public String getPassword(){return password;}
        public String getUsername(){return username;}
        public boolean isEnabled(){return enabled;}
        public void eraseCredentials(){password=null;}
    }
    @Bean PasswordEncoder passwordEncoder(){return new BCryptPasswordEncoder(12);}
    @Bean UserDetailsService userDetails(JdbcClient db){
        return username->db.sql("SELECT a.id,a.username,a.password_hash,a.role,a.active,a.auth_version FROM account a JOIN account_login_identifier i ON i.account_id=a.id WHERE i.identifier=:u")
            .param("u",username).query((r,n)->new Identity(r.getObject("id",UUID.class),r.getString("username"),r.getString("password_hash"),
                r.getString("role"),r.getBoolean("active"),r.getLong("auth_version"))).optional()
            .orElseThrow(()->new UsernameNotFoundException("Invalid credentials"));
    }
    @Bean SecurityFilterChain filterChain(HttpSecurity http,Accounts accounts) throws Exception{
        http.authorizeHttpRequests(a->a.requestMatchers(org.springframework.http.HttpMethod.GET,"/api/csrf","/api/catalog","/api/catalog/**","/").permitAll()
            .requestMatchers(org.springframework.http.HttpMethod.POST,"/api/register","/api/session","/api/password-recovery/complete").permitAll()
            .requestMatchers("/api/**").authenticated().anyRequest().denyAll());
        http.csrf(c->c.csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse())
            .csrfTokenRequestHandler(new CsrfTokenRequestAttributeHandler()));
        http.formLogin(f->f.loginProcessingUrl("/api/session").successHandler((q,r,a)->r.setStatus(204))
            .failureHandler((q,r,e)->r.sendError(401)));
        http.logout(l->l.logoutUrl("/api/logout").logoutSuccessHandler((q,r,a)->r.setStatus(204)));
        http.exceptionHandling(e->e.authenticationEntryPoint((q,r,x)->r.sendError(401)));
        http.requestCache(c->c.disable());
        http.addFilterAfter(new OncePerRequestFilter(){
            protected void doFilterInternal(HttpServletRequest q,HttpServletResponse r,FilterChain chain)throws ServletException,IOException{
                var authentication=SecurityContextHolder.getContext().getAuthentication();
                if(authentication!=null && authentication.getPrincipal() instanceof Identity i){
                    try{
                        var account=accounts.find(i.username());
                        if(!account.id().equals(i.id()) || !account.active() || !account.role().name().equals(i.role()) ||
                          account.authVersion()!=i.version()) {
                            SecurityContextHolder.clearContext();
                            if(q.getSession(false)!=null) q.getSession(false).invalidate();
                            r.sendError(401);return;
                        }
                    }catch(org.springframework.web.server.ResponseStatusException e){
                        SecurityContextHolder.clearContext();
                        if(q.getSession(false)!=null) q.getSession(false).invalidate();
                        r.sendError(401);return;
                    }
                }
                chain.doFilter(q,r);
            }
        },BasicAuthenticationFilter.class);
        return http.build();
    }
}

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
    record Identity(UUID id,String username,String password,String role,boolean enabled,long version) implements UserDetails {
        public java.util.Collection<? extends org.springframework.security.core.GrantedAuthority> getAuthorities(){
            return java.util.List.of(new org.springframework.security.core.authority.SimpleGrantedAuthority("ROLE_"+role));
        }
        public String getPassword(){return password;}
        public String getUsername(){return username;}
        public boolean isEnabled(){return enabled;}
    }
    @Bean PasswordEncoder passwordEncoder(){return new BCryptPasswordEncoder(12);}
    @Bean UserDetailsService userDetails(JdbcClient db){
        return username->db.sql("SELECT id,username,password_hash,role,active,auth_version FROM account WHERE username=:u")
            .param("u",username).query((r,n)->new Identity(r.getObject("id",UUID.class),r.getString("username"),r.getString("password_hash"),
                r.getString("role"),r.getBoolean("active"),r.getLong("auth_version"))).optional()
            .orElseThrow(()->new UsernameNotFoundException("Invalid credentials"));
    }
    @Bean SecurityFilterChain filterChain(HttpSecurity http,Accounts accounts) throws Exception{
        http.authorizeHttpRequests(a->a.requestMatchers("/api/csrf","/api/register","/api/session","/api/catalog","/api/catalog/**","/").permitAll()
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

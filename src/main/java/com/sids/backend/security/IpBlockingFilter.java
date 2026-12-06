package com.sids.backend.security;

import com.sids.backend.service.PreventionService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@Component
public class IpBlockingFilter extends OncePerRequestFilter {

    private final PreventionService preventionService;

    public IpBlockingFilter(PreventionService preventionService) {
        this.preventionService = preventionService;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        String path = request.getRequestURI();
        // Only enforce IPS blocking on API routes, and always leave admin unblock & health reachable
        if (path.startsWith("/api/")
                && !path.startsWith("/api/detect/admin/unblock-ip")
                && !path.equals("/api/auth/health")) {
            String clientIp = resolveClientIp(request);
            if (clientIp != null && !isLoopback(clientIp) && preventionService.isIpBlocked(clientIp)) {
                response.setStatus(HttpServletResponse.SC_FORBIDDEN);
                response.setContentType("application/json");
                response.getWriter().write(String.format(
                        "{\"status\":\"BLOCKED_BY_SIDS_IPS\",\"ip\":\"%s\",\"message\":\"Request rejected by SIDS active IPS firewall blacklist.\"}",
                        clientIp.replace("\"", "")
                ));
                return;
            }
        }
        filterChain.doFilter(request, response);
    }

    private String resolveClientIp(HttpServletRequest request) {
        String xff = request.getHeader("X-Forwarded-For");
        if (xff != null && !xff.isBlank()) {
            return xff.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }

    private boolean isLoopback(String ip) {
        return "127.0.0.1".equals(ip) || "0:0:0:0:0:0:0:1".equals(ip) || "::1".equals(ip);
    }
}

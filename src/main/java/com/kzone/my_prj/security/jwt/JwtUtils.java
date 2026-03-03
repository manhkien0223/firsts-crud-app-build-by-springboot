package com.kzone.my_prj.security.jwt;

import com.kzone.my_prj.models.User;
import com.kzone.my_prj.security.services.UserDetailsImpl;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import io.jsonwebtoken.*;
import io.jsonwebtoken.io.Decoders;

import io.jsonwebtoken.security.Keys;
import io.jsonwebtoken.security.SignatureException;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;
import org.springframework.web.util.WebUtils;

import javax.crypto.SecretKey;
import java.util.Date;

@Component
public class JwtUtils {
    private static final Logger logger = LoggerFactory.getLogger(JwtUtils.class);

    @Value("${kzone.app.jwtSecret}")
    private String jwtSecret;

    @Value("${kzone.app.jwtExpirationMs}")
    private int jwtExpirationMs;

    @Value("${kzone.app.jwtCookieName}")
    private String jwtCookie;

    @Value("${kzone.app.jwtRefreshCookieName}")
    protected String jwtRefreshCookie;

//  Tạo JwtCookies(container chứa accesstoken) thường dùng sau khi login thành công
    public ResponseCookie generateJwtCookie(UserDetailsImpl userPrincipal){
        String jwt = generateTokenFromUsername(userPrincipal.getUsername());
        return generateCookie(jwtCookie, jwt, "/api");
    }
//  Tạo JwtCookies(container chứa accesstoken) thường dùng khi cần refresh Token, register
    public ResponseCookie generateJwtCookie(User user){
        String jwt = generateTokenFromUsername(user.getUsername());
        return generateCookie(jwtCookie, jwt, "/api");
    }

//  Tạo RefreshJwtCookie(container chứa refresh token)
    public ResponseCookie generateRefreshJwtCookie(String refreshToken){
        return generateCookie(jwtRefreshCookie, refreshToken, "/api/auth/refreshtoken");
    }

    // Hàm này dành cho AuthTokenFilter dùng để lấy Access Token
    public String getJwtfromCookies(HttpServletRequest request){
        return getCookiesByValueName(request, jwtCookie);
    }

    // Hàm này dành cho AuthController dùng khi người dùng muốn xin cấp lại Access Token mới
    public String getJwtRefreshFromCookies(HttpServletRequest request){
        return getCookiesByValueName(request, jwtRefreshCookie);
    }

//    Log out thì clean các thể loại cookie
    public ResponseCookie getCleanJwtCookie() {
        ResponseCookie cookie = ResponseCookie.from(jwtCookie, null).path("/api").build();
        return cookie;
    }

    public ResponseCookie getCleanJwtRefreshCookie() {
        ResponseCookie cookie = ResponseCookie.from(jwtRefreshCookie, null).path("/api/auth/refreshtoken").build();
        return cookie;
    }

    private SecretKey key() {
        return Keys.hmacShaKeyFor(Decoders.BASE64.decode(jwtSecret));
    }

    public String generateTokenFromUsername(String username) {
        return Jwts.builder().subject(username)
                .issuedAt(new Date())
                .expiration(new Date((new Date()).getTime() + jwtExpirationMs))
                .signWith(key(), Jwts.SIG.HS256)
                .compact();
    }

    public String getUserNameFromJwtToken(String token) {
        return Jwts.parser().verifyWith(key()).build().parseSignedClaims(token)
                .getPayload().getSubject();
    }

    public boolean validateJwtToken(String authToken) {
        try {
            Jwts.parser().verifyWith(key()).build().parseSignedClaims(authToken);
            return true;
        } catch (SignatureException e) {
            logger.error("Invalid JWT signature: {}", e.getMessage());
        } catch (MalformedJwtException e) {
            logger.error("Invalid JWT token: {}", e.getMessage());
        } catch (ExpiredJwtException e) {
            logger.error("JWT token is expired: {}", e.getMessage());
        } catch (UnsupportedJwtException e) {
            logger.error("JWT token is unsupported: {}", e.getMessage());
        } catch (IllegalArgumentException e) {
            logger.error("JWT claims string is empty: {}", e.getMessage());
        }
        return false;
    }

//    Hàm tạo ResponseCookie
    private ResponseCookie generateCookie(String name, String value, String path){
        return ResponseCookie.from(name, value)
                .path(path)
                .maxAge(24*60*60)
                .httpOnly(true)
                .build();
    }

    private String getCookiesByValueName(HttpServletRequest request, String name){
        Cookie cookie = WebUtils.getCookie(request, name);

        if (cookie != null){
            return  cookie.getValue();
        }else{
            return null;
        }
    }
}
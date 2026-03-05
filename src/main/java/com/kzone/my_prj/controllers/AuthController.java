package com.kzone.my_prj.controllers;

import com.kzone.my_prj.exception.TokenRefreshException;
import com.kzone.my_prj.models.ERole;
import com.kzone.my_prj.models.RefreshToken;
import com.kzone.my_prj.models.Role;
import com.kzone.my_prj.models.User;

import com.kzone.my_prj.payload.request.LoginRequest;
import com.kzone.my_prj.payload.request.SignupRequest;
import com.kzone.my_prj.payload.response.MessageResponse;

import com.kzone.my_prj.payload.response.UserInfoResponse;
import com.kzone.my_prj.repository.RoleRepository;
import com.kzone.my_prj.repository.UserRepository;

import com.kzone.my_prj.security.jwt.JwtUtils;
import com.kzone.my_prj.security.services.RefreshTokenService;
import com.kzone.my_prj.security.services.UserDetailsImpl;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.apache.logging.log4j.message.Message;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;


@RestController
@CrossOrigin(origins = "*", maxAge = 3600)
@RequestMapping("/api/auth")
public class AuthController {

    private String jwtCookie;

    @Autowired
    UserRepository userRepository;

    @Autowired
    PasswordEncoder passwordEncoder;

    @Autowired
    AuthenticationManager authenticationManager;

    @Autowired
    RoleRepository roleRepository;

    @Autowired
    JwtUtils jwtUtils;

    @Autowired
    RefreshTokenService refreshTokenService;

    //    api đăng nhập
    @PostMapping("/signin")
    public ResponseEntity<?> autheticateUser(@Valid @RequestBody LoginRequest loginRequest) {
//        xác thực mật khẩu, password
        Authentication authentication = authenticationManager
                .authenticate(new UsernamePasswordAuthenticationToken(loginRequest.getUsername(), loginRequest.getPassword()));

//        lưu thông tin đăng nhập phục vụ cho việc truy cập các module khác
        SecurityContextHolder.getContext().setAuthentication(authentication);

//        lấy thông tin user dựa trên dữ liệu đã authenticate
        UserDetailsImpl userDetails = (UserDetailsImpl) authentication.getPrincipal();

//        clear token cũ
        refreshTokenService.deleteByUserId(userDetails.getId());

//        Tạo refresh token
        RefreshToken refreshToken = refreshTokenService.createRefreshToken(userDetails.getId());

//        Tạo jwtRefreshCookie
        ResponseCookie jwtRefreshCookie = jwtUtils.generateRefreshJwtCookie(refreshToken.getToken());

//        Tạo jwtCookie
        ResponseCookie jwtCookie = jwtUtils.generateJwtCookie(userDetails);

        List<String> roles = userDetails.getAuthorities().stream()
                .map(item -> item.getAuthority())
                .collect(Collectors.toList());


        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, jwtCookie.toString())
                .header(HttpHeaders.SET_COOKIE, jwtRefreshCookie.toString())
                .body(new UserInfoResponse(
                        userDetails.getId(),
                        userDetails.getUsername(),
                        userDetails.getEmail(),
                        roles
                ));
    }

    //  api đăng ký
    @PostMapping("/signup")
    public ResponseEntity<?> registerUser(@Valid @RequestBody SignupRequest signupRequest) {
        if (userRepository.existsByUsername(signupRequest.getUsername())) {
            return ResponseEntity.badRequest().body(new MessageResponse("ERROR: User already existed."));
        }

        if (userRepository.existsByEmail(signupRequest.getEmail())) {
            return ResponseEntity.badRequest().body(new MessageResponse("ERROR: User already existed."));
        }

        User user = new User(signupRequest.getUsername(),
                signupRequest.getEmail(),
                passwordEncoder.encode(signupRequest.getPassword()));

        Set<String> strRoles = signupRequest.getRole();
        Set<Role> roles = new HashSet<>();

        if (strRoles == null) {
            Role userRole = roleRepository.findByName(ERole.ROLE_USER)
                    .orElseThrow(() -> new RuntimeException("ERORR: Role is not found."));
            roles.add(userRole);
        } else {
            strRoles.forEach(role -> {
                switch (role) {
                    case "admin":
                        Role adminRole = roleRepository.findByName(ERole.ROLE_ADMIN)
                                .orElseThrow(() -> new RuntimeException("ERROR: Role is not found."));
                        roles.add(adminRole);
                        break;
                    case "mod":
                        Role moderatorRole = roleRepository.findByName(ERole.ROLE_MODERATOR)
                                .orElseThrow(() -> new RuntimeException("ERROR: Role is not found."));
                        roles.add(moderatorRole);
                        break;
                    default:
                        Role userRole = roleRepository.findByName(ERole.ROLE_USER)
                                .orElseThrow(() -> new RuntimeException("Error: Role is not found."));
                        roles.add(userRole);
                }
            });
        }

        user.setRoles(roles);
        userRepository.save(user);
        return ResponseEntity.ok(new MessageResponse("Register successful."));
    }

    @PostMapping("/signout")
    public ResponseEntity<?> logOutUser() {

        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();

        if (authentication != null && authentication.getPrincipal() instanceof UserDetailsImpl) {
            UserDetailsImpl userDetails = (UserDetailsImpl) authentication.getPrincipal();
//        xoá rfToken trong db
            refreshTokenService.deleteByUserId(userDetails.getId());
        }
//        dọn đống cookies
        ResponseCookie nullJwtCookie = jwtUtils.getCleanJwtCookie();
        ResponseCookie nullJwtRefreshCookie = jwtUtils.getCleanJwtRefreshCookie();

        return ResponseEntity.ok().header(HttpHeaders.SET_COOKIE, nullJwtCookie.toString())
                .header(HttpHeaders.SET_COOKIE, nullJwtRefreshCookie.toString())
                .body(new MessageResponse("You have been signed out."));
    }

    @PostMapping("/refreshtoken")
    public ResponseEntity<?> refreshtoken(HttpServletRequest request) {
        // 1. Moi cái Refresh Token từ trong Cookie (mà Frontend gửi lên) ra
        String refreshToken = jwtUtils.getJwtRefreshFromCookies(request);

        if (refreshToken != null && !refreshToken.isEmpty()) {

            // 2. Chui xuống DB tìm xem thẻ này có tồn tại không
            return refreshTokenService.findByToken(refreshToken)
                    .map(token -> {
                        // 3. Nếu thẻ tồn tại, nhờ service soi xem thẻ đã hết hạn chưa
                        // Nếu hết hạn, hàm này sẽ tự động ném ra TokenRefreshException (và bị ControllerAdvisor tóm gọn)
                        refreshTokenService.verifyExpiration(token);

                        // 4. Thẻ hợp lệ! Lấy thông tin người chủ của cái thẻ này
                        User user = token.getUser();

                        // 5. Nhờ jwtUtils nặn ra một cái Access Cookie mới tinh cho User này
                        ResponseCookie jwtCookie = jwtUtils.generateJwtCookie(user);

                        // 6. Gửi trả cái bánh quy mới về cho trình duyệt/Postman
                        return ResponseEntity.ok()
                                .header(HttpHeaders.SET_COOKIE, jwtCookie.toString())
                                .body(new MessageResponse("Token is refreshed successfully!"));
                    })
                    // Nếu tìm DB mà không thấy thẻ này (ai đó làm giả thẻ)
                    .orElseThrow(() -> new TokenRefreshException(refreshToken, "Refresh token is not in database!"));
        }

        // Báo lỗi nếu thằng gọi API này không thèm gửi Cookie Refresh Token lên
        return ResponseEntity.badRequest().body(new MessageResponse("Refresh Token is empty!"));
    }
}

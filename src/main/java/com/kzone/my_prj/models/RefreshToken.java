package com.kzone.my_prj.models;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.Instant;
import java.util.Date;

@Entity
@Table(name = "refreshtoken")
@Setter
@Getter
@NoArgsConstructor
public class RefreshToken {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @OneToOne
    @JoinColumn(name = "user_id",referencedColumnName = "id")
    private User user;

    @Column(nullable = false, unique = true)
    private String token;

    @Column(nullable = false, columnDefinition = "DATETIME")
    private Instant expiryDate;

    public RefreshToken(User user,String token, Instant expiryDate){
        this.token = token;
        this.user = user;
        this.expiryDate = expiryDate;
    }
}

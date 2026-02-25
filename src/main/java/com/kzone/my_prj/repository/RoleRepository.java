package com.kzone.my_prj.repository;

import com.kzone.my_prj.models.ERole;
import com.kzone.my_prj.models.Role;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface RoleRepository extends JpaRepository<Role, Long> {
    Optional<Role> findByName(ERole name);
}
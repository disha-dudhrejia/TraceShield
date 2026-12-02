package com.traceshield.service;

import com.traceshield.model.AdminActivityLog;
import com.traceshield.repository.AdminActivityLogRepository;

import org.springframework.stereotype.Service;

@Service
public class AdminActivityLogService {

    private final AdminActivityLogRepository repository;

    public AdminActivityLogService(
            AdminActivityLogRepository repository) {
        this.repository = repository;
    }

    public void logActivity(
            String adminUsername,
            String activity,
            String targetUsername,
            String status) {

        AdminActivityLog log = new AdminActivityLog();

        log.setAdminUsername(adminUsername);
        log.setActivity(activity);
        log.setTargetUsername(targetUsername);
        log.setStatus(status);

        repository.save(log);
    }
}
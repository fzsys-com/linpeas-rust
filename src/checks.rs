
//! Privilege escalation checks for Linux.

use serde::Serialize;
use std::process::Command;

#[derive(Debug, Clone, Serialize)]
pub struct CheckResult {
    pub category: String,
    pub name: String,
    pub found: bool,
    pub detail: String,
    pub severity: String,
    pub exploit: Option<String>,
}

pub fn run_all_checks(output_dir: &str, verbose: bool, no_network: bool) -> Vec<CheckResult> {
    let mut results = Vec::new();
    
    // 1. SUID binaries
    results.extend(check_suid(verbose));
    
    // 2. SUDO access
    results.extend(check_sudo(verbose));
    
    // 3. Capabilities
    results.extend(check_capabilities(verbose));
    
    // 4. Writable files
    results.extend(check_writable_files(verbose));
    
    // 5. Cron jobs
    results.extend(check_cron(verbose));
    
    // 6. PATH hijacking
    results.extend(check_path_hijack(verbose));
    
    // 7. PAM modules
    results.extend(check_pam(verbose));
    
    // 8. Kernel exploits
    results.extend(check_kernel(verbose));
    
    // 9. Docker / container
    results.extend(check_docker(verbose));
    
    // 10. Network services
    if !no_network {
        results.extend(check_network(verbose));
    }
    
    // 11. Shadow/passwd
    results.extend(check_shadow_passwd(verbose));
    
    // 12. Environment
    results.extend(check_environment(verbose));
    
    results
}

fn run_cmd(cmd: &str, args: &[&str]) -> (bool, String) {
    match Command::new(cmd).args(args).output() {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            (output.status.success(), format!("{} {}", stdout, stderr).trim().to_string())
        }
        Err(_) => (false, "Command failed".to_string()),
    }
}

fn check_suid(verbose: bool) -> Vec<CheckResult> {
    let mut results = Vec::new();
    let (ok, output) = run_cmd("find", &["/", "-perm", "-4000", "-type", "f", "2>/dev/null"]);
    if ok && !output.is_empty() {
        for line in output.lines().take(20) {
            let binary = line.trim().to_string();
            let interesting = binary.contains("sudo") || binary.contains("pkexec") || 
                             binary.contains("newgrp") || binary.contains("chsh") ||
                             binary.contains("wall") || binary.contains("mount") ||
                             binary.contains("crontab") || binary.contains("mail");
            if interesting || verbose {
                results.push(CheckResult {
                    category: "SUID".into(),
                    name: format!("SUID binary: {}", binary),
                    found: true,
                    detail: binary.clone(),
                    severity: if interesting { "High" } else { "Low" }.to_string(),
                    exploit: if interesting {
                        Some("GTFOBins".to_string())
                    } else {
                        None
                    },
                });
            }
        }
    }
    results
}

fn check_sudo(verbose: bool) -> Vec<CheckResult> {
    let mut results = Vec::new();
    let (ok, output) = run_cmd("sudo", &["-l", "2>/dev/null"]);
    if ok && !output.is_empty() {
        for line in output.lines() {
            if line.contains("NOPASSWD") {
                results.push(CheckResult {
                    category: "SUDO".into(),
                    name: "Sudo NOPASSWD".into(),
                    found: true,
                    detail: line.to_string(),
                    severity: "Critical".to_string(),
                    exploit: Some("Sudo NOPASSWD — check allowed commands for privesc".into()),
                });
            }
        }
    }
    results
}

fn check_capabilities(verbose: bool) -> Vec<CheckResult> {
    let mut results = Vec::new();
    let (ok, output) = run_cmd("getcap", &["-r", "/", "2>/dev/null"]);
    if ok && !output.is_empty() {
        for line in output.lines().take(10) {
            let interesting = line.contains("bin/bash") || line.contains("bin/sh") ||
                              line.contains("cap_setuid") || line.contains("cap_setgid");
            if interesting || verbose {
                results.push(CheckResult {
                    category: "Capabilities".into(),
                    name: format!("Capability: {}", line),
                    found: true,
                    detail: line.to_string(),
                    severity: if interesting { "High" } else { "Low" }.to_string(),
                    exploit: if interesting { Some("GTFOBins capabilities".into()) } else { None },
                });
            }
        }
    }
    results
}

fn check_writable_files(verbose: bool) -> Vec<CheckResult> {
    let mut results = Vec::new();
    let critical_paths = ["/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/crontab"];
    for path in &critical_paths {
        match std::fs::metadata(path) {
            Ok(meta) => {
                if meta.permissions().readonly() == false {
                    results.push(CheckResult {
                        category: "Writable Files".into(),
                        name: format!("Writable: {}", path),
                        found: true,
                        detail: "Critical system file is writable".into(),
                        severity: "Critical".to_string(),
                        exploit: Some("Write to this file for privesc".into()),
                    });
                }
            }
            Err(_) => {}
        }
    }
    results
}

fn check_cron(verbose: bool) -> Vec<CheckResult> {
    let mut results = Vec::new();
    let cron_paths = ["/etc/crontab", "/var/spool/cron/crontabs/root", "/etc/cron.d/"];
    for path in &cron_paths {
        if std::path::Path::new(path).exists() {
            if verbose {
                results.push(CheckResult {
                    category: "Cron".into(),
                    name: format!("Cron path: {}", path),
                    found: true,
                    detail: "Cron path exists".into(),
                    severity: "Medium".to_string(),
                    exploit: Some("Check cron jobs for privesc vectors".into()),
                });
            }
        }
    }
    results
}

fn check_path_hijack(verbose: bool) -> Vec<CheckResult> {
    let mut results = Vec::new();
    let (ok, output) = run_cmd("echo", &["$PATH"]);
    if ok {
        let paths: Vec<&str> = output.split(':').collect();
        for path in &paths {
            if !path.is_empty() && std::path::Path::new(path).exists() {
                match std::fs::metadata(path) {
                    Ok(meta) => {
                        if !meta.permissions().readonly() {
                            results.push(CheckResult {
                                category: "PATH Hijack".into(),
                                name: format!("Writable PATH: {}", path),
                                found: true,
                                detail: "PATH directory is writable".into(),
                                severity: "High".to_string(),
                                exploit: Some("Place malicious binary in writable PATH".into()),
                            });
                        }
                    }
                    Err(_) => {}
                }
            }
        }
    }
    results
}

fn check_pam(verbose: bool) -> Vec<CheckResult> {
    let mut results = Vec::new();
    let (ok, output) = run_cmd("find", &["/etc/pam.d", "-type", "f", "2>/dev/null"]);
    if ok && !output.is_empty() {
        results.push(CheckResult {
            category: "PAM".into(),
            name: "PAM modules found".into(),
            found: true,
            detail: output.lines().count().to_string(),
            severity: "Low".to_string(),
            exploit: None,
        });
    }
    results
}

fn check_kernel(verbose: bool) -> Vec<CheckResult> {
    let mut results = Vec::new();
    let (ok, output) = run_cmd("uname", &["-r"]);
    if ok {
        let kernel = output.trim().to_string();
        results.push(CheckResult {
            category: "Kernel".into(),
            name: format!("Kernel version: {}", kernel),
            found: true,
            detail: kernel.clone(),
            severity: "Medium".to_string(),
            exploit: Some("Check kernel exploits for this version".into()),
        });
    }
    results
}

fn check_docker(verbose: bool) -> Vec<CheckResult> {
    let mut results = Vec::new();
    let docker_sock = "/var/run/docker.sock";
    if std::path::Path::new(docker_sock).exists() {
        results.push(CheckResult {
            category: "Docker".into(),
            name: "Docker socket mounted".into(),
            found: true,
            detail: "Docker socket accessible".into(),
            severity: "Critical".to_string(),
            exploit: Some("Docker socket → root (docker run -v /:/host /bin/chroot)".into()),
        });
    }
    let (ok, _) = run_cmd("docker", &["ps"]);
    if ok {
        results.push(CheckResult {
            category: "Docker".into(),
            name: "Docker CLI accessible".into(),
            found: true,
            detail: "Docker CLI works".into(),
            severity: "Critical".to_string(),
            exploit: Some("Docker CLI → root".into()),
        });
    }
    results
}

fn check_network(verbose: bool) -> Vec<CheckResult> {
    let mut results = Vec::new();
    let (ok, output) = run_cmd("ss", &["-tlnp", "2>/dev/null"]);
    if ok && !output.is_empty() {
        results.push(CheckResult {
            category: "Network".into(),
            name: format!("{} listening services", output.lines().count().saturating_sub(1)),
            found: true,
            detail: output.lines().take(5).collect::<Vec<_>>().join(" | "),
            severity: "Info".to_string(),
            exploit: None,
        });
    }
    results
}

fn check_shadow_passwd(verbose: bool) -> Vec<CheckResult> {
    let mut results = Vec::new();
    // Check if we can read shadow
    if std::fs::read_to_string("/etc/shadow").is_ok() {
        results.push(CheckResult {
            category: "Shadow/Passwd".into(),
            name: "Can read /etc/shadow".into(),
            found: true,
            detail: "Shadow file readable".into(),
            severity: "Critical".to_string(),
            exploit: Some("Can read shadow → crack passwords".into()),
        });
    }
    results
}

fn check_environment(verbose: bool) -> Vec<CheckResult> {
    let mut results = Vec::new();
    let uid = std::env::var("USER").unwrap_or_else(|_| "unknown".to_string());
    let (ok, output) = run_cmd("id", &[]);
    if ok {
        results.push(CheckResult {
            category: "Environment".into(),
            name: format!("User: {}", uid),
            found: true,
            detail: output.to_string(),
            severity: "Info".to_string(),
            exploit: None,
        });
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_run_cmd() {
        let (ok, output) = run_cmd("echo", &["hello"]);
        assert!(ok);
        assert_eq!(output, "hello");
    }
    
    #[test]
    fn test_check_environment() {
        let results = check_environment(true);
        assert!(!results.is_empty());
    }
}

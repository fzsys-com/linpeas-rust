
//! Output for linpeas-rust.

use crate::checks::CheckResult;
use serde::Serialize;

#[derive(Serialize)]
pub struct OutputCheck {
    pub category: String,
    pub name: String,
    pub found: bool,
    pub detail: String,
    pub severity: String,
    pub exploit: Option<String>,
}

pub fn format_plain(c: &CheckResult) -> String {
    if !c.found {
        return String::new();
    }
    let exploit = c.exploit.as_deref().unwrap_or("—");
    format!(
        "[{}] {} | {} | exploit: {}",
        c.severity,
        c.name,
        c.detail,
        exploit
    )
}

pub fn format_json(c: &CheckResult) -> String {
    let out = OutputCheck {
        category: c.category.clone(),
        name: c.name.clone(),
        found: c.found,
        detail: c.detail.clone(),
        severity: c.severity.clone(),
        exploit: c.exploit.clone(),
    };
    serde_json::to_string(&out).unwrap_or_default()
}

pub fn format_summary(results: &[CheckResult]) -> String {
    let found: Vec<_> = results.iter().filter(|r| r.found).collect();
    let mut by_sev = std::collections::HashMap::new();
    for f in &found {
        *by_sev.entry(f.severity.clone()).or_insert(0u32) += 1;
    }
    
    let mut lines = vec!["=== linpeas-rust Summary ===".to_string()];
    let mut entries: Vec<_> = by_sev.iter().collect();
    entries.sort_by_key(|e| e.0);
    for (sev, count) in entries {
        lines.push(format!("{}: {}", sev, count));
    }
    lines.push(format!("Total findings: {}", found.len()));
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_format_summary() {
        let results = vec![CheckResult {
            category: "Test".into(),
            name: "Test".into(),
            found: true,
            detail: "Test".into(),
            severity: "High".into(),
            exploit: Some("test".into()),
        }];
        let s = format_summary(&results);
        assert!(s.contains("1"));
    }
}

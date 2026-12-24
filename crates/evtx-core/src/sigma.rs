use crate::model::{EventRecord, SigmaHit};
use anyhow::{Context, Result};
use regex::RegexBuilder;
use serde_yaml::Value;
use std::collections::BTreeMap;
use std::path::Path;
use walkdir::WalkDir;

#[derive(Debug, Clone)]
pub struct FieldMatcher {
    pub field: String,
    pub mode: String, // "exact" | "contains" | "startswith" | "endswith" | "re"
    pub require_all: bool,
    pub patterns: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct SigmaRule {
    pub id: String,
    pub title: String,
    pub level: String,
    pub selections: BTreeMap<String, Vec<FieldMatcher>>,
    pub condition: String,
}

fn parse_matcher_block(val: &Value) -> Vec<FieldMatcher> {
    let Some(map) = val.as_mapping() else {
        return Vec::new();
    };
    let mut matchers = Vec::new();
    for (k_val, v_val) in map {
        let Some(k_str) = k_val.as_str() else {
            continue;
        };
        let parts: Vec<&str> = k_str.split('|').collect();
        let field = parts[0].to_string();
        let mut mode = "exact".to_string();
        let mut require_all = false;
        for mod_part in &parts[1..] {
            match mod_part.to_ascii_lowercase().as_str() {
                "contains" | "startswith" | "endswith" | "re" => {
                    mode = mod_part.to_ascii_lowercase()
                }
                "all" => require_all = true,
                _ => {}
            }
        }
        let patterns: Vec<String> = match v_val {
            Value::Sequence(seq) => seq
                .iter()
                .filter_map(|x| {
                    x.as_str()
                        .map(str::to_string)
                        .or_else(|| x.as_i64().map(|n| n.to_string()))
                })
                .collect(),
            Value::String(s) => vec![s.clone()],
            Value::Number(n) => vec![n.to_string()],
            _ => Vec::new(),
        };
        if !patterns.is_empty() {
            matchers.push(FieldMatcher {
                field,
                mode,
                require_all,
                patterns,
            });
        }
    }
    matchers
}

pub fn parse_sigma_yaml(yaml_text: &str) -> Result<SigmaRule> {
    let doc: Value = serde_yaml::from_str(yaml_text).context("Invalid Sigma YAML")?;
    let title = doc
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("Untitled Sigma Rule")
        .to_string();
    let id = doc
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or(&title)
        .to_string();
    let level = doc
        .get("level")
        .and_then(Value::as_str)
        .unwrap_or("medium")
        .to_ascii_uppercase();
    let det = doc
        .get("detection")
        .and_then(Value::as_mapping)
        .context("Missing 'detection' block")?;

    let mut condition = "selection".to_string();
    let mut selections = BTreeMap::new();
    for (k, v) in det {
        let Some(ks) = k.as_str() else { continue };
        if ks == "condition" {
            if let Some(c) = v.as_str() {
                condition = c.trim().to_string();
            }
        } else {
            selections.insert(ks.to_string(), parse_matcher_block(v));
        }
    }
    Ok(SigmaRule {
        id,
        title,
        level,
        selections,
        condition,
    })
}

pub fn load_sigma_rules_dir(rules_dir: &Path) -> Result<Vec<SigmaRule>> {
    if !rules_dir.exists() {
        return Ok(Vec::new());
    }
    let mut rules = Vec::new();
    for entry in WalkDir::new(rules_dir).into_iter().flatten() {
        let p = entry.path();
        if p.is_file() && matches!(p.extension().and_then(|e| e.to_str()), Some("yml" | "yaml")) {
            if let Ok(raw) = std::fs::read_to_string(p) {
                if let Ok(rule) = parse_sigma_yaml(&raw) {
                    rules.push(rule);
                }
            }
        }
    }
    Ok(rules)
}

fn event_field_value(ev: &EventRecord, field: &str) -> Option<String> {
    if field.eq_ignore_ascii_case("EventID") {
        return Some(ev.event_id.to_string());
    }
    if field.eq_ignore_ascii_case("Provider_Name") || field.eq_ignore_ascii_case("Provider") {
        return Some(ev.provider.clone());
    }
    if field.eq_ignore_ascii_case("Channel") {
        return Some(ev.channel.clone());
    }
    ev.event_data
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(field))
        .map(|(_, v)| v.clone())
}

fn matcher_satisfied(ev: &EventRecord, m: &FieldMatcher) -> bool {
    let Some(val) = event_field_value(ev, &m.field) else {
        return false;
    };
    let val_low = val.to_ascii_lowercase();
    let check_one = |pat: &str| -> bool {
        if m.mode == "re" {
            return RegexBuilder::new(pat)
                .case_insensitive(true)
                .build()
                .map(|re| re.is_match(&val))
                .unwrap_or(false);
        }
        let p_low = pat.to_ascii_lowercase();
        match m.mode.as_str() {
            "contains" => val_low.contains(&p_low),
            "startswith" => val_low.starts_with(&p_low),
            "endswith" => val_low.ends_with(&p_low),
            _ => val_low == p_low,
        }
    };
    if m.require_all {
        m.patterns.iter().all(|p| check_one(p))
    } else {
        m.patterns.iter().any(|p| check_one(p))
    }
}

fn block_matches(ev: &EventRecord, matchers: &[FieldMatcher]) -> bool {
    !matchers.is_empty() && matchers.iter().all(|m| matcher_satisfied(ev, m))
}

fn eval_quantifier(ev: &EventRecord, rule: &SigmaRule, quantifier: &str, target: &str) -> bool {
    let target = target.trim();
    let blocks: Vec<&Vec<FieldMatcher>> = if target == "them" {
        rule.selections
            .iter()
            .filter(|(k, _)| !k.to_ascii_lowercase().starts_with("filter"))
            .map(|(_, m)| m)
            .collect()
    } else if let Some(prefix) = target.strip_suffix('*') {
        rule.selections
            .iter()
            .filter(|(k, _)| k.to_ascii_lowercase().starts_with(prefix))
            .map(|(_, m)| m)
            .collect()
    } else {
        rule.selections
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(target))
            .map(|(_, m)| m)
            .collect()
    };
    if blocks.is_empty() {
        return false;
    }
    match quantifier {
        "all" => blocks.iter().all(|m| block_matches(ev, m)),
        "1" => blocks.iter().any(|m| block_matches(ev, m)),
        _ => false,
    }
}

pub fn evaluate_rule(ev: &EventRecord, rule: &SigmaRule) -> bool {
    let cond = rule.condition.trim().to_ascii_lowercase();
    let (pos_part, neg_part) = if let Some((lhs, rhs)) = cond.split_once(" and not ") {
        (lhs.trim(), Some(rhs.trim()))
    } else {
        (cond.as_str(), None)
    };

    let sel_hit = if let Some(rest) = pos_part.strip_prefix("1 of ") {
        eval_quantifier(ev, rule, "1", rest)
    } else if let Some(rest) = pos_part.strip_prefix("all of ") {
        eval_quantifier(ev, rule, "all", rest)
    } else if pos_part.contains(" of ") {
        // Unsupported quantifier form: fail closed.
        return false;
    } else {
        rule.selections
            .iter()
            .filter(|(k, _)| !k.to_ascii_lowercase().starts_with("filter"))
            .any(|(_, m)| block_matches(ev, m))
    };

    if !sel_hit {
        return false;
    }

    if let Some(neg) = neg_part {
        let filter_hit = if let Some(rest) = neg.strip_prefix("1 of ") {
            eval_quantifier(ev, rule, "1", rest)
        } else if let Some(rest) = neg.strip_prefix("all of ") {
            eval_quantifier(ev, rule, "all", rest)
        } else if neg.contains("filter") {
            rule.selections
                .iter()
                .filter(|(k, _)| k.to_ascii_lowercase().starts_with("filter"))
                .any(|(_, m)| block_matches(ev, m))
        } else {
            eval_quantifier(ev, rule, "1", neg)
        };
        return !filter_hit;
    }

    if cond.contains("not filter") {
        let filter_hit = rule
            .selections
            .iter()
            .filter(|(k, _)| k.to_ascii_lowercase().starts_with("filter"))
            .any(|(_, m)| block_matches(ev, m));
        return !filter_hit;
    }

    true
}

pub fn run_sigma_rules(events: &[EventRecord], rules: &[SigmaRule]) -> Vec<SigmaHit> {
    let mut hits = Vec::new();
    for ev in events {
        for rule in rules {
            if evaluate_rule(ev, rule) {
                hits.push(SigmaHit {
                    rule_id: rule.id.clone(),
                    rule_title: rule.title.clone(),
                    level: rule.level.clone(),
                    record_id: ev.record_id,
                    timestamp: ev.timestamp.clone(),
                    event_id: ev.event_id,
                    summary: ev.summary.clone(),
                });
            }
        }
    }
    hits
}

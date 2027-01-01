use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};
use chrono::Utc;
use serde::Serialize;
use serde_json::Value;
use walkdir::WalkDir;

use crate::paths::ProductPaths;

const MAX_HOOK_INPUT_BYTES: u64 = 64 * 1024;
const MAX_HOOK_OUTPUT_BYTES: usize = 16 * 1024;
const MAX_GUIDANCE_BYTES: usize = 256 * 1024;
const HANDOFF_CAP: usize = 8_000;
const PLAN_CAP: usize = 4_000;
const TASK_STUB_MARKER: &str = "Auto-created local workspace stub";
const MAX_WORKFLOW_FILE_BYTES: u64 = 1024 * 1024;
const MAX_TRANSCRIPT_BYTES: u64 = 256 * 1024;
const RECORD_REVIEW_USAGE: &str = "usage: byo workflow tool record-review --kind <plan|diff> \
    --origin <forked|fallback|cross-family> --scope <plan|staged|worktree> \
    --transcript <file|-> [--plan-path <path>] [--mode <mode>]";

#[derive(Debug, PartialEq, Eq)]
struct ManualPermissionRequest {
    server_run_id: String,
    action: String,
    board_id: String,
    policy_digest: String,
    binding_digest: Option<String>,
}

fn valid_resource_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

pub fn print_guidance(project: &Path, skill: &str, paths: &ProductPaths) -> Result<()> {
    if !valid_resource_id(skill) {
        bail!("workflow skill identifier is invalid");
    }
    let (runtime, _lease) = crate::project::lease_project(project, paths)?;
    let mode_name = crate::project::capsule_mode(project)?;
    let mode = runtime.pack.mode(&mode_name)?;
    let mut sections = Vec::new();
    for resource in &mode.instruction_resources {
        sections.push(String::from_utf8(runtime.pack.resource(resource)?)?);
    }
    sections.push(String::from_utf8(
        runtime.pack.skill_resource(&mode, skill)?,
    )?);
    let output = sections.join("\n\n---\n\n");
    if output.len() > MAX_GUIDANCE_BYTES {
        bail!("compiled workflow guidance exceeds the output bound");
    }
    print!("{output}");
    if !output.ends_with('\n') {
        println!();
    }
    Ok(())
}

pub fn print_agent(project: &Path, agent: &str, paths: &ProductPaths) -> Result<()> {
    if !valid_resource_id(agent) {
        bail!("workflow agent identifier is invalid");
    }
    let (runtime, _lease) = crate::project::lease_project(project, paths)?;
    let output = String::from_utf8(runtime.pack.agent_resource(agent)?)?;
    if output.len() > MAX_GUIDANCE_BYTES {
        bail!("compiled agent guidance exceeds the output bound");
    }
    print!("{output}");
    if !output.ends_with('\n') {
        println!();
    }
    Ok(())
}

fn argument_value(arguments: &[String], name: &str) -> Result<Option<String>> {
    let mut found = None;
    let mut index = 0;
    while index < arguments.len() {
        if arguments[index] == name {
            let value = arguments
                .get(index + 1)
                .with_context(|| format!("{name} requires a value"))?;
            if found.replace(value.clone()).is_some() {
                bail!("{name} may be supplied only once");
            }
            index += 2;
        } else {
            index += 1;
        }
    }
    Ok(found)
}

fn positional_arguments(
    arguments: &[String],
    valued_flags: &[&str],
    bool_flags: &[&str],
) -> Result<Vec<String>> {
    let mut values = Vec::new();
    let mut index = 0;
    while index < arguments.len() {
        let argument = &arguments[index];
        if valued_flags.contains(&argument.as_str()) {
            if index + 1 >= arguments.len() {
                bail!("{argument} requires a value");
            }
            index += 2;
        } else if bool_flags.contains(&argument.as_str()) {
            index += 1;
        } else if argument.starts_with('-') {
            bail!("unsupported workflow tool option: {argument}");
        } else {
            values.push(argument.clone());
            index += 1;
        }
    }
    Ok(values)
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// The ID names the folder that holds the approvals of one server session.
fn valid_session_id(value: &str) -> bool {
    value.len() <= 128
        && value.starts_with(|first: char| first.is_ascii_alphanumeric())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn parse_manual_permission_arguments(arguments: &[String]) -> Result<ManualPermissionRequest> {
    let arguments = arguments
        .strip_prefix(&["--".to_string()])
        .unwrap_or(arguments);
    let server_run_id = argument_value(arguments, "--server-run-id")?.context(
        "--server-run-id is required: pass manual_permissions.server_run_id from get_capabilities",
    )?;
    let action = argument_value(arguments, "--action")?.context("--action is required")?;
    let board_id = argument_value(arguments, "--board-id")?.context("--board-id is required")?;
    let policy_digest =
        argument_value(arguments, "--policy-digest")?.context("--policy-digest is required")?;
    let binding_digest = argument_value(arguments, "--binding-digest")?;
    let positional = positional_arguments(
        arguments,
        &[
            "--server-run-id",
            "--action",
            "--board-id",
            "--policy-digest",
            "--binding-digest",
        ],
        &[],
    )?;
    if !positional.is_empty()
        || !valid_session_id(&server_run_id)
        || !matches!(action.as_str(), "downgrade" | "mass-erase")
        || board_id.trim().is_empty()
        || board_id.len() > 512
        || board_id.contains('\0')
        || !valid_sha256(&policy_digest)
    {
        bail!(
            "usage: byo workflow tool manual-permission --project <project> -- --server-run-id <id> --action <downgrade|mass-erase> --board-id <id> --policy-digest <sha256> [--binding-digest <sha256>]"
        );
    }
    match (action.as_str(), binding_digest.as_deref()) {
        ("downgrade", None) => {}
        ("mass-erase", Some(binding)) if valid_sha256(binding) => {}
        _ => bail!("manual-permission bindings do not match the requested action"),
    }
    Ok(ManualPermissionRequest {
        server_run_id,
        action,
        board_id,
        policy_digest,
        binding_digest,
    })
}

fn bounded_file(path: &Path, maximum: u64) -> Result<Vec<u8>> {
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("failed to inspect {}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > maximum {
        bail!(
            "workflow input is not a bounded regular file: {}",
            path.display()
        );
    }
    std::fs::read(path).with_context(|| format!("failed to read {}", path.display()))
}

fn existing_project_path(project: &Path, raw: &str) -> Result<std::path::PathBuf> {
    let candidate = Path::new(raw);
    let candidate = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        project.join(candidate)
    };
    let resolved = candidate
        .canonicalize()
        .with_context(|| format!("workflow path does not exist: {}", candidate.display()))?;
    if !resolved.starts_with(project) {
        bail!("workflow path escapes the project root");
    }
    Ok(resolved)
}

fn tool_task_path(project: &Path, arguments: &[String]) -> Result<i32> {
    let positional = positional_arguments(arguments, &[], &[])?;
    let relative = match positional.as_slice() {
        [kind] if kind == "plan" => ".agent-workspace/PLAN.md".to_string(),
        [kind] if kind == "handoff" => ".agent-workspace/HANDOFF.md".to_string(),
        [kind, slug]
            if kind == "spec"
                && valid_resource_id(slug)
                && !slug.starts_with('-')
                && !slug.ends_with('-') =>
        {
            format!(".agent-workspace/specs/SPEC-{slug}.md")
        }
        _ => bail!("usage: byo workflow tool task-path <plan|handoff> | spec <slug>"),
    };
    println!("{}", project.join(relative).display());
    Ok(0)
}

fn tool_require_mode(project: &Path, paths: &ProductPaths, arguments: &[String]) -> Result<i32> {
    let positional = positional_arguments(arguments, &[], &[])?;
    if positional.len() < 2 {
        bail!("usage: byo workflow tool require-mode <skill> <allowed-mode>...");
    }
    let runtime = crate::project::active_runtime(paths)?;
    let active = crate::project::capsule_mode(project)?;
    let mode = runtime.pack.mode(&active)?;
    let skill = &positional[0];
    if !mode.skills.iter().any(|allowed| allowed == skill) {
        bail!(
            "skill {skill:?} is not authorized by active mode {}",
            mode.name
        );
    }
    if !positional[1..]
        .iter()
        .any(|allowed| allowed == &mode.name || allowed == &mode.family)
    {
        bail!(
            "skill {skill:?} requires mode {}; current mode is {}",
            positional[1..].join("|"),
            mode.name
        );
    }
    println!(
        "MODE: OK\n  skill   : {skill}\n  current : {} (compiled capsule)",
        mode.name
    );
    Ok(0)
}

fn section<'a>(text: &'a str, heading: &str) -> Option<&'a str> {
    let marker = format!("## {heading}");
    let start = text.find(&marker)? + marker.len();
    let tail = &text[start..];
    let end = tail.find("\n## ").unwrap_or(tail.len());
    Some(&tail[..end])
}

fn concrete_section(value: Option<&str>) -> bool {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| {
            !["todo", "tbd", "<fill", "replace me", "none yet"]
                .iter()
                .any(|placeholder| value.to_ascii_lowercase().contains(placeholder))
        })
        .unwrap_or(false)
}

fn tool_check_plan(project: &Path, arguments: &[String]) -> Result<i32> {
    let raw_path = argument_value(arguments, "--path")?
        .unwrap_or_else(|| ".agent-workspace/PLAN.md".to_string());
    let positional = positional_arguments(arguments, &["--path"], &[])?;
    if !positional.is_empty() {
        bail!("check-plan accepts only --path");
    }
    let path = existing_project_path(project, &raw_path)?;
    let text = String::from_utf8(bounded_file(&path, MAX_WORKFLOW_FILE_BYTES)?)
        .context("PLAN.md is not valid UTF-8")?;
    let requirements = [
        ("Goal", "state a concrete done condition in `## Goal`"),
        ("Milestones", "add concrete milestones in `## Milestones`"),
        (
            "Definition of done",
            "list concrete acceptance criteria in `## Definition of done`",
        ),
        (
            "Verification plan",
            "list concrete checks in `## Verification plan`",
        ),
    ];
    let failures: Vec<_> = requirements
        .iter()
        .filter(|(heading, _)| !concrete_section(section(&text, heading)))
        .map(|(_, remedy)| *remedy)
        .collect();
    println!(
        "PLAN: {}\n  path    : {}",
        if failures.is_empty() { "PASS" } else { "FAIL" },
        path.display()
    );
    if !failures.is_empty() {
        println!("FAILURES");
        for failure in failures {
            println!("  - {failure}");
        }
        return Ok(crate::error::ExitCategory::WorkflowPolicy as i32);
    }
    println!("NEXT: proceed to adversarial PLAN.md review");
    Ok(0)
}

fn command_output(
    project: &Path,
    program: &str,
    arguments: &[&str],
) -> Result<std::process::Output> {
    Command::new(program)
        .args(arguments)
        .current_dir(project)
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("failed to execute {program}"))
}

fn tool_risk_status(project: &Path, paths: &ProductPaths, arguments: &[String]) -> Result<i32> {
    let positional = positional_arguments(arguments, &["--mode"], &["--staged", "--worktree"])?;
    if !positional.is_empty()
        || (arguments.contains(&"--staged".to_string())
            && arguments.contains(&"--worktree".to_string()))
    {
        bail!("usage: byo workflow tool risk-status [--staged|--worktree] [--mode <mode>]");
    }
    let active = crate::project::capsule_mode(project)?;
    if let Some(requested) = argument_value(arguments, "--mode")? {
        if requested != active {
            bail!("requested mode {requested} does not match active mode {active}");
        }
    }
    let runtime = crate::project::active_runtime(paths)?;
    let mode = runtime.pack.mode(&active)?;
    let staged = arguments.iter().any(|argument| argument == "--staged");
    let mut name_arguments = vec!["diff", "--name-only"];
    let mut stat_arguments = vec!["diff", "--numstat"];
    if staged {
        name_arguments.push("--cached");
        stat_arguments.push("--cached");
    }
    let names = command_output(project, "git", &name_arguments)?;
    let stats = command_output(project, "git", &stat_arguments)?;
    if !names.status.success() || !stats.status.success() {
        bail!("git diff failed while computing workflow risk");
    }
    let changed: Vec<_> = String::from_utf8(names.stdout)?
        .lines()
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect();
    let (mut added, mut deleted) = (0_u64, 0_u64);
    for line in String::from_utf8(stats.stdout)?.lines() {
        let mut values = line.split('\t');
        added += values
            .next()
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        deleted += values
            .next()
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
    }
    let mut categories = Vec::new();
    let joined = changed.join("\n").to_ascii_lowercase();
    for trigger in &mode.workflow.one_way_doors {
        let words: Vec<_> = trigger
            .split_whitespace()
            .filter(|word| word.len() >= 4)
            .collect();
        if words
            .iter()
            .any(|word| joined.contains(&word.to_ascii_lowercase()))
        {
            categories.push(trigger.clone());
        }
    }
    if changed.len() > 10 || added + deleted > 300 {
        categories.push("large diff".to_string());
    }
    categories.sort();
    categories.dedup();
    println!(
        "RISK: {}\n  mode    : {}\n  scope   : {}\n  files   : {}\n  stats   : +{} / -{}",
        if categories.is_empty() {
            "NONE"
        } else {
            "PRESENT"
        },
        active,
        if staged { "staged" } else { "worktree" },
        changed.len(),
        added,
        deleted
    );
    if !categories.is_empty() {
        println!("CATEGORIES");
        for category in categories {
            println!("  - {category}");
        }
    }
    Ok(0)
}

fn regex_escape(value: &str) -> String {
    let mut escaped = String::new();
    for character in value.chars() {
        if r"\.^$|?*+()[]{}".contains(character) {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}

fn tool_query(project: &Path, arguments: &[String]) -> Result<i32> {
    let positional = positional_arguments(arguments, &["--lang", "--path"], &[])?;
    if positional.len() != 2 {
        bail!("usage: byo workflow tool query <def|refs|imports|type|module-deps> <target> [--path <scope>]");
    }
    let kind = &positional[0];
    let target = &positional[1];
    if target.is_empty() || target.len() > 512 || target.contains('\0') {
        bail!("query target is invalid");
    }
    let scope = argument_value(arguments, "--path")?.unwrap_or_else(|| ".".to_string());
    let scope = existing_project_path(project, &scope)?;
    let escaped = regex_escape(target);
    let pattern = match kind.as_str() {
        "def" => format!(r"\b(class|def|fn|struct|enum|type|#define)\s+{escaped}\b"),
        "refs" | "type" => format!(r"\b{escaped}\b"),
        "imports" => format!(r"\b(import|from|use|include)\b.*\b{escaped}\b"),
        "module-deps" => escaped,
        _ => bail!("unsupported query kind: {kind}"),
    };
    let status = Command::new("rg")
        .args(["--line-number", "--color", "never", "--max-columns", "400"])
        .arg(pattern)
        .arg(scope)
        .current_dir(project)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .context("query requires ripgrep (`rg`) on PATH")?;
    if status.success() {
        Ok(0)
    } else {
        Ok(crate::error::ExitCategory::WorkflowPolicy as i32)
    }
}

fn program_available(program: &str) -> bool {
    Command::new(program)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

fn run_check(project: &Path, program: &str, arguments: &[String]) -> Result<bool> {
    eprintln!("+ {program} {}", arguments.join(" "));
    let status = Command::new(program)
        .args(arguments)
        .current_dir(project)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .with_context(|| format!("failed to execute verification tool {program}"))?;
    Ok(status.success())
}

fn forbidden_structure_path(path: &Path, patterns: &[String]) -> bool {
    let rendered = path.to_string_lossy();
    patterns.iter().any(|pattern| {
        pattern
            .strip_prefix("*.")
            .map(|suffix| rendered.ends_with(&format!(".{suffix}")))
            .unwrap_or_else(|| path.iter().any(|part| part == pattern.as_str()))
    })
}

fn firmware_checks(build: impl FnOnce() -> Result<bool>, analysis: impl FnOnce() -> bool) -> bool {
    let built = match build() {
        Ok(passed) => passed,
        Err(error) => {
            eprintln!("VERIFY: firmware build failed: {error:#}");
            false
        }
    };
    let analyzed = analysis();
    built && analyzed
}

#[cfg(test)]
mod firmware_order_tests {
    use super::*;
    use std::cell::RefCell;
    #[test]
    fn normal_local_failed_and_unlaunchable_builds_analyze_once_after_build() {
        for (name, outcome) in [
            ("normal", 0),
            ("local override", 0),
            ("failed build", 1),
            ("build spawn error", 2),
        ] {
            let calls = RefCell::new(Vec::new());
            let passed = firmware_checks(
                || {
                    calls.borrow_mut().push(name);
                    if outcome == 2 {
                        bail!("cannot launch");
                    }
                    Ok(outcome == 0)
                },
                || {
                    calls.borrow_mut().push("static analysis");
                    true
                },
            );
            assert_eq!(*calls.borrow(), vec![name, "static analysis"]);
            assert_eq!(passed, outcome == 0);
        }
        assert!(!firmware_checks(|| Ok(true), || false));
    }
}

fn tool_verify(project: &Path, paths: &ProductPaths, arguments: &[String]) -> Result<i32> {
    let positional = positional_arguments(arguments, &["--backend"], &[])?;
    if positional.len() > 1 {
        bail!("usage: byo workflow tool verify [path] [--backend <software|firmware|research>]");
    }
    let target = existing_project_path(
        project,
        positional.first().map(String::as_str).unwrap_or("."),
    )?;
    let active = crate::project::capsule_mode(project)?;
    let runtime = crate::project::active_runtime(paths)?;
    let mode = runtime.pack.mode(&active)?;
    if let Some(backend) = argument_value(arguments, "--backend")? {
        if backend != mode.verify.backend {
            bail!(
                "requested verify backend {backend} does not match active backend {}",
                mode.verify.backend
            );
        }
    }
    let mut passed = true;
    for required in &mode.structure.required_dirs {
        if !project.join(required).is_dir() {
            eprintln!("VERIFY: missing required directory {required}");
            passed = false;
        }
    }
    for required in &mode.structure.required_files {
        if !project.join(required).is_file() {
            eprintln!("VERIFY: missing required file {required}");
            passed = false;
        }
    }
    for entry in WalkDir::new(project).follow_links(false) {
        let entry = entry?;
        let relative = entry.path().strip_prefix(project)?;
        if forbidden_structure_path(relative, &mode.structure.forbidden_paths) {
            eprintln!("VERIFY: forbidden project path {}", relative.display());
            passed = false;
        }
    }

    let override_path = project
        .join("bin")
        .join(format!("verify-{}-local", mode.verify.backend));
    let mut substantive = false;
    if mode.verify.backend == "firmware" {
        substantive = true;
        passed &= firmware_checks(
            || {
                if override_path.is_file() {
                    run_check(
                        project,
                        override_path.to_string_lossy().as_ref(),
                        &[target.display().to_string()],
                    )
                } else if project.join("build").is_dir() && project.join("CMakeLists.txt").is_file()
                {
                    run_check(
                        project,
                        "cmake",
                        &["--build".to_string(), "build".to_string()],
                    )
                } else if project.join("Makefile").is_file() {
                    run_check(project, "make", &[])
                } else {
                    eprintln!("VERIFY: firmware project needs a configured CMake build, Makefile, or bin/verify-firmware-local");
                    Ok(false)
                }
            },
            || {
                let analysis = crate::code_analysis::run_cppcheck(
                    project,
                    positional.first().map(String::as_str).unwrap_or("."),
                    &runtime,
                );
                eprintln!("{}", crate::code_analysis::render_analysis(&analysis));
                analysis["status"] == "pass"
            },
        );
    } else if override_path.is_file() {
        substantive = true;
        passed &= run_check(
            project,
            override_path.to_string_lossy().as_ref(),
            &[target.display().to_string()],
        )?;
    } else if matches!(mode.verify.backend.as_str(), "software" | "research")
        && project.join("pyproject.toml").is_file()
    {
        let target_argument = target.display().to_string();
        for (program, arguments) in [
            ("ruff", vec!["check".to_string(), target_argument.clone()]),
            (
                "ruff",
                vec![
                    "format".to_string(),
                    "--check".to_string(),
                    target_argument.clone(),
                ],
            ),
            ("pytest", vec![target_argument.clone()]),
        ] {
            if !program_available(program) {
                eprintln!("VERIFY: required tool is missing: {program}");
                passed = false;
                continue;
            }
            substantive = true;
            passed &= run_check(project, program, &arguments)?;
        }
        let type_checker = ["basedpyright", "pyright"]
            .into_iter()
            .find(|program| program_available(program));
        if let Some(program) = type_checker {
            substantive = true;
            passed &= run_check(project, program, &[target_argument])?;
        } else {
            eprintln!("VERIFY: basedpyright or pyright is required");
            passed = false;
        }
    } else {
        bail!(
            "unsupported compiled verification backend: {}",
            mode.verify.backend
        );
    }
    if !substantive {
        eprintln!("VERIFY: no substantive verification check ran");
        passed = false;
    }
    println!("VERIFY: {}", if passed { "PASS" } else { "FAIL" });
    Ok(if passed {
        0
    } else {
        crate::error::ExitCategory::WorkflowPolicy as i32
    })
}

#[derive(Serialize)]
struct ReviewRecord<'a> {
    schema: u32,
    kind: &'a str,
    scope: &'a str,
    verdict: &'a str,
    origin: &'a str,
    mode: String,
    subject_sha256: String,
    transcript_sha256: String,
    recorded_at: String,
}

/// Name the record-review argument that is wrong and the values it accepts.
fn check_review_choice(name: &str, value: &str, accepted: &[&str]) -> Result<()> {
    if !accepted.contains(&value) {
        bail!(
            "record-review {name} must be one of {}, not `{value}`; {RECORD_REVIEW_USAGE}",
            accepted.join(", ")
        );
    }
    Ok(())
}

/// Capture the Git diff a review covered, or say why Git could not supply one.
fn reviewed_diff(project: &Path, staged: bool) -> Result<Vec<u8>> {
    let git = |arguments: &[&str]| -> Result<std::process::Output> {
        Command::new("git")
            .args(arguments)
            .current_dir(project)
            .stdin(Stdio::null())
            .output()
            .context("record-review --kind diff could not run git; check that Git is installed")
    };
    // Outside a repository `git diff` prints its usage text, so ask this first.
    let repository = git(&["rev-parse", "--git-dir"])?;
    if !repository.status.success() {
        bail!(
            "record-review --kind diff needs the project to be a Git repository Git can read; \
             if it is not one yet, run `git init` in it. Git said: {}",
            String::from_utf8_lossy(&repository.stderr).trim()
        );
    }
    let diff = if staged {
        git(&["diff", "--cached"])?
    } else {
        git(&["diff"])?
    };
    if !diff.status.success() {
        bail!(
            "failed to capture reviewed git diff. Git said: {}",
            String::from_utf8_lossy(&diff.stderr).trim()
        );
    }
    Ok(diff.stdout)
}

fn tool_record_review(project: &Path, arguments: &[String]) -> Result<i32> {
    let required = |name: &str| -> Result<String> {
        argument_value(arguments, name)?
            .with_context(|| format!("record-review needs {name}; {RECORD_REVIEW_USAGE}"))
    };
    let kind = required("--kind")?;
    let origin = required("--origin")?;
    let scope = required("--scope")?;
    let transcript_source = required("--transcript")?;
    let positional = positional_arguments(
        arguments,
        &[
            "--kind",
            "--origin",
            "--scope",
            "--transcript",
            "--plan-path",
            "--mode",
        ],
        &[],
    )?;
    if !positional.is_empty() {
        bail!("record-review takes no positional arguments; {RECORD_REVIEW_USAGE}");
    }
    check_review_choice("--kind", &kind, &["plan", "diff"])?;
    check_review_choice("--origin", &origin, &["forked", "fallback", "cross-family"])?;
    check_review_choice("--scope", &scope, &["plan", "staged", "worktree"])?;
    let transcript = if transcript_source == "-" {
        let mut bytes = Vec::new();
        std::io::stdin()
            .take(MAX_TRANSCRIPT_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_TRANSCRIPT_BYTES {
            bail!("review transcript is too large");
        }
        String::from_utf8(bytes).context("review transcript is not UTF-8")?
    } else {
        String::from_utf8(bounded_file(
            &existing_project_path(project, &transcript_source)?,
            MAX_TRANSCRIPT_BYTES,
        )?)
        .context("review transcript is not UTF-8")?
    };
    let verdict = ["SHIP", "REVISE", "BLOCK"]
        .into_iter()
        .find(|verdict| {
            transcript
                .lines()
                .any(|line| line.trim() == format!("VERDICT: {verdict}"))
        })
        .context("review transcript must contain one exact VERDICT: SHIP, REVISE, or BLOCK line")?;
    let subject = if kind == "plan" {
        let raw = argument_value(arguments, "--plan-path")?
            .unwrap_or_else(|| ".agent-workspace/PLAN.md".to_string());
        bounded_file(
            &existing_project_path(project, &raw)?,
            MAX_WORKFLOW_FILE_BYTES,
        )?
    } else {
        reviewed_diff(project, scope == "staged")?
    };
    let active = crate::project::capsule_mode(project)?;
    if let Some(requested) = argument_value(arguments, "--mode")? {
        if requested != active {
            bail!("review mode does not match the active capsule mode");
        }
    }
    let record = ReviewRecord {
        schema: 1,
        kind: &kind,
        scope: &scope,
        verdict,
        origin: &origin,
        mode: active,
        subject_sha256: crate::manifest::sha256_bytes(&subject),
        transcript_sha256: crate::manifest::sha256_bytes(transcript.as_bytes()),
        recorded_at: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    };
    let path = project
        .join(".firm/workflow/reviews")
        .join(format!("{kind}-{scope}.json"));
    crate::manifest::write_json(&path, &record)?;
    println!(
        "REVIEW: OK\n  kind    : {kind}\n  scope   : {scope}\n  verdict : {verdict}\n  record  : {}",
        path.display()
    );
    Ok(0)
}

fn tool_manual_permission(
    project: &Path,
    paths: &ProductPaths,
    arguments: &[String],
) -> Result<i32> {
    let request = parse_manual_permission_arguments(arguments)?;
    let runtime = crate::project::active_runtime(paths)?;
    let sidecar = crate::install::sidecar_path(&runtime.root);
    let mut command = Command::new(&sidecar);
    command
        .arg("manual-permission")
        .arg("--project-root")
        .arg(project)
        .arg("--runtime-root")
        .arg(&runtime.root)
        .arg("--launcher-version")
        .arg(env!("CARGO_PKG_VERSION"))
        .arg("--workflow-protocol")
        .arg(runtime.release.workflow_protocol.to_string())
        .arg("--server-run-id")
        .arg(&request.server_run_id)
        .arg("--action")
        .arg(&request.action)
        .arg("--board-id")
        .arg(&request.board_id)
        .arg("--policy-digest")
        .arg(&request.policy_digest)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    if let Some(binding_digest) = request.binding_digest {
        command.arg("--binding-digest").arg(binding_digest);
    }
    crate::apply_sidecar_environment(&mut command);
    let status = command.status().with_context(|| {
        format!(
            "failed to launch sidecar manual-permission helper {}",
            sidecar.display()
        )
    })?;
    Ok(if status.success() {
        0
    } else {
        status
            .code()
            .unwrap_or(crate::error::ExitCategory::SidecarLaunch as i32)
    })
}

pub fn run_tool(
    project: &Path,
    name: &str,
    arguments: &[String],
    paths: &ProductPaths,
) -> Result<i32> {
    let (_runtime, _lease) = crate::project::lease_project(project, paths)?;
    match name {
        "task-path" => tool_task_path(project, arguments),
        "require-mode" => tool_require_mode(project, paths, arguments),
        "check-plan" => tool_check_plan(project, arguments),
        "record-review" => tool_record_review(project, arguments),
        "risk-status" => tool_risk_status(project, paths, arguments),
        "query" => tool_query(project, arguments),
        "verify" => tool_verify(project, paths, arguments),
        "manual-permission" => tool_manual_permission(project, paths, arguments),
        _ => bail!("unknown compiled workflow tool: {name}"),
    }
}

fn read_hook_payload() -> Result<Value> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(MAX_HOOK_INPUT_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_HOOK_INPUT_BYTES {
        bail!("hook input exceeds {} bytes", MAX_HOOK_INPUT_BYTES);
    }
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(Value::Object(Default::default()));
    }
    let payload: Value = crate::project::parse_project_json(&bytes)
        .context("hook input is not valid unambiguous UTF-8 JSON")?;
    let object = payload
        .as_object()
        .context("hook input must be a JSON object")?;
    if let Some(schema) = object.get("schema") {
        if schema.as_u64() != Some(1) {
            bail!("hook input schema is unsupported");
        }
    }
    Ok(payload)
}

fn extract_command(payload: &Value) -> Result<String> {
    let mut commands = Vec::new();
    if let Some(command) = payload.get("command") {
        commands.push(command.as_str().context("command must be a string")?);
    }
    for key in ["tool_input", "toolInput", "input"] {
        if let Some(container) = payload.get(key) {
            let object = container
                .as_object()
                .with_context(|| format!("{key} must be an object"))?;
            if let Some(command) = object.get("command") {
                commands.push(
                    command
                        .as_str()
                        .with_context(|| format!("{key}.command must be a string"))?,
                );
            }
        }
    }
    if commands.len() > 1 {
        bail!("hook contains multiple command fields; command is ambiguous");
    }
    Ok(commands.first().copied().unwrap_or_default().to_string())
}

fn normalize_command(command: &str) -> Result<String> {
    if command.len() > 32 * 1024 || command.contains('\0') {
        bail!("hook command is too large or contains NUL");
    }
    Ok(command.split_whitespace().collect::<Vec<_>>().join(" "))
}

fn dangerous_reason(command: &str, mode: &str) -> Option<&'static str> {
    let normalized = command.to_ascii_lowercase();
    for (needle, reason) in [
        ("rm -rf /", "blocking destructive root delete"),
        (" of=/dev/", "blocking raw device write"),
        ("mkfs", "blocking filesystem format"),
        ("shutdown", "blocking machine control command"),
        ("reboot", "blocking machine control command"),
        ("git reset --hard", "blocking destructive git reset"),
        ("git checkout --", "blocking destructive git checkout"),
    ] {
        if normalized.contains(needle) {
            return Some(reason);
        }
    }
    if (normalized.contains("curl") || normalized.contains("wget"))
        && (normalized.contains("| sh")
            || normalized.contains("| bash")
            || normalized.contains("| zsh"))
    {
        return Some("blocking download-pipe-shell");
    }
    if normalized.contains(".git/")
        && ![
            "git status",
            "git diff",
            "git log",
            "git show",
            "git rev-parse",
        ]
        .iter()
        .any(|allowed| normalized.contains(allowed))
    {
        return Some("direct .git mutation is blocked; use non-destructive git commands only");
    }
    if normalized.contains("west flash") {
        return if mode.starts_with("firmware") {
            Some("blocking unguarded firmware flash action")
        } else {
            Some("west flash requires firmware mode")
        };
    }
    if (normalized.contains("verify-firmware") || normalized.contains("firmware-build"))
        && !mode.starts_with("firmware")
    {
        return Some("firmware backend tooling requires firmware mode");
    }
    None
}

fn bounded_task_content(path: &Path, maximum: usize) -> String {
    let Ok(text) = std::fs::read_to_string(path) else {
        return String::new();
    };
    if text.contains(TASK_STUB_MARKER) || text.trim().is_empty() {
        return String::new();
    }
    let trimmed = text.trim();
    if trimmed.len() <= maximum {
        trimmed.to_string()
    } else {
        format!(
            "{}\n… [truncated at {maximum} bytes; read {} for the rest]",
            &trimmed[..trimmed.floor_char_boundary(maximum)],
            path.file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("task file")
        )
    }
}

fn emit_bounded(output: &str) -> Result<()> {
    if output.len() > MAX_HOOK_OUTPUT_BYTES {
        bail!("hook output exceeds {} bytes", MAX_HOOK_OUTPUT_BYTES);
    }
    if !output.is_empty() {
        println!("{output}");
    }
    Ok(())
}

fn hook_guard_dangerous(project: &Path, payload: &Value) -> Result<i32> {
    let command = match extract_command(payload).and_then(|command| normalize_command(&command)) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("BYO command rejected: {error:#}; blocking.");
            return Ok(2);
        }
    };
    if command.is_empty() {
        return Ok(0);
    }
    // Evaluate unconditional blocks even if a capsule/mode is unavailable. An
    // unrelated MCP configuration, skill or runtime-doctor failure is not a
    // reason to turn the denylist off.
    if let Some(reason) = dangerous_reason(&command, "firmware") {
        eprintln!("{reason}");
        return Ok(2);
    }
    let mode = match crate::project::guard_mode(project) {
        Ok(mode) => mode,
        Err(error) => {
            eprintln!("BYO guard cannot verify the project mode: {error:#}; blocking.");
            return Ok(2);
        }
    };
    if let Some(reason) = dangerous_reason(&command, &mode) {
        eprintln!("{reason}");
        return Ok(2);
    }
    Ok(0)
}

fn hook_precompact(project: &Path) -> Result<i32> {
    let handoff = project.join(".agent-workspace/HANDOFF.md");
    let plan = project.join(".agent-workspace/PLAN.md");
    let mut reminder = String::from(
        "Compact only at a verified slice boundary. Keep PLAN.md, HANDOFF.md, open questions, decisions, and the next command.",
    );
    if !handoff.is_file() {
        reminder.push_str(" Write HANDOFF.md before compaction.");
    }
    if plan.is_file() {
        reminder.push_str(" Confirm PLAN.md reflects the current milestone.");
    }
    emit_bounded(&reminder)?;
    Ok(0)
}

fn hook_sessionstart(project: &Path, payload: &Value) -> Result<i32> {
    let source = payload
        .get("source")
        .or_else(|| payload.get("trigger"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let plan_path = project.join(".agent-workspace/PLAN.md");
    let handoff_path = project.join(".agent-workspace/HANDOFF.md");
    let mode = crate::project::capsule_mode(project)?;
    let mut sections = Vec::new();
    if source != "startup" {
        let handoff = bounded_task_content(&handoff_path, HANDOFF_CAP);
        if !handoff.is_empty() {
            sections.push(format!(
                "--- HANDOFF.md (resume source of truth) ---\n{handoff}"
            ));
        }
        let plan = bounded_task_content(&plan_path, PLAN_CAP);
        if !plan.is_empty() {
            sections.push(format!("--- PLAN.md (head) ---\n{plan}"));
        }
    }
    if sections.is_empty() {
        if plan_path.is_file() {
            sections.push("Read .agent-workspace/PLAN.md before editing.".to_string());
        }
        if handoff_path.is_file() {
            sections.push(
                "Read .agent-workspace/HANDOFF.md; it is the resume source of truth.".to_string(),
            );
        }
    }
    sections.push(format!(
        "Current mode: {mode}. Load a mode-authorized workflow with `byo workflow guidance <skill>`."
    ));
    emit_bounded(&sections.join("\n\n"))?;
    Ok(0)
}

pub fn run_hook(project: &Path, hook_name: &str, paths: &ProductPaths) -> Result<i32> {
    let _project_lease = if hook_name != "guard-dangerous" {
        Some(crate::project::lease_project(project, paths)?)
    } else {
        None
    };
    let payload = match read_hook_payload() {
        Ok(payload) => payload,
        Err(error) if hook_name == "guard-dangerous" => {
            eprintln!("BYO hook input error: {error:#}; blocking to fail closed.");
            return Ok(2);
        }
        Err(error) => {
            eprintln!("BYO hook input error: {error:#}; continuing advisory hook.");
            return Ok(0);
        }
    };
    match hook_name {
        "guard-dangerous" => hook_guard_dangerous(project, &payload),
        "precompact-handoff" => hook_precompact(project),
        "sessionstart-resume" => hook_sessionstart(project, &payload),
        _ => bail!("unknown stable hook identifier: {hook_name}"),
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn review_guard_blocks_malformed_supported_command_fields() {
        let absent =
            std::env::temp_dir().join(format!("byo-review-absent-{:032x}", rand::random::<u128>()));
        for payload in [
            serde_json::json!({"tool_input": {"command": 42}}),
            serde_json::json!({"tool_input": {"command": null}}),
            serde_json::json!({"toolInput": {"command": ["rm -rf /"]}}),
            serde_json::json!({"command": {"text": "rm -rf /"}}),
            serde_json::json!({"input": {"command": false}}),
        ] {
            assert_eq!(
                hook_guard_dangerous(&absent, &payload).unwrap(),
                2,
                "malformed input was reported as successfully checked: {payload}"
            );
        }
        assert_eq!(
            hook_guard_dangerous(
                &absent,
                &serde_json::json!({"tool_input": {"command": "git reset --hard"}})
            )
            .unwrap(),
            2
        );
        assert_eq!(
            hook_guard_dangerous(
                &absent,
                &serde_json::json!({"tool_input": {"command": "git status"}})
            )
            .unwrap(),
            2,
            "a well-formed benign command still needs verified project authority"
        );
    }
    use super::*;
    #[test]
    fn guard_rejects_ambiguous_fields_and_keeps_supported_string_shapes() {
        for payload in [
            serde_json::json!({"command":"git status", "tool_input":{"command":"rm -rf /"}}),
            serde_json::json!({"input":{"command":"git status"}, "toolInput":{"command":"git status"}}),
            serde_json::json!({"tool_input":null}),
        ] {
            assert!(extract_command(&payload).is_err());
        }
        for payload in [
            serde_json::json!({"command":"git status"}),
            serde_json::json!({"tool_input":{"command":"git status"}}),
            serde_json::json!({"toolInput":{"command":"git status"}}),
            serde_json::json!({"input":{"command":"git status"}}),
        ] {
            assert_eq!(extract_command(&payload).unwrap(), "git status");
        }
        assert_eq!(
            extract_command(&serde_json::json!({"tool_input":{"path":"note.md"}})).unwrap(),
            ""
        );
        assert!(crate::project::parse_project_json::<Value>(
            br#"{"command":"rm -rf /","command":"git status"}"#
        )
        .is_err());
    }

    #[test]
    fn dangerous_guard_blocks_oversized_and_nul_commands_before_project_loading() {
        let absent =
            std::env::temp_dir().join(format!("byo-absent-{:032x}", rand::random::<u128>()));
        for command in ["x".repeat(33 * 1024), "git status\0rm -rf /".to_string()] {
            assert_eq!(
                hook_guard_dangerous(
                    &absent,
                    &serde_json::json!({"tool_input": {"command": command}})
                )
                .unwrap(),
                2
            );
        }
        assert_eq!(
            normalize_command("  git  status\n --short ").unwrap(),
            "git status --short"
        );
    }

    #[test]
    fn dangerous_patterns_and_mode_boundaries_are_deterministic() {
        assert!(dangerous_reason("rm -rf /", "software").is_some());
        assert!(dangerous_reason("west flash", "software").is_some());
        assert!(dangerous_reason("west flash", "firmware").is_some());
        assert!(dangerous_reason("git status --short", "software").is_none());
    }

    #[test]
    fn resource_identifiers_are_bounded() {
        assert!(valid_resource_id("verify-firmware-hil"));
        assert!(!valid_resource_id("../secret"));
        assert!(!valid_resource_id("Uppercase"));
    }

    #[test]
    fn manual_permission_arguments_are_closed_and_action_bound() {
        let request = parse_manual_permission_arguments(&[
            "--server-run-id".to_string(),
            "run-20270101T120000Z-0a1b2c3d".to_string(),
            "--action".to_string(),
            "mass-erase".to_string(),
            "--board-id".to_string(),
            "board-1".to_string(),
            "--policy-digest".to_string(),
            "a".repeat(64),
            "--binding-digest".to_string(),
            "b".repeat(64),
        ])
        .expect("valid manual-permission request");
        let expected_binding = "b".repeat(64);
        assert_eq!(request.server_run_id, "run-20270101T120000Z-0a1b2c3d");
        assert_eq!(request.action, "mass-erase");
        assert_eq!(request.board_id, "board-1");
        assert_eq!(request.policy_digest, "a".repeat(64));
        assert_eq!(
            request.binding_digest.as_deref(),
            Some(expected_binding.as_str())
        );

        let downgrade = |session: &[&str], policy: &str, extra: &[&str]| {
            let named = ["--action", "downgrade", "--board-id", "board-1"];
            let arguments: Vec<String> = [session, &named, &["--policy-digest", policy], extra]
                .concat()
                .into_iter()
                .map(String::from)
                .collect();
            parse_manual_permission_arguments(&arguments)
        };
        let (session, policy) = (["--server-run-id", "run-1"], "a".repeat(64));
        assert!(downgrade(&session, &policy, &[]).is_ok());
        let binding = "b".repeat(64);
        assert!(downgrade(&session, &policy, &["--binding-digest", &binding]).is_err());
        assert!(downgrade(&session, "not-a-digest", &[]).is_err());
        assert!(downgrade(&session, &policy, &["unexpected"]).is_err());

        // An approval belongs to one session, so the command never guesses which.
        let missing = downgrade(&[], &policy, &[]).unwrap_err().to_string();
        assert!(missing.contains("manual_permissions.server_run_id from get_capabilities"));
        for wrong in ["", "..", "../run-1", "run/1", "run 1"] {
            assert!(downgrade(&["--server-run-id", wrong], &policy, &[]).is_err());
        }
    }

    #[test]
    fn record_review_names_the_wrong_argument_and_what_it_accepts() {
        let unused = Path::new("unused-project");
        let missing = tool_record_review(unused, &[]).unwrap_err();
        let missing = missing.to_string();
        assert!(missing.contains("record-review needs --kind; usage: byo workflow tool"));
        let wrong_origin = "--kind diff --origin subagent --scope worktree --transcript -";
        let arguments: Vec<String> = wrong_origin.split(' ').map(String::from).collect();
        let wrong = tool_record_review(unused, &arguments).unwrap_err();
        let wrong = wrong.to_string();
        assert!(wrong.contains("--origin must be one of forked, fallback, cross-family"));
        assert!(wrong.contains("not `subagent`"));
        assert!(wrong.contains("--transcript <file|->"));
    }

    #[test]
    fn record_review_diff_says_the_project_needs_git() {
        let project =
            std::env::temp_dir().join(format!("byo-review-{:016x}", rand::random::<u64>()));
        std::fs::create_dir(&project).unwrap();
        let project = project.canonicalize().unwrap();
        std::fs::write(project.join("review.md"), "VERDICT: SHIP\n").unwrap();
        let request = "--kind diff --origin forked --scope staged --transcript review.md";
        let arguments: Vec<String> = request.split(' ').map(String::from).collect();
        let refused = tool_record_review(&project, &arguments).unwrap_err();
        let refused = refused.to_string();
        assert!(refused.contains("--kind diff needs the project to be a Git repository"));
        assert!(refused.contains("run `git init`"));
        assert!(refused.contains("Git said: fatal:"));
        std::fs::remove_dir_all(project).unwrap();
    }
}

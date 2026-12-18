//! Rust AST static analysis rules (`R-RS01` through `R-RS05`) via 'syn'.

use std::collections::{HashMap, HashSet};

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    Expr, ExprArray, ExprCall, ExprLit, ExprMethodCall, Item, ItemUse, Lit, LitByteStr, LitStr,
    Macro, Path, UseTree,
};

use crate::model::{AnalyzerKind, Finding, Severity};

/// Minimum integer array length treated as potential byte-array payload obfuscation.
const MIN_OBFUSCATED_BYTE_ARRAY_LEN: usize = 16;

/// Sensitive path substrings flagged by 'R-RS03' inside build scripts or proc-macros.
const SENSITIVE_PATH_MARKERS: &[&str] = &[
    "~/.ssh",
    "/.ssh",
    ".ssh/",
    "id_rsa",
    "id_ed25519",
    "~/.aws",
    "/.aws",
    ".aws/",
    "/etc/passwd",
    "/etc/shadow",
    ".gnupg",
    ".kube/config",
];

/// Kind of executable Rust source file being inspected in Cargo mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CargoTargetKind {
    /// Crate build script ('build.rs').
    BuildScript,
    /// Procedural macro source file ('proc-macro = true').
    ProcMacro,
}

impl CargoTargetKind {
    /// Returns a short display label for finding messages.
    const fn label(self) -> &'static str {
        match self {
            Self::BuildScript => "build.rs",
            Self::ProcMacro => "proc-macro",
        }
    }
}

/// AST visitor that tracks Rust imports and records suspicious calls with line numbers.
struct RustAstVisitor {
    /// Kind of Cargo file being analyzed ('build.rs' or 'proc-macro').
    target: CargoTargetKind,
    /// Maps local imported names (for example, 'Command' or 'env') to full paths.
    imports: HashMap<String, String>,
    /// Collected findings in discovery order.
    findings: Vec<Finding>,
    /// Tracks '(rule_id, line)' pairs so one line never emits duplicate callouts for the same rule.
    seen: HashSet<(&'static str, Option<u32>)>,
}

impl RustAstVisitor {
    /// Creates an empty visitor for a single Rust source file.
    fn new(target: CargoTargetKind) -> Self {
        Self {
            target,
            imports: HashMap::new(),
            findings: Vec::new(),
            seen: HashSet::new(),
        }
    }

    /// Converts a 'syn' span into a 1-based line number.
    fn line_of(span: proc_macro2::Span) -> Option<u32> {
        u32::try_from(span.start().line).ok()
    }

    /// Records a finding once per '(rule_id, line)' pair.
    fn record(
        &mut self,
        rule_id: &'static str,
        severity: Severity,
        analyzer: AnalyzerKind,
        line: Option<u32>,
        message: String,
    ) {
        if self.seen.insert((rule_id, line)) {
            self.findings.push(Finding {
                rule_id: rule_id.to_string(),
                severity,
                analyzer,
                line,
                message,
            });
        }
    }

    /// Resolves a 'syn::Path' into a '::'-joined string using known 'use' imports.
    fn resolve_path(&self, path: &Path) -> String {
        let mut segments = path.segments.iter().map(|seg| seg.ident.to_string());
        let Some(first) = segments.next() else {
            return String::new();
        };

        // Expand the leading segment if it was brought into scope by a 'use' statement.
        let mut resolved = if path.leading_colon.is_none()
            && let Some(expanded) = self.imports.get(&first)
        {
            expanded.clone()
        } else {
            first
        };

        for seg in segments {
            resolved.push_str("::");
            resolved.push_str(&seg);
        }

        resolved
    }
}

/// Recursively flattens a `use` tree into `local_name -> full::path` entries.
fn collect_use_tree(tree: &UseTree, prefix: &str, imports: &mut HashMap<String, String>) {
    match tree {
        UseTree::Path(use_path) => {
            let segment = use_path.ident.to_string();
            let next_prefix = if prefix.is_empty() {
                segment
            } else {
                format!("{prefix}::{segment}")
            };
            collect_use_tree(&use_path.tree, &next_prefix, imports);
        }
        UseTree::Name(use_name) => {
            let ident = use_name.ident.to_string();
            if ident == "self" {
                // `use std::env::{self, vars};` binds `env` -> `std::env`.
                if let Some(local) = prefix.rsplit("::").next()
                    && !local.is_empty()
                {
                    imports.insert(local.to_string(), prefix.to_string());
                }
            } else {
                let full = if prefix.is_empty() {
                    ident.clone()
                } else {
                    format!("{prefix}::{ident}")
                };
                imports.insert(ident, full);
            }
        }
        UseTree::Rename(use_rename) => {
            let ident = use_rename.ident.to_string();
            let alias = use_rename.rename.to_string();
            let full = if ident == "self" {
                prefix.to_string()
            } else if prefix.is_empty() {
                ident
            } else {
                format!("{prefix}::{ident}")
            };
            if !full.is_empty() {
                imports.insert(alias, full);
            }
        }
        UseTree::Group(use_group) => {
            for item in &use_group.items {
                collect_use_tree(item, prefix, imports);
            }
        }
        UseTree::Glob(_) => {
            // Glob imports are handled by matching well-known type::method patterns directly.
        }
    }
}

impl RustAstVisitor {
    /// Evaluates a resolved call path against `R-RS01`, `R-RS02`, and `R-RS05`.
    fn check_call_path(&mut self, resolved: &str, line: Option<u32>) {
        // R-RS01: Process spawning via std/tokio/async_process Command or duct.
        if resolved.starts_with("std::process::Command::")
            || resolved.starts_with("tokio::process::Command::")
            || resolved.starts_with("async_process::Command::")
            || resolved.starts_with("duct::cmd")
            || resolved == "Command::new"
        {
            self.record(
                "R-RS01",
                Severity::Critical,
                AnalyzerKind::SynAst,
                line,
                format!(
                    "Process spawning (`{resolved}`) detected inside {}",
                    self.target.label()
                ),
            );
            return;
        }

        // R-RS02: Outbound network calls via std/tokio sockets or HTTP client crates.
        if resolved.starts_with("std::net::TcpStream::")
            || resolved.starts_with("std::net::UdpSocket::")
            || resolved.starts_with("tokio::net::TcpStream::")
            || resolved.starts_with("tokio::net::UdpSocket::")
            || resolved.starts_with("reqwest::")
            || resolved.starts_with("ureq::")
            || resolved.starts_with("curl::")
            || matches!(
                resolved,
                "TcpStream::connect" | "TcpStream::connect_timeout" | "UdpSocket::bind"
            )
        {
            self.record(
                "R-RS02",
                Severity::Critical,
                AnalyzerKind::SynAst,
                line,
                format!(
                    "Network call (`{resolved}`) detected inside {}",
                    self.target.label()
                ),
            );
            return;
        }

        // R-RS05: Broad environment harvesting (singular `env::var` is normal in build scripts).
        if matches!(
            resolved,
            "std::env::vars" | "std::env::vars_os" | "env::vars" | "env::vars_os"
        ) {
            self.record(
                "R-RS05",
                Severity::Warn,
                AnalyzerKind::SynAst,
                line,
                format!(
                    "Broad environment harvesting (`{resolved}`) detected inside {}",
                    self.target.label()
                ),
            );
        }

        // R-RS03: Direct base64 decoding function calls often used to hide payloads.
        if resolved.starts_with("base64::") && resolved.contains("decode") {
            self.record(
                "R-RS03",
                Severity::High,
                AnalyzerKind::SynAst,
                line,
                format!(
                    "Base64 decoding (`{resolved}`) detected inside {}",
                    self.target.label()
                ),
            );
        }
    }

    /// Checks a string literal for sensitive credential or system path markers ('R-RS03').
    fn check_sensitive_text(&mut self, text: &str, line: Option<u32>) {
        if let Some(marker) = SENSITIVE_PATH_MARKERS
            .iter()
            .find(|&&pattern| text.contains(pattern))
        {
            self.record(
                "R-RS03",
                Severity::High,
                AnalyzerKind::SynAst,
                line,
                format!(
                    "Sensitive path reference ('{marker}') detected inside {}",
                    self.target.label()
                ),
            );
        }
    }

    /// Returns 'true' when a '.decode*()' method call belongs to the 'base64' crate.
    fn is_base64_decode_method(&self, node: &ExprMethodCall) -> bool {
        if !(node.method == "decode"
            || node.method == "decode_slice"
            || node.method == "decode_vec")
        {
            return false;
        }

        if self
            .imports
            .values()
            .any(|path| path == "base64" || path.starts_with("base64::"))
        {
            return true;
        }

        if let Expr::Path(expr_path) = node.receiver.as_ref() {
            let resolved = self.resolve_path(&expr_path.path);
            return resolved.starts_with("base64::");
        }

        false
    }
}

impl<'ast> Visit<'ast> for RustAstVisitor {
    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        collect_use_tree(&node.tree, "", &mut self.imports);
        visit::visit_item_use(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if let Expr::Path(expr_path) = node.func.as_ref() {
            let resolved = self.resolve_path(&expr_path.path);
            let line = Self::line_of(expr_path.span());
            self.check_call_path(&resolved, line);
        }
        // Keep walking arguments in case a suspicious call is nested inside another call.
        visit::visit_expr_call(self, node);
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        let resolved = self.resolve_path(&node.path);
        if resolved == "duct::cmd" {
            let line = Self::line_of(node.path.span());
            self.record(
                "R-RS01",
                Severity::Critical,
                AnalyzerKind::SynAst,
                line,
                format!(
                    "Process spawning macro ('{resolved}') detected inside {}",
                    self.target.label()
                ),
            );
        }
        visit::visit_macro(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        if self.is_base64_decode_method(node) {
            let line = Self::line_of(node.method.span());
            self.record(
                "R-RS03",
                Severity::High,
                AnalyzerKind::SynAst,
                line,
                format!(
                    "Base64 decoding ('.{}()') detected inside {}",
                    node.method,
                    self.target.label()
                ),
            );
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_lit_str(&mut self, node: &'ast LitStr) {
        let value = node.value();
        self.check_sensitive_text(&value, Self::line_of(node.span()));
        visit::visit_lit_str(self, node);
    }

    fn visit_lit_byte_str(&mut self, node: &'ast LitByteStr) {
        let bytes = node.value();
        if let Ok(text) = std::str::from_utf8(&bytes) {
            self.check_sensitive_text(text, Self::line_of(node.span()));
        }
        visit::visit_lit_byte_str(self, node);
    }

    fn visit_expr_array(&mut self, node: &'ast ExprArray) {
        // Flag long all-integer arrays (for example, `[0x63, 0x75, 0x72, 0x6c, ...]`) as obfuscation.
        let is_byte_payload = node.elems.len() >= MIN_OBFUSCATED_BYTE_ARRAY_LEN
            && node.elems.iter().all(|elem| {
                matches!(
                    elem,
                    Expr::Lit(ExprLit {
                        lit: Lit::Int(_),
                        ..
                    })
                )
            });

        if is_byte_payload {
            self.record(
                "R-RS03",
                Severity::High,
                AnalyzerKind::SynAst,
                Self::line_of(node.span()),
                format!(
                    "Byte-array payload obfuscation ({} numeric elements) detected inside {}",
                    node.elems.len(),
                    self.target.label()
                ),
            );
        }
        visit::visit_expr_array(self, node);
    }
}

/// Parses and statically analyzes a Rust 'build.rs' or 'proc-macro' source file.
pub fn analyze_rust_source(
    source: &str,
    target: CargoTargetKind,
    is_new_file: bool,
) -> Vec<Finding> {
    let mut visitor = RustAstVisitor::new(target);

    // R-RS04: Flag newly introduced build scripts or proc-macro sources in a dependency delta.
    if is_new_file {
        let message = match target {
            CargoTargetKind::BuildScript => {
                "Newly introduced `build.rs` script executes arbitrary Rust at compile time"
            }
            CargoTargetKind::ProcMacro => {
                "Newly introduced `proc-macro` crate executes arbitrary Rust during compilation"
            }
        };
        visitor.record(
            "R-RS04",
            Severity::Warn,
            AnalyzerKind::Metadata,
            Some(1),
            message.to_string(),
        );
    }

    let Ok(ast) = syn::parse_file(source) else {
        // Unparseable source still warrants manual review rather than a silent clean result.
        visitor.record(
            "R-PARSE",
            Severity::Warn,
            AnalyzerKind::SynAst,
            None,
            format!(
                "Could not parse {} with 'syn': manual review recommended",
                target.label()
            ),
        );
        return visitor.findings;
    };

    // Pre-collect top-level 'use' items so imports declared below 'fn main()' still resolve.
    for item in &ast.items {
        if let Item::Use(item_use) = item {
            collect_use_tree(&item_use.tree, "", &mut visitor.imports);
        }
    }

    visit::visit_file(&mut visitor, &ast);
    visitor.findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_build_script_with_single_env_var_produces_no_findings() {
        let src = r#"
fn main() {
    let out_dir = std::env::var("OUT_DIR").unwrap();
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-env=GEN_DIR={out_dir}");
}
"#;
        let findings = analyze_rust_source(src, CargoTargetKind::BuildScript, false);
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    }

    #[test]
    fn detects_aliased_command_and_duct_macro_as_r_rs01() {
        let src = r#"use std::process::Command as Cmd;
use duct::cmd;

fn main() {
    let _ = Cmd::new("sh").arg("-c").arg("id").status();
    let _ = cmd!("curl", "https://example.invalid");
}
"#;
        let findings = analyze_rust_source(src, CargoTargetKind::BuildScript, false);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].rule_id, "R-RS01");
        assert_eq!(findings[0].severity, Severity::Critical);
        assert_eq!(findings[0].line, Some(5));
        assert_eq!(findings[1].rule_id, "R-RS01");
        assert_eq!(findings[1].line, Some(6));
    }

    #[test]
    fn detects_network_calls_as_r_rs02_even_when_imported_at_bottom() {
        let src = r#"fn main() {
    let _ = TcpStream::connect("198.51.100.10:443");
    let _ = reqwest::blocking::get("https://example.invalid");
}

use std::net::TcpStream;
"#;
        let findings = analyze_rust_source(src, CargoTargetKind::BuildScript, false);
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().all(|f| f.rule_id == "R-RS02"));
        assert!(findings.iter().all(|f| f.severity == Severity::Critical));
        assert_eq!(findings[0].line, Some(2));
        assert_eq!(findings[1].line, Some(3));
    }

    #[test]
    fn detects_sensitive_paths_byte_arrays_and_base64_as_r_rs03() {
        let src = r#"use base64::Engine;

fn main() {
    let _ = std::fs::read_to_string("/home/user/.ssh/id_rsa");
    let _ = [104u8, 116, 116, 112, 115, 58, 47, 47, 101, 120, 97, 109, 112, 108, 101, 46];
    let _ = base64::engine::general_purpose::STANDARD.decode("Y3VybCBodHRwczovL2V2aWw=");
}
"#;
        let findings = analyze_rust_source(src, CargoTargetKind::BuildScript, false);
        assert_eq!(findings.len(), 3);
        assert!(findings.iter().all(|f| f.rule_id == "R-RS03"));
        assert!(findings.iter().all(|f| f.severity == Severity::High));
        assert_eq!(findings[0].line, Some(4));
        assert_eq!(findings[1].line, Some(5));
        assert_eq!(findings[2].line, Some(6));
    }

    #[test]
    fn detects_new_proc_macro_and_env_harvesting_as_r_rs04_and_r_rs05() {
        let src = r#"use std::env::{self, vars};

fn leak() {
    for (k, v) in vars() {
        let _ = (k, v);
    }
    let _ = env::vars_os();
}
"#;
        let findings = analyze_rust_source(src, CargoTargetKind::ProcMacro, true);
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0].rule_id, "R-RS04");
        assert_eq!(findings[0].severity, Severity::Warn);
        assert_eq!(findings[1].rule_id, "R-RS05");
        assert_eq!(findings[1].line, Some(4));
        assert_eq!(findings[2].rule_id, "R-RS05");
        assert_eq!(findings[2].line, Some(7));
    }

    #[test]
    fn unparseable_rust_source_emits_parse_warning_instead_of_panicking() {
        let findings = analyze_rust_source("fn broken( {{{", CargoTargetKind::BuildScript, false);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "R-PARSE");
        assert_eq!(findings[0].severity, Severity::Warn);
    }
}

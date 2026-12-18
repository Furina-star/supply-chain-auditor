//! Rust AST static analysis rules (`R-RS01` through `R-RS05`) via 'syn'.

use std::collections::{HashMap, HashSet};

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Expr, ExprCall, Item, ItemUse, Path, UseTree};

use crate::model::{AnalyzerKind, Finding, Severity};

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

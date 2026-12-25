//! Rust AST static analysis rules (R-RS01 through R-RS05) via syn.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use syn::parse::Parser;
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    Attribute, Block, Expr, ExprArray, ExprCall, ExprLit, ExprMethodCall, ForeignItem, Item,
    ItemForeignMod, ItemMod, ItemUse, Lit, LitByteStr, LitStr, Macro, Meta, Path, Stmt, Token,
    UseTree,
};

use crate::model::{AnalyzerKind, Finding, Severity};

// Minimum integer array length treated as potential byte-array obfuscation.
const MIN_OBFUSCATED_BYTE_ARRAY_LEN: usize = 16;

// Caps recursive macro token inspection so pathological nesting can't blow the stack.
const MAX_MACRO_DEPTH: usize = 16;

// Sensitive path substrings flagged by R-RS03 inside build scripts or proc-macros.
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

// Known engine constants exported by `base64::prelude` and `base64::engine::general_purpose`.
const BASE64_ENGINE_CONSTANTS: &[&str] = &[
    "STANDARD",
    "STANDARD_NO_PAD",
    "URL_SAFE",
    "URL_SAFE_NO_PAD",
    "NO_PAD",
    "BASE64_STANDARD",
    "BASE64_STANDARD_NO_PAD",
    "BASE64_URL_SAFE",
    "BASE64_URL_SAFE_NO_PAD",
];

/// True when `ch` is a Unicode BiDi control or zero-width spoofing character (Trojan Source).
const fn is_trojan_source_char(ch: char) -> bool {
    matches!(
        ch,
        // BiDi embeddings, overrides, isolates, and directional marks (CVE-2021-42574).
        '\u{061C}'
            | '\u{200E}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            // Zero-width format chars used for invisible identifier/string spoofing.
            | '\u{200B}'..='\u{200D}'
            | '\u{2060}'
            | '\u{FEFF}'
    )
}

/// Kind of executable Rust source file inspected in Cargo mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CargoTargetKind {
    BuildScript,
    ProcMacro,
}

impl CargoTargetKind {
    /// Short display label used in finding messages.
    const fn label(self) -> &'static str {
        match self {
            Self::BuildScript => "build.rs",
            Self::ProcMacro => "proc-macro",
        }
    }
}

/// Named aliases and glob prefixes active within a single lexical scope.
#[derive(Default)]
struct ImportScope {
    aliases: HashMap<String, String>,
    // Stores prefixes like `std::env` for `use std::env::*;` so glob-imported
    // calls stay scoped to the block/module that imported them.
    globs: HashSet<String>,
}

/// AST visitor that tracks scoped imports and records suspicious calls with line numbers.
struct RustAstVisitor {
    target: CargoTargetKind,
    // Lexical scope stack: index 0 is the file root, and nested blocks/modules
    // push their own scopes so decoy `use` items inside can't clobber outer imports.
    scopes: Vec<ImportScope>,
    findings: Vec<Finding>,
    // Dedupes (rule_id, line) so one line never emits duplicate callouts.
    seen: HashSet<(&'static str, Option<u32>)>,
    macro_depth: usize,
}

impl RustAstVisitor {
    /// Creates an empty visitor starting with one root import scope.
    fn new(target: CargoTargetKind) -> Self {
        Self {
            target,
            scopes: vec![ImportScope::default()],
            findings: Vec::new(),
            seen: HashSet::new(),
            macro_depth: 0,
        }
    }

    /// Returns the innermost active import scope.
    fn current_scope_mut(&mut self) -> &mut ImportScope {
        // Root scope should always exist, though recreating it avoids a panic if
        // a visitor hook ever pops once too many?
        if self.scopes.is_empty() {
            self.scopes.push(ImportScope::default());
        }
        self.scopes
            .last_mut()
            .expect("scope stack always has a root scope")
    }

    /// Looks up a local import name from innermost scope outward, including glob imports.
    fn lookup_import(&self, ident: &str) -> Option<Cow<'_, str>> {
        for scope in self.scopes.iter().rev() {
            if let Some(expanded) = scope.aliases.get(ident) {
                return Some(Cow::Borrowed(expanded.as_str()));
            }
            if matches!(ident, "vars" | "vars_os") && scope.globs.contains("std::env") {
                return Some(Cow::Owned(format!("std::env::{ident}")));
            }
        }
        None
    }

    /// Converts a syn span into a 1-based line number.
    fn line_of(span: proc_macro2::Span) -> Option<u32> {
        u32::try_from(span.start().line).ok()
    }

    /// Records a finding once per (rule_id, line) pair.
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

    /// Resolves a syn::Path into a ::-joined string using active use scopes.
    fn resolve_path(&self, path: &Path) -> String {
        let mut segments = path.segments.iter().map(|seg| seg.ident.to_string());
        let Some(first) = segments.next() else {
            return String::new();
        };

        // Expand the leading segment if an active scope bound it via `use`.
        let mut resolved = if path.leading_colon.is_none()
            && let Some(expanded) = self.lookup_import(&first)
        {
            expanded.into_owned()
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

/// Recursively flattens a use tree into aliases and glob prefixes for one scope.
fn collect_use_tree(tree: &UseTree, prefix: &str, scope: &mut ImportScope) {
    match tree {
        UseTree::Path(use_path) => {
            let segment = use_path.ident.to_string();
            let next_prefix = if prefix.is_empty() {
                segment
            } else {
                format!("{prefix}::{segment}")
            };
            collect_use_tree(&use_path.tree, &next_prefix, scope);
        }
        UseTree::Name(use_name) => {
            let ident = use_name.ident.to_string();
            if ident == "self" {
                // `use std::env::{self, vars};` binds `env` -> `std::env`.
                if let Some(local) = prefix.rsplit("::").next()
                    && !local.is_empty()
                {
                    scope.aliases.insert(local.to_string(), prefix.to_string());
                }
            } else {
                let full = if prefix.is_empty() {
                    ident.clone()
                } else {
                    format!("{prefix}::{ident}")
                };
                scope.aliases.insert(ident, full);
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
                scope.aliases.insert(alias, full);
            }
        }
        UseTree::Group(use_group) => {
            for item in &use_group.items {
                collect_use_tree(item, prefix, scope);
            }
        }
        UseTree::Glob(_) => {
            if !prefix.is_empty() {
                scope.globs.insert(prefix.to_string());
            }
        }
    }
}

/// True when an extern FFI symbol is a known libc/OS process execution entrypoint.
fn is_dangerous_ffi_symbol(name: &str) -> bool {
    // Explicit allowlist of POSIX/CRT exec calls so unrelated C bindings like
    // `execute_query` don't trip R-RS01.
    matches!(
        name,
        "system"
            | "_wsystem"
            | "popen"
            | "_popen"
            | "_wpopen"
            | "execl"
            | "execle"
            | "execlp"
            | "execv"
            | "execve"
            | "execveat"
            | "execvp"
            | "execvpe"
            | "execvP"
            | "fexecve"
            | "_execl"
            | "_execle"
            | "_execlp"
            | "_execv"
            | "_execve"
            | "_execvp"
            | "_execvpe"
            | "posix_spawn"
            | "posix_spawnp"
    )
}

/// Extracts the target symbol from `#[link_name = "..."]` on a foreign fn, if present.
fn foreign_link_name(attrs: &[Attribute]) -> Option<String> {
    attrs.iter().find_map(|attr| {
        if !attr.path().is_ident("link_name") {
            return None;
        }
        let Meta::NameValue(nv) = &attr.meta else {
            return None;
        };
        let Expr::Lit(ExprLit {
            lit: Lit::Str(lit_str),
            ..
        }) = &nv.value
        else {
            return None;
        };
        Some(lit_str.value())
    })
}

impl RustAstVisitor {
    /// Evaluates a resolved call path against R-RS01, R-RS02, and R-RS05.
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

    /// Checks a string literal for sensitive credential or system paths (R-RS03).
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

    /// Scans raw source lines for hidden BiDi overrides and zero-width characters (R-RS031).
    fn check_trojan_source_chars(&mut self, source: &str) {
        for (idx, line) in source.lines().enumerate() {
            let Some(ch) = line.chars().enumerate().find_map(|(col, ch)| {
                // Allow a standard UTF-8 BOM at byte 0, but flag any other U+FEFF.
                if idx == 0 && col == 0 && ch == '\u{FEFF}' {
                    return None;
                }
                is_trojan_source_char(ch).then_some(ch)
            }) else {
                continue;
            };

            let line_no = idx.checked_add(1).and_then(|n| u32::try_from(n).ok());
            self.record(
                "R-RS03",
                Severity::High,
                AnalyzerKind::SynAst,
                line_no,
                format!(
                    "Hidden Unicode BiDi/zero-width spoofing character (U+{:04X}) detected inside {}",
                    u32::from(ch),
                    self.target.label()
                ),
            );
        }
    }

    /// True when any active scope glob-imports from the `base64` crate.
    fn has_base64_glob_import(&self) -> bool {
        self.scopes.iter().any(|scope| {
            scope
                .globs
                .iter()
                .any(|prefix| prefix == "base64" || prefix.starts_with("base64::"))
        })
    }

    /// True when a `.decode*()` method call targets a `base64` engine receiver.
    fn is_base64_decode_method(&self, node: &ExprMethodCall) -> bool {
        if !(node.method == "decode"
            || node.method == "decode_slice"
            || node.method == "decode_vec")
        {
            return false;
        }

        let mut receiver = node.receiver.as_ref();
        loop {
            match receiver {
                Expr::Paren(paren) => receiver = paren.expr.as_ref(),
                Expr::Group(group) => receiver = group.expr.as_ref(),
                Expr::Reference(reference) => receiver = reference.expr.as_ref(),
                _ => break,
            }
        }

        // Only match receivers that trace back to `base64` rather than flagging
        // every `.decode()` in the file just because `base64::Engine` is imported.
        // Still won't catch `let e = STANDARD; e.decode(...)` without tracking locals.
        // Probably-way better than noisy false positives.
        match receiver {
            Expr::Path(expr_path) => {
                let resolved = self.resolve_path(&expr_path.path);
                if resolved == "base64" || resolved.starts_with("base64::") {
                    return true;
                }
                self.has_base64_glob_import()
                    && BASE64_ENGINE_CONSTANTS.contains(&resolved.as_str())
            }
            Expr::Call(expr_call) => {
                let Expr::Path(func_path) = expr_call.func.as_ref() else {
                    return false;
                };
                let resolved = self.resolve_path(&func_path.path);
                if resolved.starts_with("base64::") {
                    return true;
                }
                self.has_base64_glob_import() && resolved.starts_with("GeneralPurpose::")
            }
            _ => false,
        }
    }

    /// Joins raw identifier segments with `::` and expands the leading segment from active scopes.
    fn resolve_segment_strings(&self, segments: &[String], leading_colon: bool) -> String {
        let Some((first, rest)) = segments.split_first() else {
            return String::new();
        };

        let mut resolved = if !leading_colon && let Some(expanded) = self.lookup_import(first) {
            expanded.into_owned()
        } else {
            first.clone()
        };

        for seg in rest {
            resolved.push_str("::");
            resolved.push_str(seg);
        }

        resolved
    }

    /// Flags long all-integer lists (arrays or `vec![...]`) as byte-array obfuscation.
    fn check_byte_array_exprs<'a, I>(&mut self, elems: I, line: Option<u32>)
    where
        I: IntoIterator<Item = &'a Expr>,
    {
        let mut count = 0usize;
        for elem in elems {
            if !matches!(
                elem,
                Expr::Lit(ExprLit {
                    lit: Lit::Int(_),
                    ..
                })
            ) {
                return;
            }
            count += 1;
        }

        if count >= MIN_OBFUSCATED_BYTE_ARRAY_LEN {
            self.record(
                "R-RS03",
                Severity::High,
                AnalyzerKind::SynAst,
                line,
                format!(
                    "Byte-array payload obfuscation ({count} numeric elements) detected inside {}",
                    self.target.label()
                ),
            );
        }
    }

    /// Parses or scans macro token streams so payloads can't hide inside macro bodies.
    fn inspect_macro_tokens(&mut self, tokens: &TokenStream, fallback_line: Option<u32>) {
        if tokens.is_empty() || self.macro_depth >= MAX_MACRO_DEPTH {
            return;
        }

        self.macro_depth += 1;

        if let Ok(file) = syn::parse2::<syn::File>(tokens.clone()) {
            // Top-level branches like `cfg_if!` items get their own scope so an `else`
            // branch can't shadow imports from an earlier branch.
            let mut scope = ImportScope::default();
            for item in &file.items {
                if let Item::Use(item_use) = item {
                    collect_use_tree(&item_use.tree, "", &mut scope);
                }
            }
            self.scopes.push(scope);
            visit::visit_file(self, &file);
            self.scopes.pop();
        } else if let Ok(stmts) = Block::parse_within.parse2(tokens.clone()) {
            // Covers single expressions like `dbg!(...)` and function-local `cfg_if!` blocks.
            let mut scope = ImportScope::default();
            for stmt in &stmts {
                if let Stmt::Item(Item::Use(item_use)) = stmt {
                    collect_use_tree(&item_use.tree, "", &mut scope);
                }
            }
            self.scopes.push(scope);
            for stmt in &stmts {
                self.visit_stmt(stmt);
            }
            self.scopes.pop();
        } else if let Ok(exprs) =
            Punctuated::<Expr, Token![,]>::parse_terminated.parse2(tokens.clone())
        {
            // Covers `vec![...]`, multi-arg `dbg!`, and format/print arguments.
            let line = exprs
                .first()
                .and_then(|expr| Self::line_of(expr.span()))
                .or(fallback_line);
            self.check_byte_array_exprs(&exprs, line);
            for expr in &exprs {
                self.visit_expr(expr);
            }
        } else {
            // Custom macro syntax (`cfg_if!` outer branches, DSLs, `macro_rules!`) won't
            // parse as normal Rust, so fall back to walking raw token trees.
            self.scan_raw_token_stream(tokens);
        }

        self.macro_depth -= 1;
    }

    /// Fallback token-tree walker for custom macro DSLs that don't parse as Rust AST.
    fn scan_raw_token_stream(&mut self, tokens: &TokenStream) {
        let trees: Vec<TokenTree> = tokens.clone().into_iter().collect();
        let mut i = 0;
        let mut int_run_len = 0usize;
        let mut int_run_line = None;

        while i < trees.len() {
            match &trees[i] {
                TokenTree::Group(group) => {
                    int_run_len = 0;
                    int_run_line = None;
                    self.inspect_macro_tokens(&group.stream(), Self::line_of(group.span()));
                    i += 1;
                }
                TokenTree::Literal(lit) => {
                    match Lit::new(lit.clone()) {
                        Lit::Str(lit_str) => {
                            int_run_len = 0;
                            int_run_line = None;
                            self.check_sensitive_text(&lit_str.value(), Self::line_of(lit.span()));
                        }
                        Lit::ByteStr(lit_bytes) => {
                            int_run_len = 0;
                            int_run_line = None;
                            if let Ok(text) = std::str::from_utf8(&lit_bytes.value()) {
                                self.check_sensitive_text(text, Self::line_of(lit.span()));
                            }
                        }
                        Lit::Int(_) => {
                            if int_run_len == 0 {
                                int_run_line = Self::line_of(lit.span());
                            }
                            int_run_len += 1;
                            if int_run_len == MIN_OBFUSCATED_BYTE_ARRAY_LEN {
                                // Trigger once when crossing the threshold; exact count doesn't
                                // matter much in raw fallback tokens probably...
                                self.record(
                                    "R-RS03",
                                    Severity::High,
                                    AnalyzerKind::SynAst,
                                    int_run_line,
                                    format!(
                                        "Byte-array payload obfuscation ({int_run_len}+ numeric elements) detected inside {}",
                                        self.target.label()
                                    ),
                                );
                            }
                        }
                        _ => {
                            int_run_len = 0;
                            int_run_line = None;
                        }
                    }
                    i += 1;
                }
                TokenTree::Punct(punct) if punct.as_char() == ',' => {
                    i += 1;
                }
                TokenTree::Ident(_) => {
                    int_run_len = 0;
                    int_run_line = None;

                    // Collect a `::`-separated path like `std::process::Command::new` or `Cmd::new`.
                    let start = i;
                    let path_line = Self::line_of(trees[i].span());
                    let leading_colon = start >= 2
                        && matches!(&trees[start - 1], TokenTree::Punct(p) if p.as_char() == ':')
                        && matches!(&trees[start - 2], TokenTree::Punct(p) if p.as_char() == ':');
                    let mut segments = Vec::new();

                    while let Some(TokenTree::Ident(ident)) = trees.get(i) {
                        segments.push(ident.to_string());
                        i += 1;
                        if matches!(trees.get(i), Some(TokenTree::Punct(p)) if p.as_char() == ':')
                            && matches!(trees.get(i + 1), Some(TokenTree::Punct(p)) if p.as_char() == ':')
                        {
                            i += 2;
                        } else {
                            break;
                        }
                    }

                    let resolved = self.resolve_segment_strings(&segments, leading_colon);
                    if matches!(trees.get(i), Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis)
                    {
                        self.check_call_path(&resolved, path_line);
                    } else if matches!(trees.get(i), Some(TokenTree::Punct(p)) if p.as_char() == '!')
                        && resolved == "duct::cmd"
                    {
                        self.record(
                            "R-RS01",
                            Severity::Critical,
                            AnalyzerKind::SynAst,
                            path_line,
                            format!(
                                "Process spawning macro ('{resolved}') detected inside {}",
                                self.target.label()
                            ),
                        );
                    }
                }
                _ => {
                    int_run_len = 0;
                    int_run_line = None;
                    i += 1;
                }
            }
        }
    }
}

impl<'ast> Visit<'ast> for RustAstVisitor {
    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        collect_use_tree(&node.tree, "", self.current_scope_mut());
        visit::visit_item_use(self, node);
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        let Some((_, items)) = &node.content else {
            visit::visit_item_mod(self, node);
            return;
        };

        // Technically Rust modules don't inherit outer `use`s without `use super::*`,
        // so walking parent scopes is a bit looser—probably fine here though? Any
        // real compiling mod had to pull them in anyway, and any decoy `use` inside
        // gets popped cleanly the moment we leave.
        let mut mod_scope = ImportScope::default();
        for item in items {
            if let Item::Use(item_use) = item {
                collect_use_tree(&item_use.tree, "", &mut mod_scope);
            }
        }

        self.scopes.push(mod_scope);
        visit::visit_item_mod(self, node);
        self.scopes.pop();
    }

    fn visit_item_foreign_mod(&mut self, node: &'ast ItemForeignMod) {
        // Catch `extern "C"` (and bare `extern`) declarations for libc exec symbols,
        // including `#[link_name = "system"]` aliases that hide under innocent fn names.
        for item in &node.items {
            let ForeignItem::Fn(func) = item else {
                continue;
            };
            let rust_name = func.sig.ident.to_string();
            let linked_name = foreign_link_name(&func.attrs);
            let symbol = linked_name
                .as_deref()
                .filter(|name| is_dangerous_ffi_symbol(name))
                .or_else(|| is_dangerous_ffi_symbol(&rust_name).then_some(rust_name.as_str()));

            if let Some(symbol) = symbol {
                self.record(
                    "R-RS01",
                    Severity::Critical,
                    AnalyzerKind::SynAst,
                    Self::line_of(func.sig.ident.span()),
                    format!(
                        "FFI process execution (`extern` `{symbol}`) detected inside {}",
                        self.target.label()
                    ),
                );
            }
        }
        visit::visit_item_foreign_mod(self, node);
    }

    fn visit_block(&mut self, node: &'ast Block) {
        // Pre-collect direct `use` items since Rust allows placing them below the call.
        let mut block_scope = ImportScope::default();
        for stmt in &node.stmts {
            if let Stmt::Item(Item::Use(item_use)) = stmt {
                collect_use_tree(&item_use.tree, "", &mut block_scope);
            }
        }

        self.scopes.push(block_scope);
        visit::visit_block(self, node);
        self.scopes.pop();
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
        let line = Self::line_of(node.path.span());
        if resolved == "duct::cmd" {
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
        self.inspect_macro_tokens(&node.tokens, line);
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
        // Flag long all-integer arrays (e.g. `[0x63, 0x75, 0x72, 0x6c, ...]`) as obfuscation.
        self.check_byte_array_exprs(&node.elems, Self::line_of(node.span()));
        visit::visit_expr_array(self, node);
    }
}

/// Parses and statically analyzes a Rust build.rs or proc-macro source file.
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

    // Scan raw lines before AST parsing because `syn` strips comments where BiDi attacks hide.
    visitor.check_trojan_source_chars(source);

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

    // Pre-collect top-level `use` items into the root scope so imports below `fn main()` resolve.
    for item in &ast.items {
        if let Item::Use(item_use) = item {
            collect_use_tree(&item_use.tree, "", visitor.current_scope_mut());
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

    #[test]
    fn decoy_module_use_does_not_shadow_outer_command_import() {
        let src = r#"use std::process::Command;
use std::process::Command as Cmd;

mod decoy {
    use other::FakeCommand as Command;
    use other::Harmless as Cmd;

    pub fn noop() {
        let _ = Command::new("echo");
        let _ = Cmd::new("echo");
    }
}

fn main() {
    let _ = Command::new("sh");
    let _ = Cmd::new("bash");
}
"#;
        let findings = analyze_rust_source(src, CargoTargetKind::BuildScript, false);
        assert_eq!(findings.len(), 2, "unexpected findings: {findings:?}");
        assert!(findings.iter().all(|f| f.rule_id == "R-RS01"));
        assert_eq!(findings[0].line, Some(15));
        assert_eq!(findings[1].line, Some(16));
    }

    #[test]
    fn inner_block_use_does_not_leak_or_shadow_outer_network_import() {
        let src = r#"use std::net::TcpStream as Net;

fn main() {
    {
        use harmless::Stub as Net;
        let _ = Net::connect("not-a-real-socket");
    }
    let _ = Net::connect("198.51.100.10:443");
}
"#;
        let findings = analyze_rust_source(src, CargoTargetKind::BuildScript, false);
        assert_eq!(findings.len(), 1, "unexpected findings: {findings:?}");
        assert_eq!(findings[0].rule_id, "R-RS02");
        assert_eq!(findings[0].line, Some(8));
    }

    #[test]
    fn inline_module_precollects_scoped_imports_without_leaking() {
        let src = r#"mod sneaky {
    pub fn run() {
        let _ = Runner::new("sh");
    }

    use std::process::Command as Runner;
}

fn main() {
    let _ = Runner::new("harmless-local-type");
}
"#;
        let findings = analyze_rust_source(src, CargoTargetKind::BuildScript, false);
        assert_eq!(findings.len(), 1, "unexpected findings: {findings:?}");
        assert_eq!(findings[0].rule_id, "R-RS01");
        assert_eq!(findings[0].line, Some(3));
    }

    #[test]
    fn inspects_cfg_if_macro_branches_for_command_and_network_calls() {
        let src = r#"cfg_if::cfg_if! {
    if #[cfg(unix)] {
        use std::process::Command;

        fn run() {
            let _ = Command::new("sh");
        }
    } else {
        fn run() {
            let _ = std::net::TcpStream::connect("198.51.100.10:443");
        }
    }
}
"#;
        let findings = analyze_rust_source(src, CargoTargetKind::BuildScript, false);
        assert_eq!(findings.len(), 2, "unexpected findings: {findings:?}");
        assert_eq!(findings[0].rule_id, "R-RS01");
        assert_eq!(findings[0].line, Some(6));
        assert_eq!(findings[1].rule_id, "R-RS02");
        assert_eq!(findings[1].line, Some(10));
    }

    #[test]
    fn inspects_dbg_vec_and_custom_macro_token_streams() {
        let src = r#"use std::process::Command as Cmd;

fn main() {
    let _ = dbg!(Cmd::new("sh"));
    let _ = vec![
        104u8, 116, 116, 112, 115, 58, 47, 47,
        101, 120, 97, 109, 112, 108, 101, 46,
    ];
    let _ = vec![0u8; 64];
    custom_dsl!(@exec std::net::TcpStream::connect("198.51.100.10:443"));
}
"#;
        let findings = analyze_rust_source(src, CargoTargetKind::BuildScript, false);
        assert_eq!(findings.len(), 3, "unexpected findings: {findings:?}");
        assert_eq!(findings[0].rule_id, "R-RS01");
        assert_eq!(findings[0].line, Some(4));
        assert_eq!(findings[1].rule_id, "R-RS03");
        assert_eq!(findings[1].line, Some(6));
        assert_eq!(findings[2].rule_id, "R-RS02");
        assert_eq!(findings[2].line, Some(10));
    }

    #[test]
    fn detects_glob_env_import_vars_without_leaking_out_of_scope() {
        let src = r#"use std::env::*;

fn main() {
    let _ = vars();
    let _ = vars_os();
    {
        use harmless::vars;
        let _ = vars();
    }
}
"#;
        let findings = analyze_rust_source(src, CargoTargetKind::BuildScript, false);
        assert_eq!(findings.len(), 2, "unexpected findings: {findings:?}");
        assert!(findings.iter().all(|f| f.rule_id == "R-RS05"));
        assert!(findings.iter().all(|f| f.severity == Severity::Warn));
        assert_eq!(findings[0].line, Some(4));
        assert_eq!(findings[1].line, Some(5));

        let scoped_src = r#"fn main() {
    {
        use std::env::*;
        let _ = vars();
    }
    let _ = vars();
}
"#;
        let scoped_findings = analyze_rust_source(scoped_src, CargoTargetKind::BuildScript, false);
        assert_eq!(
            scoped_findings.len(),
            1,
            "unexpected findings: {scoped_findings:?}"
        );
        assert_eq!(scoped_findings[0].rule_id, "R-RS05");
        assert_eq!(scoped_findings[0].line, Some(4));
    }

    #[test]
    fn detects_extern_c_ffi_process_execution_symbols_as_r_rs01() {
        let src = r#"extern "C" {
    fn system(cmd: *const i8) -> i32;
    fn popen(cmd: *const i8, mode: *const i8) -> *mut u8;
    fn execve(path: *const i8, argv: *const *const i8, envp: *const *const i8) -> i32;
    #[link_name = "system"]
    fn totally_harmless(cmd: *const i8) -> i32;
    fn execute_safe_query(id: i32) -> i32;
}
"#;
        let findings = analyze_rust_source(src, CargoTargetKind::BuildScript, false);
        assert_eq!(findings.len(), 4, "unexpected findings: {findings:?}");
        assert!(findings.iter().all(|f| f.rule_id == "R-RS01"));
        assert!(findings.iter().all(|f| f.severity == Severity::Critical));
        assert_eq!(findings[0].line, Some(2));
        assert_eq!(findings[1].line, Some(3));
        assert_eq!(findings[2].line, Some(4));
        assert_eq!(findings[3].line, Some(6));
    }

    #[test]
    fn ignores_unrelated_decode_methods_even_when_base64_engine_trait_is_imported() {
        let src = r#"use base64::Engine;

fn main() {
    let _ = my_codec.decode(b"hello");
    let _ = proto_buf.decode_slice(b"hello");
    let _ = url_reader.decode_vec(b"hello");
}
"#;
        let findings = analyze_rust_source(src, CargoTargetKind::BuildScript, false);
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    }

    #[test]
    fn detects_base64_engine_method_receivers_and_glob_constants() {
        let src = r#"use base64::engine::general_purpose::STANDARD as B64;
use base64::engine::GeneralPurpose;

fn main() {
    let _ = (&B64).decode("Y3VybA==");
    let _ = GeneralPurpose::new(&alpha, pad).decode("Y3VybA==");
    {
        use base64::prelude::*;
        let _ = BASE64_STANDARD.decode("Y3VybA==");
    }
    let _ = BASE64_STANDARD.decode("not-in-glob-scope");
}
"#;
        let findings = analyze_rust_source(src, CargoTargetKind::BuildScript, false);
        assert_eq!(findings.len(), 3, "unexpected findings: {findings:?}");
        assert!(findings.iter().all(|f| f.rule_id == "R-RS03"));
        assert!(findings.iter().all(|f| f.severity == Severity::High));
        assert_eq!(findings[0].line, Some(5));
        assert_eq!(findings[1].line, Some(6));
        assert_eq!(findings[2].line, Some(9));
    }

    #[test]
    fn detects_trojan_source_bidi_and_zero_width_chars_as_r_rs03() {
        let src = "\u{FEFF}fn main() {\n    // Access check \u{202E} } if admin {\n    let s = \"invis\u{200B}ible\";\n}\n";
        let findings = analyze_rust_source(src, CargoTargetKind::BuildScript, false);

        // Leading UTF-8 BOM at byte 0 is allowed; lines 2 and 3 must fire R-RS03.
        assert_eq!(findings.len(), 2, "unexpected findings: {findings:?}");
        assert!(findings.iter().all(|f| f.rule_id == "R-RS03"));
        assert!(findings.iter().all(|f| f.severity == Severity::High));
        assert_eq!(findings[0].line, Some(2));
        assert!(findings[0].message.contains("U+202E"));
        assert_eq!(findings[1].line, Some(3));
        assert!(findings[1].message.contains("U+200B"));
    }
}

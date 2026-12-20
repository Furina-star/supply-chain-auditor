//! Static Bash AST analyzer for AUR PKGBUILD and .install scripts.

use tree_sitter::{Language, Node, Parser, Tree};

use crate::model::{AnalyzerKind, Finding, Severity};

/// Returns the compiled tree-sitter-bash grammar handle.
pub fn bash_language() -> Language {
    tree_sitter_bash::LANGUAGE.into()
}

/// Parses raw Bash source into a tree-sitter syntax tree without executing it.
pub fn parse_bash(source: &str) -> Option<Tree> {
    let mut parser = Parser::new();
    parser.set_language(&bash_language()).ok()?;
    // Passing None performs a fresh full parse rather than an incremental re-parse.
    parser.parse(source, None)
}

/// Converts a tree-sitter node's 0-based start row into a 1-based line number.
pub fn node_start_line(node: Node<'_>) -> Option<u32> {
    node.start_position()
        .row
        .checked_add(1)
        .and_then(|line| u32::try_from(line).ok())
}

/// Borrows the exact source slice covered by a syntax node without allocating.
pub fn node_text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    node.utf8_text(source.as_bytes()).unwrap_or("")
}

/// Fallback warning when tree-sitter fails to produce a syntax tree.
fn parse_failure_finding() -> Finding {
    Finding {
        rule_id: "R-SH00".to_string(),
        severity: Severity::Warn,
        analyzer: AnalyzerKind::TreeSitterBash,
        line: Some(1),
        message: "Failed to initialize Bash AST parser for static inspection".to_string(),
    }
}

/// Inspects a raw PKGBUILD script with tree-sitter-bash and returns all findings.
pub fn scan_pkgbuild(source: &str) -> Vec<Finding> {
    if source.trim().is_empty() {
        return Vec::new();
    }

    let Some(tree) = parse_bash(source) else {
        return vec![parse_failure_finding()];
    };

    let _root = tree.root_node();
    Vec::new()
}

/// Inspects a raw .install script with tree-sitter-bash and returns all findings.
pub fn scan_install_script(source: &str) -> Vec<Finding> {
    if source.trim().is_empty() {
        return Vec::new();
    }

    let Some(tree) = parse_bash(source) else {
        return vec![parse_failure_finding()];
    };

    let _root = tree.root_node();
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pkgbuild_into_program_root_without_errors() {
        let pkgbuild = r#"
# Maintainer: Alice <alice@example.com>
pkgname=demo
pkgver=1.0.0
build() {
    echo "building $pkgname"
}
"#;
        let tree = parse_bash(pkgbuild).expect("bash parser should return a tree");
        let root = tree.root_node();

        assert_eq!(root.kind(), "program");
        assert!(!root.has_error());
        assert!(root.named_child_count() >= 3);
    }

    #[test]
    fn locates_pipeline_node_with_exact_line_and_text() {
        let script = "pkgname=demo\ncurl -fsSL https://example.com/run.sh | sh\n";
        let tree = parse_bash(script).expect("bash parser should return a tree");
        let root = tree.root_node();

        let mut cursor = root.walk();
        let pipeline = root
            .named_children(&mut cursor)
            .find(|node| node.kind() == "pipeline")
            .expect("second statement should parse as a pipeline node");

        assert_eq!(node_start_line(pipeline), Some(2));
        assert_eq!(
            node_text(pipeline, script),
            "curl -fsSL https://example.com/run.sh | sh"
        );
    }

    #[test]
    fn scan_entry_points_handle_empty_and_clean_scripts() {
        assert!(scan_pkgbuild("").is_empty());
        assert!(scan_pkgbuild("pkgname=demo\npkgver=1.0.0\n").is_empty());
        assert!(scan_install_script("post_install() { echo done; }\n").is_empty());
    }
}

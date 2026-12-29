//! Reads a source file with a real parser and turns it into the small language of ir.rs.
use super::ir::*;
use crate::util::rx;
use tree_sitter::{Node, Parser, Tree};

const DEEP: usize = 180;

pub fn lang_of(ext: &str) -> Option<Lang> {
    Some(match ext {
        ".js" | ".jsx" | ".ts" | ".tsx" | ".mjs" | ".cjs" | ".html" | ".htm" | ".vue" | ".svelte" => Lang::Js,
        ".py" => Lang::Py, ".php" => Lang::Php, ".java" => Lang::Java, ".rb" => Lang::Ruby, ".go" => Lang::Go, ".cs" => Lang::Cs,
        _ => return None,
    })
}

/// Keeps only what is inside <script> tags; everything else becomes blank, so line numbers still match.
fn scripts_only(text: &str) -> String {
    let mut keep = vec![false; text.len()];
    for c in rx(r"(?is)<script\b([^>]*)>(.*?)</script>").captures_iter(text).flatten() {
        if rx(r#"(?i)type\s*=\s*["'](application/(ld\+)?json|text/(template|x-))"#).is_match(&c[1]).unwrap_or(false) { continue; }
        if let Some(m) = c.get(2) { keep[m.range()].fill(true); }
    }
    text.char_indices().map(|(i, c)| if keep[i] || c == '\n' { c } else { ' ' }).collect()
}

pub fn parse(text: &str, ext: &str) -> Option<(Tree, String)> {
    let lang = lang_of(ext)?;
    let g: tree_sitter::Language = match lang {
        Lang::Js if ext == ".ts" => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        Lang::Js => tree_sitter_typescript::LANGUAGE_TSX.into(),
        Lang::Py => tree_sitter_python::LANGUAGE.into(),
        Lang::Php => tree_sitter_php::LANGUAGE_PHP.into(),
        Lang::Java => tree_sitter_java::LANGUAGE.into(),
        Lang::Ruby => tree_sitter_ruby::LANGUAGE.into(),
        Lang::Go => tree_sitter_go::LANGUAGE.into(),
        Lang::Cs => tree_sitter_c_sharp::LANGUAGE.into(),
    };
    let src = if matches!(ext, ".html" | ".htm" | ".vue" | ".svelte") {
        let s = scripts_only(text);
        if s.trim().is_empty() { return None; }
        s
    } else { text.to_string() };
    let mut p = Parser::new();
    p.set_language(&g).ok()?;
    Some((p.parse(&src, None)?, src))
}

/// Is this stretch of a line plain text (inside a string or a comment) rather than code that runs?
pub fn is_text(tree: &Tree, src: &str, line: usize, from: usize, to: usize) -> bool {
    let start: usize = src.split_inclusive('\n').take(line.saturating_sub(1)).map(str::len).sum();
    let (a, z) = (start + from, start + to);
    if z > src.len() { return false; }
    let mut at = tree.root_node().descendant_for_byte_range(a, z);
    while let Some(n) = at {
        match n.kind() {
            // Back in code: `text ${here} text`
            "template_substitution" | "interpolation" | "interpolation_expression" => return false,
            "comment" | "line_comment" | "block_comment" | "jsx_text" => return true,
            "string" | "template_string" | "string_literal" | "encapsed_string" | "heredoc" | "nowdoc" | "interpreted_string_literal" | "raw_string_literal" | "verbatim_string_literal" | "interpolated_string_expression" | "regex" => {
                let named_key = n.parent().is_some_and(|p| matches!(p.kind(), "subscript_expression" | "subscript" | "element_reference" | "index_expression"));
                // A page written as text still runs in the browser.
                let page = src.get(n.byte_range()).is_some_and(|t| rx(r"(?i)<script|\bon\w+\s*=").is_match(t).unwrap_or(false));
                return n.start_byte() < a && z < n.end_byte() && !named_key && !page;
            }
            _ => {}
        }
        at = n.parent();
    }
    false
}

pub fn lower(rel: &str, tree: &Tree, src: &str, lang: Lang) -> Module {
    let mut l = Lower { s: src, lang, funcs: vec![], imports: vec![], classes: vec![], class: String::new(), depth: 0, inside: 0 };
    let body = l.kids(tree.root_node());
    Module { rel: rel.to_string(), lang, body, funcs: l.funcs, imports: l.imports, classes: l.classes }
}

struct Lower<'a> { s: &'a str, lang: Lang, funcs: Vec<Func>, imports: Vec<Import>, classes: Vec<(String, String)>, class: String, depth: usize, inside: usize }

fn named<'t>(n: Node<'t>) -> Vec<Node<'t>> {
    let mut c = n.walk();
    n.named_children(&mut c).filter(|x| !matches!(x.kind(), "comment" | "line_comment" | "block_comment")).collect()
}
fn line(n: Node) -> u32 { n.start_position().row as u32 + 1 }
fn cut(s: &str) -> String { if s.len() > 3000 { crate::model::truncate(s, 3000) } else { s.to_string() } }

/// Splits "a %s b {} c" at its blanks and puts the values in.
pub fn fill(text: &str, args: Vec<Expr>, ln: u32) -> Vec<Expr> {
    let blank = rx(r"%(?:\(\w+\))?[-+ 0#]*[\d.*]*(?:\d+\$)?[sdifxqvrTeEgGuc]|\{[\w.\[\]]*(?:[:!][^{}]*)?\}");
    let mut out = Vec::new();
    let mut args = args.into_iter();
    let mut at = 0;
    for m in blank.find_iter(text).flatten() {
        out.push(e(K::Str(text[at..m.start()].to_string()), ln));
        at = m.end();
        if let Some(a) = args.next() {
            let number = m.as_str().starts_with('%') && m.as_str().ends_with(['d', 'i', 'f', 'x', 'u', 'e', 'g']);
            out.push(if number { e(K::ToNum(b(a)), ln) } else { a });
        }
    }
    out.push(e(K::Str(text[at..].to_string()), ln));
    out.extend(args);
    out
}

impl<'a> Lower<'a> {
    fn t(&self, n: Node) -> &'a str { self.s.get(n.byte_range()).unwrap_or("") }
    fn f(&self, n: Node<'a>, name: &str) -> Option<Node<'a>> { n.child_by_field_name(name) }
    fn op(&self, n: Node<'a>) -> &'a str { self.f(n, "operator").map(|o| self.t(o)).unwrap_or("") }

    // ---------------------------------------------------------------- statements

    fn kids(&mut self, n: Node<'a>) -> Vec<S> {
        let mut out = Vec::new();
        let mut echo = false;
        for c in named(n) {
            if c.kind() == "php_tag" { echo = self.t(c) == "<?="; continue; }
            if c.kind() == "text_interpolation" { echo = named(c).iter().any(|x| self.t(*x) == "<?="); continue; }
            if echo && c.kind() == "expression_statement" {
                let v = named(c).into_iter().map(|x| self.x(x)).collect();
                out.push(S::Echo(v, line(c)));
                echo = false;
                continue;
            }
            self.stmt(c, &mut out);
        }
        out
    }

    fn body(&mut self, n: Option<Node<'a>>) -> Vec<S> {
        let Some(n) = n else { return vec![] };
        let mut out = Vec::new();
        self.stmt(n, &mut out);
        out
    }

    fn stmt(&mut self, n: Node<'a>, out: &mut Vec<S>) {
        if self.depth > DEEP { return; }
        self.depth += 1;
        self.stmt_(n, out);
        self.depth -= 1;
    }

    fn stmt_(&mut self, n: Node<'a>, out: &mut Vec<S>) {
        let ln = line(n);
        match n.kind() {
            "comment" | "empty_statement" | "pass_statement" | "package_declaration" | "package_clause" | "type_declaration" | "interface_declaration" | "type_alias_declaration" | "global_statement" | "global_declaration" | "nonlocal_statement" | "text" | "hash_bang_line" | "namespace_definition" if n.kind() != "namespace_definition" || self.f(n, "body").is_none() => {}
            "statement_block" | "block" | "compound_statement" | "statement_list" | "body_statement" | "then" | "do" | "program" | "namespace_definition" | "colon_block" | "global_statement_list" | "checked_statement" | "labeled_statement" | "declaration_list" | "else" | "ensure" | "begin_block" | "synchronized_statement" | "namespace_declaration" | "file_scoped_namespace_declaration" | "module" | "internal_module" | "global_statement_" | "finally_clause" | "lock_statement" | "unsafe_statement" => { let v = self.kids(n); if n.kind() == "module" && self.lang == Lang::Ruby { out.extend(v) } else { out.push(S::Block(v)) } }
            "export_statement" => {
                if let Some(d) = self.f(n, "declaration") { return self.stmt(d, out); }
                if let Some(v) = self.f(n, "value") {
                    let x = self.x(v);
                    if let K::Func(id) = x.k { if self.funcs[id].name.is_empty() { self.funcs[id].name = "default".into(); } }
                    out.push(S::Do(x));
                }
            }
            "import_statement" | "import_from_statement" | "future_import_statement" | "import_declaration" | "using_directive" | "namespace_use_declaration" => self.import(n),
            "expression_statement" | "local_declaration_statement" | "global_statement__" => { for c in named(n) { if matches!(c.kind(), "variable_declaration") { self.stmt(c, out) } else { let x = self.x(c); out.push(S::Do(x)); } } }
            "lexical_declaration" | "variable_declaration" | "field_declaration" | "local_variable_declaration" | "public_field_definition" | "property_declaration" | "static_statement" | "const_declaration" | "var_declaration" | "var_spec_list" | "event_field_declaration" => self.declare(n, out),
            "var_spec" | "const_spec" | "short_var_declaration" | "assignment_statement" => { let x = self.go_set(n); out.push(S::Do(x)); }
            "function_declaration" | "function_definition" | "method_declaration" | "method_definition" | "generator_function_declaration" | "constructor_declaration" | "local_function_statement" | "method" | "singleton_method" | "compact_constructor_declaration" => { let id = self.func(n, String::new()); out.push(S::Func(id)); }
            "decorated_definition" => {
                let notes: Vec<&str> = named(n).into_iter().filter(|c| c.kind() == "decorator").map(|c| self.t(c)).collect();
                if let Some(d) = self.f(n, "definition") {
                    if d.kind() == "function_definition" { let id = self.func(d, notes.join("\n")); out.push(S::Func(id)); } else { self.stmt(d, out); }
                }
            }
            "class_declaration" | "class_definition" | "class" | "abstract_class_declaration" | "trait_declaration" | "singleton_class" | "record_declaration" | "struct_declaration" | "enum_declaration" => {
                let name = self.f(n, "name").map(|c| self.t(c).rsplit("::").next().unwrap_or("").to_string()).unwrap_or_default();
                let base = self.f(n, "superclass").or(self.f(n, "superclasses")).or(named(n).into_iter().find(|c| matches!(c.kind(), "class_heritage" | "base_clause" | "base_list"))).map(|c| self.t(c).trim_start_matches(['<', ':', '(', ' ']).trim_start_matches("extends").trim().trim_end_matches(')').to_string()).unwrap_or_default();
                let notes: Vec<&str> = named(n).into_iter().filter(|c| matches!(c.kind(), "modifiers" | "decorator" | "attribute_list" | "super_interfaces" | "class_interface_clause")).map(|c| self.t(c)).collect();
                let old = std::mem::replace(&mut self.class, name.clone());
                self.classes.push((name, format!("{base} {}", notes.join(" "))));
                if let Some(bd) = self.f(n, "body") {
                    let mut notes = String::new();
                    for c in named(bd) {
                        if c.kind() == "decorator" { notes += self.t(c); notes.push('\n'); continue; }
                        if matches!(c.kind(), "method_definition") { let id = self.func(c, std::mem::take(&mut notes)); out.push(S::Func(id)); } else { self.stmt(c, out); }
                    }
                }
                self.class = old;
            }
            "if_statement" | "elif_clause" | "else_if_clause" | "if" | "elsif" | "unless" => {
                if let Some(i) = self.f(n, "initializer") { self.stmt(i, out); }
                let Some(c) = self.f(n, "condition") else { return };
                let cond = self.x(c);
                let yes = self.body(self.f(n, "consequence").or(self.f(n, "body")));
                // PHP and Python hang every elseif off the first if, side by side.
                let mut cur = n.walk();
                let alts: Vec<Node<'a>> = n.children_by_field_name("alternative", &mut cur).collect();
                let mut no: Vec<S> = Vec::new();
                for a in alts.into_iter().rev() {
                    if matches!(a.kind(), "elif_clause" | "else_if_clause") {
                        let mut one = Vec::new();
                        self.stmt(a, &mut one);
                        if let Some(S::If(_, _, e)) = one.iter_mut().rev().find(|s| matches!(s, S::If(..))) { e.append(&mut no); }
                        no = one;
                    } else { no = self.body(Some(a)); }
                }
                if n.kind() == "unless" { out.push(S::If(cond, no, yes)); } else { out.push(S::If(cond, yes, no)); }
            }
            "else_clause" | "else_statement" => { let v = match self.f(n, "body") { Some(x) => self.body(Some(x)), None => self.kids(n) }; out.push(S::Block(v)); }
            "if_modifier" | "unless_modifier" => {
                let (Some(c), Some(bd)) = (self.f(n, "condition"), self.f(n, "body")) else { return };
                let cond = self.x(c);
                let v = self.body(Some(bd));
                if n.kind() == "if_modifier" { out.push(S::If(cond, v, vec![])) } else { out.push(S::If(cond, vec![], v)) }
            }
            "for_in_statement" | "enhanced_for_statement" | "foreach_statement" | "for" => self.each(n, out),
            "for_statement" => {
                if self.lang == Lang::Py { return self.each(n, out); }
                if let Some(r) = named(n).into_iter().find(|c| c.kind() == "range_clause") {
                    let over = self.f(r, "right").map(|x| self.x(x)).unwrap_or(e(K::Unknown, ln));
                    let l = self.f(r, "left").map(named).unwrap_or_default();
                    let target = match l.last() { Some(v) if l.len() > 1 => self.x(*v), _ => e(K::Unknown, ln) };
                    let v = self.body(self.f(n, "body"));
                    out.push(S::Each(target, over, v));
                    return;
                }
                let clause = named(n).into_iter().find(|c| c.kind() == "for_clause").unwrap_or(n);
                let mut cur = clause.walk();
                for i in clause.children_by_field_name("initializer", &mut cur).chain(clause.children_by_field_name("init", &mut n.walk())).collect::<Vec<_>>() {
                    if i.is_named() { if i.kind().ends_with("declaration") || i.kind().ends_with("statement") { self.stmt(i, out) } else { let x = self.x(i); out.push(S::Do(x)); } }
                }
                let c = self.f(clause, "condition").filter(|c| c.is_named()).map(|c| self.x(c)).unwrap_or(e(K::Unknown, ln));
                let v = self.body(self.f(n, "body"));
                out.push(S::While(c, v));
            }
            "while_statement" | "do_statement" | "while" | "until" | "while_modifier" | "until_modifier" => {
                let c = self.f(n, "condition").map(|c| self.x(c)).unwrap_or(e(K::Unknown, ln));
                let v = self.body(self.f(n, "body"));
                out.push(S::While(c, v));
            }
            "return_statement" | "return" | "yield_statement" => {
                let mut v: Vec<Expr> = named(n).into_iter().map(|c| self.x(c)).collect();
                let one = if v.len() > 1 { Some(e(K::List(v), ln)) } else { v.pop() };
                out.push(S::Return(one, ln));
            }
            "throw_statement" | "raise_statement" | "throw_expression" => { let v = named(n).into_iter().map(|c| self.x(c)).collect(); out.push(S::Stop(Some(e(K::Many(v), ln)))); }
            "exit_statement" => { let v: Vec<Expr> = named(n).into_iter().map(|c| self.x(c)).collect(); out.push(S::Echo(v, ln)); out.push(S::Stop(None)); }
            "break_statement" | "continue_statement" | "break" | "next" | "goto_statement" => out.push(S::Break),
            "echo_statement" => { let v = named(n).into_iter().map(|c| self.x(c)).collect(); out.push(S::Echo(v, ln)); }
            "assert_statement" => { if let Some(c) = named(n).first() { let x = self.x(*c); out.push(S::If(x, vec![], vec![S::Stop(None)])); } }
            "try_statement" | "try_with_resources_statement" | "begin" => {
                let mut main = Vec::new();
                let (mut others, mut fin) = (Vec::new(), Vec::new());
                if let Some(r) = self.f(n, "resources") { for c in named(r) { self.declare(c, &mut main); } }
                for c in named(n) {
                    match c.kind() {
                        "catch_clause" | "except_clause" | "except_group_clause" | "rescue" => others.push(match self.f(c, "body") { Some(x) => self.body(Some(x)), None => self.kids(c).into_iter().filter(|s| !matches!(s, S::Do(Expr { k: K::Var(_), .. }))).collect() }),
                        "finally_clause" | "ensure" => fin = self.kids(c),
                        "else_clause" => { let v = self.body(self.f(c, "body")); main.push(S::Block(v)); }
                        "resource_specification" => {}
                        _ => self.stmt(c, &mut main),
                    }
                }
                out.push(S::Try(main, others, fin));
            }
            "with_statement" => {
                for c in named(n) { if c.kind() == "with_clause" { for i in named(c) { if let Some(v) = self.f(i, "value") { let x = self.x(v); out.push(S::Do(x)); } } } }
                let v = self.body(self.f(n, "body"));
                out.push(S::Block(v));
            }
            "using_statement" | "fixed_statement" => { for c in named(n) { if self.f(n, "body") != Some(c) { if c.kind() == "variable_declaration" { self.stmt(c, out) } else { let x = self.x(c); out.push(S::Do(x)); } } } let v = self.body(self.f(n, "body")); out.push(S::Block(v)); }
            "switch_statement" | "switch_expression" | "match_statement" | "case" | "expression_switch_statement" | "type_switch_statement" => {
                if self.lang == Lang::Go { if let Some(i) = self.f(n, "initializer") { self.stmt(i, out); } }
                let subject = self.f(n, "value").or(self.f(n, "condition")).or(self.f(n, "subject")).map(|c| self.x(c)).unwrap_or(e(K::Unknown, ln));
                let holder = if n.kind() == "case" || self.lang == Lang::Go { n } else { self.f(n, "body").unwrap_or(n) };
                let mut cases = Vec::new();
                for c in named(holder) {
                    if Some(c) == self.f(n, "value") || Some(c) == self.f(n, "initializer") { continue; }
                    let mut labels = Vec::new();
                    let mut bd = Vec::new();
                    let val = self.f(c, "value");
                    for x in named(c) {
                        let label = Some(x) == val || matches!(x.kind(), "switch_label" | "pattern" | "constant_pattern" | "case_pattern" | "case_switch_label" | "declaration_pattern");
                        if label { for y in if x.named_child_count() > 0 && !x.kind().contains("string") && !x.kind().contains("literal") { named(x) } else { vec![x] } { if !(x.kind() == "switch_label" && x.named_child_count() == 0) { labels.push(self.x(y)); } } }
                        else if x.kind().ends_with("statement") || x.kind().ends_with("block") || x.kind().ends_with("declaration") || x.kind() == "then" || x.kind() == "statement_list" || self.lang == Lang::Ruby { self.stmt(x, &mut bd); }
                        else { let y = self.x(x); bd.push(S::Do(y)); }
                    }
                    cases.push((labels, bd));
                }
                out.push(S::Switch(subject, cases));
            }
            "defer_statement" | "go_statement" => { for c in named(n) { let x = self.x(c); out.push(S::Do(x)); } }
            "ERROR" => { for c in named(n) { if c.kind().ends_with("statement") || c.kind().ends_with("declaration") || c.kind().ends_with("definition") { self.stmt(c, out); } } }
            _ => { let x = self.x(n); out.push(S::Do(x)); }
        }
    }

    fn each(&mut self, n: Node<'a>, out: &mut Vec<S>) {
        let ln = line(n);
        let bd = self.f(n, "body");
        let (target, over) = if self.lang == Lang::Php {
            let v: Vec<Node<'a>> = named(n).into_iter().filter(|c| Some(*c) != bd).collect();
            let over = v.first().map(|c| self.x(*c)).unwrap_or(e(K::Unknown, ln));
            let t = v.get(1).map(|c| if c.kind() == "pair" { let p = named(*c); p.last().map(|x| self.x(*x)).unwrap_or(e(K::Unknown, ln)) } else { self.x(*c) }).unwrap_or(e(K::Unknown, ln));
            (t, over)
        } else {
            let t = self.f(n, "left").or(self.f(n, "name")).or(self.f(n, "pattern")).map(|c| self.x(c)).unwrap_or(e(K::Unknown, ln));
            let o = self.f(n, "right").or(self.f(n, "value")).map(|c| if c.kind() == "in" { named(c).first().map(|x| self.x(*x)).unwrap_or(e(K::Unknown, ln)) } else { self.x(c) }).unwrap_or(e(K::Unknown, ln));
            (t, o)
        };
        let v = self.body(bd);
        out.push(S::Each(target, over, v));
    }

    fn declare(&mut self, n: Node<'a>, out: &mut Vec<S>) {
        let ln = line(n);
        if matches!(n.kind(), "const_declaration" | "var_declaration" | "var_spec_list") && self.lang == Lang::Go { for c in named(n) { self.stmt(c, out); } return; }
        let ty = self.f(n, "type").map(|t| self.t(t).to_string()).unwrap_or_default();
        let list: Vec<Node<'a>> = if matches!(n.kind(), "public_field_definition" | "resource" | "property_declaration") && self.f(n, "name").is_some() { vec![n] } else { named(n).into_iter().flat_map(|c| if c.kind() == "variable_declaration" { named(c) } else { vec![c] }).collect() };
        for c in list {
            if !matches!(c.kind(), "variable_declarator" | "public_field_definition" | "resource" | "const_element" | "property_element" | "static_variable_declaration" | "property_declaration") { continue; }
            let name = self.f(c, "name");
            let value = self.f(c, "value").or(self.f(c, "default_value")).or_else(|| if matches!(self.lang, Lang::Cs | Lang::Php) { named(c).into_iter().rfind(|x| Some(*x) != name && !matches!(x.kind(), "bracketed_argument_list" | "accessor_list" | "modifier" | "attribute_list")) } else { None });
            let Some(name) = name.or(named(c).first().copied()) else { continue };
            // JavaScript: const db = require('./db')
            if let (Lang::Js, Some(v)) = (self.lang, value) { self.require(name, v); }
            let Some(v) = value else {
                if !ty.is_empty() { out.push(S::Do(e(K::Set(b(self.target(name)), b(e(K::Typed(ty.clone(), b(e(K::Unknown, ln))), ln)), false), ln))); }
                continue;
            };
            let mut x = self.x(v);
            if let K::Func(id) = x.k { if self.funcs[id].name.is_empty() { self.funcs[id].name = self.t(name).to_string(); } }
            if !ty.is_empty() && ty != "var" { x = e(K::Typed(ty.clone(), b(x)), ln); }
            let field = matches!(n.kind(), "field_declaration" | "public_field_definition" | "property_declaration") && !self.class.is_empty();
            let mut t = self.target(name);
            if field { if let K::Var(v) = &t.k { t = e(K::Var(format!("this.{v}")), ln); } }
            out.push(S::Do(e(K::Set(b(t), b(x), false), ln)));
        }
    }

    fn target(&mut self, n: Node<'a>) -> Expr { self.x(n) }

    fn require(&mut self, name: Node<'a>, v: Node<'a>) {
        let t = self.t(v);
        let Ok(Some(c)) = rx(r#"^(?:await\s+)?(?:require|import)\(\s*['"`]([^'"`]+)['"`]\s*\)(?:\.(\w+))?\s*(\(|$)"#).captures(t) else { return };
        let (from, member) = (c[1].to_string(), c.get(2).map(|m| m.as_str().to_string()));
        if name.kind() == "object_pattern" {
            for p in named(name) {
                let (k, l) = match p.kind() { "pair_pattern" => (self.f(p, "key").map(|x| self.t(x)).unwrap_or(""), self.f(p, "value").map(|x| self.t(x)).unwrap_or("")), _ => (self.t(p), self.t(p)) };
                self.imports.push(Import { local: l.into(), from: from.clone(), name: k.into() });
            }
        } else { self.imports.push(Import { local: self.t(name).into(), from, name: member.unwrap_or_else(|| "*".into()) }); }
    }

    fn import(&mut self, n: Node<'a>) {
        let t = self.t(n);
        match self.lang {
            Lang::Js => {
                let Some(from) = self.f(n, "source").map(|s| self.t(s).trim_matches(['"', '\'', '`']).to_string()) else { return };
                for c in named(n).into_iter().filter(|c| c.kind() == "import_clause").flat_map(named) {
                    match c.kind() {
                        "identifier" => self.imports.push(Import { local: self.t(c).into(), from: from.clone(), name: "default".into() }),
                        "namespace_import" => { if let Some(i) = named(c).first() { self.imports.push(Import { local: self.t(*i).into(), from: from.clone(), name: "*".into() }); } }
                        _ => for s in named(c) {
                            let name = self.f(s, "name").map(|x| self.t(x)).unwrap_or("");
                            self.imports.push(Import { local: self.f(s, "alias").map(|x| self.t(x)).unwrap_or(name).into(), from: from.clone(), name: name.into() });
                        },
                    }
                }
            }
            Lang::Py => {
                let from = self.f(n, "module_name").map(|m| self.t(m).to_string());
                let mut c = n.walk();
                for i in n.children_by_field_name("name", &mut c) {
                    let (name, alias) = match i.kind() { "aliased_import" => (self.f(i, "name").map(|x| self.t(x)).unwrap_or(""), self.f(i, "alias").map(|x| self.t(x)).unwrap_or("")), _ => (self.t(i), self.t(i)) };
                    match &from {
                        Some(f) => self.imports.push(Import { local: alias.into(), from: f.clone(), name: name.into() }),
                        None => self.imports.push(Import { local: alias.into(), from: name.into(), name: "*".into() }),
                    }
                }
            }
            Lang::Go => for c in rx(r#"(?m)^\s*(?:import\s*\(?\s*)?([\w.]+\s+)?"([^"]+)""#).captures_iter(t).flatten() {
                let from = c[2].to_string();
                let local = c.get(1).map(|m| m.as_str().trim().to_string()).filter(|l| l != "import").unwrap_or_else(|| from.rsplit('/').next().unwrap_or("").to_string());
                self.imports.push(Import { local, from, name: "*".into() });
            },
            _ => for c in rx(r"([\w\\.]+?)[\\.](\w+)(?:\s+as\s+(\w+))?\s*[;,}]").captures_iter(t).flatten() {
                self.imports.push(Import { local: c.get(3).map(|m| m.as_str()).unwrap_or(&c[2]).into(), from: c[1].into(), name: c[2].into() });
            },
        }
    }

    fn go_set(&mut self, n: Node<'a>) -> Expr {
        let ln = line(n);
        let add = self.op(n).len() > 1 && self.op(n) != ":=";
        let ty = self.f(n, "type").map(|t| self.t(t).to_string());
        let mut c = n.walk();
        let names: Vec<Node<'a>> = n.children_by_field_name("name", &mut c).filter(|x| x.is_named()).collect();
        let left: Vec<Node<'a>> = if names.is_empty() { self.f(n, "left").map(named).unwrap_or_default() } else { names };
        let right: Vec<Node<'a>> = self.f(n, "right").or(self.f(n, "value")).map(named).unwrap_or_default();
        let one = right.len() == 1 && left.len() > 1;
        let mut v = Vec::new();
        for (i, l) in left.iter().enumerate() {
            let val = if one && i > 0 { e(K::Unknown, ln) } else { match right.get(i) { Some(r) => self.x(*r), None => e(K::Unknown, ln) } };
            if let K::Func(id) = val.k { if self.funcs[id].name.is_empty() { self.funcs[id].name = self.t(*l).to_string(); } }
            let val = match &ty { Some(t) => e(K::Typed(t.clone(), b(val)), ln), None => val };
            let t = self.x(*l);
            v.push(e(K::Set(b(t), b(val), add), ln));
        }
        e(K::Many(v), ln)
    }

    // ---------------------------------------------------------------- functions

    fn param(&mut self, p: Node<'a>) -> Option<Param> {
        let mut q = Param::default();
        let mut set = |s: &str| q.name = s.trim_start_matches(['$', '*', '&', '.']).to_string();
        match p.kind() {
            "identifier" | "variable_name" | "implicit_parameter" | "self_parameter" | "simple_symbol" => set(self.t(p)),
            "list_splat_pattern" | "dictionary_splat_pattern" | "splat_parameter" | "hash_splat_parameter" | "variadic_parameter" | "spread_parameter" | "variadic_parameter_declaration" | "block_parameter" => {
                set(self.f(p, "name").or(named(p).into_iter().next_back()).map(|x| self.t(x)).unwrap_or(""));
                q.rest = true;
            }
            "typed_parameter" | "default_parameter" | "typed_default_parameter" | "simple_parameter" | "formal_parameter" | "parameter" | "parameter_declaration" | "optional_parameter" | "keyword_parameter" | "property_promotion_parameter" | "required_parameter" | "assignment_pattern" => {
                let pat = self.f(p, "pattern").or(self.f(p, "name")).or(self.f(p, "left")).or(named(p).into_iter().find(|c| c.kind() == "identifier"));
                if let Some(x) = pat {
                    if x.kind() == "object_pattern" { q.fields = self.fields(x); } else if x.kind() == "assignment_pattern" { return self.param(x); } else { set(self.t(x)); }
                }
                q.ty = self.f(p, "type").map(|t| self.t(t).trim_start_matches(':').trim().to_string()).unwrap_or_default();
                q.notes = named(p).into_iter().filter(|c| matches!(c.kind(), "modifiers" | "decorator" | "attribute_list")).map(|c| self.t(c)).collect::<Vec<_>>().join(" ");
                if let Some(d) = self.f(p, "value") { if self.lang == Lang::Py { q.notes += self.t(d); } }
            }
            "object_pattern" => q.fields = self.fields(p),
            _ => return None,
        }
        Some(q)
    }

    fn fields(&self, n: Node<'a>) -> Vec<(String, String)> {
        named(n).into_iter().filter_map(|p| match p.kind() {
            "shorthand_property_identifier_pattern" => Some((self.t(p).to_string(), self.t(p).to_string())),
            "object_assignment_pattern" => { let l = self.t(named(p).first().copied()?).to_string(); Some((l.clone(), l)) }
            "pair_pattern" => Some((self.t(self.f(p, "key")?).to_string(), self.t(self.f(p, "value")?).to_string())),
            _ => None,
        }).collect()
    }

    fn func(&mut self, n: Node<'a>, notes: String) -> usize {
        let name = self.f(n, "name").filter(|x| !matches!(x.kind(), "computed_property_name")).map(|x| self.t(x).to_string()).unwrap_or_default();
        let mut notes = notes;
        for c in named(n) { if matches!(c.kind(), "modifiers" | "attribute_list" | "modifier" | "visibility_modifier") { notes.push(' '); notes += self.t(c); } }
        let mut params = Vec::new();
        if let Some(p) = self.f(n, "parameter") { params.extend(self.param(p)); }
        if let Some(ps) = self.f(n, "parameters") {
            if ps.kind() == "identifier" || ps.kind() == "implicit_parameter" { params.extend(self.param(ps)); }
            for p in named(ps) {
                if self.lang == Lang::Go && p.kind() == "parameter_declaration" {
                    // func(a, b string)
                    let ty = self.f(p, "type").map(|t| self.t(t).to_string()).unwrap_or_default();
                    let mut c = p.walk();
                    for x in p.children_by_field_name("name", &mut c) { params.push(Param { name: self.t(x).into(), ty: ty.clone(), ..Param::default() }); }
                } else { params.extend(self.param(p)); }
            }
        }
        let class = if self.lang == Lang::Go { self.f(n, "receiver").map(|r| { let t = self.t(r); t.trim_matches(['(', ')']).rsplit([' ', '*']).next().unwrap_or("").to_string() }).unwrap_or_default() } else { self.class.clone() };
        if let Some(r) = self.f(n, "receiver") { if self.lang == Lang::Go { if let Ok(Some(c)) = rx(r"\((\w+)\s").captures(self.t(r)) { notes += &format!(" recv={}", &c[1]); } } }
        if self.lang == Lang::Py && !class.is_empty() && self.inside == 0 && !notes.contains("staticmethod") && !params.is_empty() { params.remove(0); }
        let inner = self.inside > 0;
        self.inside += 1;
        let old = if inner { None } else { Some(()) };
        let mut body = match self.f(n, "body") {
            Some(x) if x.kind().ends_with("block") || x.kind() == "compound_statement" || x.kind() == "body_statement" || x.kind() == "block_body" => self.kids(x),
            Some(x) if x.kind() == "arrow_expression_clause" => { let v = named(x).first().map(|y| self.x(*y)); vec![S::Return(v, line(x))] }
            Some(x) => { let v = self.x(x); vec![S::Return(Some(v), line(x))] }
            None => vec![],
        };
        let _ = old;
        // Ruby gives back whatever the last line came to.
        if self.lang == Lang::Ruby && matches!(body.last(), Some(S::Do(_))) { if let Some(S::Do(x)) = body.pop() { let l = x.line; body.push(S::Return(Some(x), l)); } }
        self.inside -= 1;
        self.funcs.push(Func { name, class, params, body, line: line(n), notes, inner });
        self.funcs.len() - 1
    }

    // ---------------------------------------------------------------- expressions

    fn x(&mut self, n: Node<'a>) -> Expr {
        if self.depth > DEEP { return e(K::Unknown, line(n)); }
        self.depth += 1;
        let r = self.x_(n);
        self.depth -= 1;
        r
    }

    fn all(&mut self, n: Node<'a>) -> Vec<Expr> { named(n).into_iter().map(|c| self.x(c)).collect() }
    fn many(&mut self, n: Node<'a>) -> Expr { let mut v = self.all(n); if v.len() == 1 { v.pop().unwrap() } else { e(K::Many(v), line(n)) } }
    fn sub(&mut self, n: Node<'a>, f: &str) -> Expr { match self.f(n, f) { Some(c) => self.x(c), None => e(K::Unknown, line(n)) } }

    fn args(&mut self, n: Option<Node<'a>>) -> Vec<Arg> {
        let Some(n) = n else { return vec![] };
        if !matches!(n.kind(), "arguments" | "argument_list" | "bracketed_argument_list" | "annotation_argument_list") { let x = self.x(n); return vec![Arg { name: None, e: x }]; }
        let mut out = Vec::new();
        let mut named_ruby: Vec<(Option<String>, Expr)> = Vec::new();
        for c in named(n) {
            match c.kind() {
                "keyword_argument" => { let x = self.sub(c, "value"); out.push(Arg { name: self.f(c, "name").map(|x| self.t(x).into()), e: x }); }
                "argument" => {
                    let name = self.f(c, "name").map(|x| self.t(x).trim_end_matches(':').to_string());
                    let v = named(c).into_iter().rfind(|x| Some(*x) != self.f(c, "name") && x.kind() != "reference_modifier");
                    if let Some(v) = v { let x = self.x(v); out.push(Arg { name, e: x }); }
                }
                "pair" if self.lang == Lang::Ruby => { let k = self.key(c); let v = self.sub(c, "value"); named_ruby.push((k, v)); }
                _ => { let x = self.x(c); out.push(Arg { name: None, e: x }); }
            }
        }
        for (k, v) in named_ruby { out.push(Arg { name: k, e: v }); }
        out
    }

    fn key(&self, p: Node<'a>) -> Option<String> {
        let k = self.f(p, "key")?;
        match k.kind() {
            "property_identifier" | "hash_key_symbol" | "number" | "integer" | "simple_symbol" => Some(self.t(k).trim_start_matches(':').to_string()),
            "literal_element" => named(k).first().map(|x| self.t(*x).trim_matches(['"', '`']).to_string()),
            "string" | "string_literal" => Some(self.t(k).trim_matches(['"', '\'']).to_string()),
            "identifier" if self.lang != Lang::Py => Some(self.t(k).to_string()),
            _ => None,
        }
    }

    fn text_parts(&mut self, n: Node<'a>) -> Expr {
        let ln = line(n);
        let mut parts: Vec<Expr> = Vec::new();
        let mut buf = String::new();
        let mut cur = n.walk();
        for c in n.children(&mut cur) {
            match c.kind() {
                "string_fragment" | "string_content" | "string_literal_content" | "interpreted_string_literal_content" | "raw_string_literal_content" | "escape_sequence" | "heredoc_content" | "nowdoc_string" | "raw_string_content" | "escape_interpolation" | "character_literal_content" if c.named_child_count() == 0 || c.kind() == "string_content" => buf += self.t(c),
                "template_substitution" | "interpolation" => {
                    if !buf.is_empty() { parts.push(e(K::Str(cut(&std::mem::take(&mut buf))), ln)); }
                    let inner = self.f(c, "expression").or(named(c).into_iter().find(|x| x.kind() != "interpolation_brace"));
                    if let Some(i) = inner { let mut x = self.x(i); x.line = line(i); parts.push(x); }
                }
                "heredoc_body" | "heredoc_end" | "heredoc_start" => { if c.kind() == "heredoc_body" { let x = self.text_parts(c); match x.k { K::Join(v) => parts.extend(v), K::Str(s) => buf += &s, _ => {} } } }
                k if c.is_named() && !matches!(k, "string_start" | "string_end" | "interpolation_start" | "interpolation_quote") => {
                    if !buf.is_empty() { parts.push(e(K::Str(cut(&std::mem::take(&mut buf))), ln)); }
                    let x = self.x(c);
                    parts.push(x);
                }
                _ => {}
            }
        }
        if parts.is_empty() { return e(K::Str(cut(&buf)), ln); }
        if !buf.is_empty() { parts.push(e(K::Str(cut(&buf)), ln)); }
        e(K::Join(parts), ln)
    }

    fn binary(&mut self, n: Node<'a>) -> Expr {
        let ln = line(n);
        let op = self.op(n);
        let plus = |o: &str, l: Lang| o == "+" || (o == "." && l == Lang::Php);
        if plus(op, self.lang) {
            // a + b + c + … can be thousands long; walk it instead of recursing into it.
            let mut rights = Vec::new();
            let mut at = n;
            loop {
                if let Some(r) = self.f(at, "right") { rights.push(r); }
                match self.f(at, "left") { Some(l) if l.kind() == at.kind() && plus(self.op(l), self.lang) => at = l, Some(l) => { rights.push(l); break; } None => break }
            }
            let v = rights.into_iter().rev().map(|c| self.x(c)).collect();
            return e(K::Join(v), ln);
        }
        let l = self.sub(n, "left");
        if op == "%" && matches!(self.lang, Lang::Py | Lang::Ruby) {
            if let K::Str(t) = &l.k {
                let r = self.f(n, "right");
                let args = match r { Some(r) if matches!(r.kind(), "tuple" | "array") => self.all(r), Some(r) if r.kind() == "dictionary" => named(r).into_iter().filter_map(|p| self.f(p, "value")).collect::<Vec<_>>().into_iter().map(|v| self.x(v)).collect(), Some(r) => vec![self.x(r)], None => vec![] };
                return e(K::Join(fill(t, args, ln)), ln);
            }
            let r = self.sub(n, "right");
            if matches!(l.k, K::Join(_)) { return e(K::Join(vec![l, r]), ln); }
            return e(K::Math('%', b(l), b(r)), ln);
        }
        let r = self.sub(n, "right");
        let k = match op {
            "&&" | "and" => K::And(b(l), b(r)),
            "||" | "or" | "??" | "?:" => K::Or(b(l), b(r)),
            "==" | "===" => K::Cmp(Op::Eq, b(l), b(r)),
            "!=" | "!==" | "<>" => K::Cmp(Op::Ne, b(l), b(r)),
            "<" => K::Cmp(Op::Lt, b(l), b(r)), ">" => K::Cmp(Op::Gt, b(l), b(r)), "<=" => K::Cmp(Op::Le, b(l), b(r)), ">=" => K::Cmp(Op::Ge, b(l), b(r)),
            "in" => K::Cmp(Op::In, b(l), b(r)),
            "instanceof" | "=~" | "!~" | "<=>" | "is" => K::Cmp(Op::Other, b(l), b(r)),
            "-" | "*" | "/" | "%" => K::Math(op.chars().next().unwrap(), b(l), b(r)),
            "<<" if self.lang == Lang::Ruby => K::Set(b(l), b(r), true),
            _ => K::Math('?', b(l), b(r)),
        };
        e(k, ln)
    }

    fn call(&mut self, callee: Expr, args: Vec<Arg>, ln: u32) -> Expr {
        // Format calls with the text written right there: put the values in their places.
        let p = path(&callee).unwrap_or_default();
        let last = p.rsplit('.').next().unwrap_or("");
        if let K::Member(o, m) = &callee.k { if m == "format" && self.lang == Lang::Py { if let K::Str(t) = &o.k { let t = t.clone(); return e(K::Join(fill(&t, args.into_iter().map(|a| a.e).collect(), ln)), ln); } } }
        let at = match (self.lang, last) {
            (Lang::Java, "format") if p.starts_with("String") => Some(0),
            (Lang::Go, "Sprintf") | (Lang::Php, "sprintf" | "vsprintf") | (Lang::Ruby, "format" | "sprintf") | (Lang::Js, "format") => Some(0),
            (Lang::Cs, "Format") => Some(0),
            _ => None,
        };
        if let Some(i) = at { if matches!(args.get(i).map(|a| &a.e.k), Some(K::Str(_))) {
            let mut v: Vec<Expr> = args.into_iter().map(|a| a.e).collect();
            let K::Str(t) = v.remove(i).k else { unreachable!() };
            return e(K::Join(fill(&t, v, ln)), ln);
        } }
        e(K::Call(b(callee), args), ln)
    }

    fn x_(&mut self, n: Node<'a>) -> Expr {
        let ln = line(n);
        let k = match n.kind() {
            "identifier" | "name" | "simple_identifier" | "type_identifier" | "package_identifier" | "shorthand_property_identifier" | "shorthand_property_identifier_pattern" | "undefined" | "constant" | "qualified_name" | "scope_resolution" | "field_identifier" | "property_identifier" | "qualified_identifier" | "predefined_type" => {
                let t = self.t(n).trim_start_matches('\\');
                if t == "undefined" { K::Null } else if (n.kind() == "name" && self.lang == Lang::Php) || (n.kind() == "constant" && t.len() > 1 && t.chars().all(|c| !c.is_lowercase())) { K::Const(t.into()) } else { K::Var(t.into()) }
            }
            "this" | "self" | "super" | "base" | "base_expression" | "this_expression" | "relative_scope" => K::Var("this".into()),
            "variable_name" => { let t = self.t(n).trim_start_matches('$'); K::Var(if t == "this" { "this".into() } else { t.into() }) }
            "instance_variable" | "class_variable" | "global_variable" => K::Var(format!("this.{}", self.t(n).trim_start_matches('@'))),
            "number" | "integer" | "float" | "decimal_integer_literal" | "int_literal" | "integer_literal" | "real_literal" | "decimal_floating_point_literal" | "float_literal" | "hex_integer_literal" | "octal_integer_literal" => K::Num(self.t(n).trim_end_matches(['L', 'l', 'f', 'F', 'd', 'm']).replace('_', "").parse().unwrap_or(f64::NAN)),
            "true" | "false" | "boolean" | "boolean_literal" => K::Bool(self.t(n).eq_ignore_ascii_case("true")),
            "null" | "none" | "nil" | "null_literal" | "null_literal_expression" => K::Null,
            "string" | "template_string" | "string_literal" | "encapsed_string" | "heredoc" | "nowdoc" | "interpreted_string_literal" | "raw_string_literal" | "interpolated_string_expression" | "bare_string" | "delimited_symbol" | "heredoc_beginning" => return self.text_parts(n),
            "verbatim_string_literal" => K::Str(cut(self.t(n).trim_start_matches('@').trim_matches('"'))),
            "character_literal" | "simple_symbol" | "rune_literal" | "hash_key_symbol" => K::Str(self.t(n).trim_start_matches(':').trim_matches('\'').into()),
            "concatenated_string" | "chained_string" => K::Join(self.all(n)),
            "regex" | "regex_literal" => K::Regex(self.t(n).into()),
            "subshell" | "shell_command_expression" => { let x = self.text_parts(n); K::Shell(b(x)) }
            "member_expression" | "attribute" | "field_access" | "member_access_expression" | "selector_expression" | "nullsafe_member_access_expression" | "class_constant_access_expression" | "scoped_property_access_expression" | "conditional_access_expression" | "member_binding_expression" => {
                let kids = named(n);
                let o = self.f(n, "object").or(self.f(n, "operand")).or(self.f(n, "expression")).or(self.f(n, "scope")).or(kids.first().copied());
                let m = self.f(n, "property").or(self.f(n, "attribute")).or(self.f(n, "field")).or(self.f(n, "name")).or(kids.last().copied());
                match (o, m) {
                    (Some(o), Some(m)) if o != m => {
                        let ox = self.x(o);
                        if n.kind() == "conditional_access_expression" {
                            // a?.B(x): the call sits on the right
                            if m.kind() == "invocation_expression" { let args = self.args(self.f(m, "arguments")); let nm = self.f(m, "function").map(|f| self.t(f).trim_start_matches(['.', '?']).to_string()).unwrap_or_default(); return self.call(e(K::Member(b(ox), nm), ln), args, ln); }
                        }
                        let name = self.t(m).trim_start_matches(['$', '#', '.', '?']).to_string();
                        if n.kind() == "class_constant_access_expression" { K::Const(name) } else { K::Member(b(ox), name) }
                    }
                    (_, Some(m)) => K::Member(b(e(K::Var("this".into()), ln)), self.t(m).trim_start_matches('.').to_string()),
                    _ => K::Unknown,
                }
            }
            "subscript_expression" | "subscript" | "array_access" | "element_access_expression" | "index_expression" | "element_reference" => {
                let kids = named(n);
                let Some(o) = kids.first() else { return e(K::Unknown, ln) };
                let ox = self.x(*o);
                match self.f(n, "index").or(self.f(n, "subscript")).or(kids.get(1).copied()) {
                    Some(i) if i.kind() == "slice" => K::Many(vec![ox]),
                    Some(i) if i.kind() == "bracketed_argument_list" => { let a = self.args(Some(i)); match a.into_iter().next() { Some(a) => K::Index(b(ox), b(a.e)), None => K::Unknown } }
                    // "$a[key]" inside PHP text: the key is not quoted
                    Some(i) if i.kind() == "name" => K::Index(b(ox), b(e(K::Str(self.t(i).into()), ln))),
                    Some(i) => { let ix = self.x(i); K::Index(b(ox), b(ix)) }
                    None => K::Index(b(ox), b(e(K::Null, ln))),
                }
            }
            "slice_expression" => { let o = self.sub(n, "operand"); K::Many(vec![o]) }
            "call_expression" | "call" | "method_invocation" | "invocation_expression" | "function_call_expression" | "member_call_expression" | "scoped_call_expression" | "nullsafe_member_call_expression" | "explicit_constructor_invocation" => {
                let a = self.f(n, "arguments");
                // tagged`text ${x}`: the tag gets the values separately
                if a.is_some_and(|a| a.kind() == "template_string") { let c = self.sub(n, "function"); let v = self.x(a.unwrap()); let vals = match v.k { K::Join(p) => p.into_iter().filter(|x| !matches!(x.k, K::Str(_))).collect(), _ => vec![] }; return e(K::Call(b(c), vec![Arg { name: None, e: e(K::Str("tagged".into()), ln) }, Arg { name: None, e: e(K::List(vals), ln) }]), ln); }
                let mut args = self.args(a);
                let callee = match n.kind() {
                    "method_invocation" | "member_call_expression" | "scoped_call_expression" | "nullsafe_member_call_expression" => {
                        let name = self.f(n, "name").map(|x| self.t(x).to_string()).unwrap_or_default();
                        match self.f(n, "object").or(self.f(n, "scope")) {
                            Some(o) => { let mut ox = self.x(o); if let K::Const(c) = ox.k { ox.k = K::Var(c); } e(K::Member(b(ox), name), ln) }
                            None => e(K::Var(name), ln),
                        }
                    }
                    "call" if self.lang == Lang::Ruby => {
                        let name = self.f(n, "method").map(|x| self.t(x).to_string()).unwrap_or_else(|| "call".into());
                        if let Some(bl) = self.f(n, "block") { let id = self.func(bl, String::new()); args.push(Arg { name: None, e: e(K::Func(id), ln) }); }
                        match self.f(n, "receiver") { Some(o) => { let mut ox = self.x(o); if let K::Const(c) = ox.k { ox.k = K::Var(c); } e(K::Member(b(ox), name), ln) } None => e(K::Var(name), ln) }
                    }
                    _ => { let mut c = self.sub(n, "function"); if let K::Const(v) = c.k { c.k = K::Var(v); } if let K::Var(v) = &c.k { if v.contains('\\') { c.k = K::Var(v.rsplit('\\').next().unwrap_or("").into()); } } c }
                };
                return self.call(callee, args, ln);
            }
            "new_expression" | "object_creation_expression" | "implicit_object_creation_expression" | "composite_literal" => {
                if n.kind() == "composite_literal" { let v = self.f(n, "body").map(|x| self.x(x)).unwrap_or(e(K::Unknown, ln)); return e(K::Typed(self.f(n, "type").map(|t| self.t(t).into()).unwrap_or_default(), b(v)), ln); }
                let c = self.f(n, "constructor").or(self.f(n, "type")).or(named(n).into_iter().find(|c| !matches!(c.kind(), "arguments" | "argument_list")));
                let name = c.map(|c| self.t(c).split('<').next().unwrap_or("").trim_start_matches('\\').to_string()).unwrap_or_default();
                let mut args = self.args(self.f(n, "arguments").or(named(n).into_iter().find(|c| matches!(c.kind(), "arguments" | "argument_list"))));
                if let Some(i) = self.f(n, "initializer") { for c in named(i) { if c.kind() == "assignment_expression" { let v = self.sub(c, "right"); args.push(Arg { name: self.f(c, "left").map(|l| self.t(l).into()), e: v }); } else { let v = self.x(c); args.push(Arg { name: None, e: v }); } } }
                for c in named(n) { if matches!(c.kind(), "class_body" | "declaration_list") { let v = self.kids(c); drop(v); } }
                K::New(name, args)
            }
            "binary_expression" | "binary_operator" | "boolean_operator" | "binary" => return self.binary(n),
            "comparison_operator" => {
                let v = self.all(n);
                let mut c = n.walk();
                let op: String = n.children(&mut c).filter(|x| !x.is_named()).map(|x| self.t(x)).collect::<Vec<_>>().join(" ");
                let mut it = v.into_iter();
                match (it.next(), it.next()) {
                    (Some(l), Some(r)) => K::Cmp(match op.as_str() { "==" => Op::Eq, "!=" => Op::Ne, "in" => Op::In, "not in" => Op::NotIn, "<" => Op::Lt, ">" => Op::Gt, "<=" => Op::Le, ">=" => Op::Ge, _ => Op::Other }, b(l), b(r)),
                    _ => K::Unknown,
                }
            }
            "is_pattern_expression" | "instanceof_expression" => K::Cmp(Op::Other, b(self.sub(n, "expression")), b(e(K::Unknown, ln))),
            "not_operator" => K::Not(b(self.sub(n, "argument"))),
            "unary_expression" | "unary_op_expression" | "prefix_unary_expression" | "unary" | "unary_operator" => {
                let c = self.f(n, "argument").or(self.f(n, "operand")).or(named(n).last().copied());
                let v = c.map(|c| self.x(c)).unwrap_or(e(K::Unknown, ln));
                match self.t(n).trim_start().chars().next() { Some('!') => K::Not(b(v)), Some('+' | '-' | '~') => match v.k { K::Num(x) => K::Num(if self.t(n).starts_with('-') { -x } else { x }), _ => K::ToNum(b(v)) }, Some('&' | '*' | '@') => return v, _ if self.t(n).starts_with("not") => K::Not(b(v)), _ => K::Cmp(Op::Other, b(v), b(e(K::Unknown, ln))) }
            }
            "ternary_expression" | "conditional_expression" | "conditional" | "if_expression" => {
                if self.lang == Lang::Py { let mut v = self.all(n).into_iter(); return match (v.next(), v.next(), v.next()) { (Some(y), Some(c), Some(o)) => e(K::If(b(c), b(y), b(o)), ln), _ => e(K::Unknown, ln) }; }
                let c = self.sub(n, "condition");
                let o = self.sub(n, "alternative");
                match self.f(n, "consequence").or(self.f(n, "body")) { Some(y) => { let y = self.x(y); K::If(b(c), b(y), b(o)) } None => K::Or(b(c), b(o)) }
            }
            "assignment_expression" | "assignment" | "augmented_assignment_expression" | "augmented_assignment" | "operator_assignment" | "compound_assignment_expr" | "named_expression" | "reference_assignment_expression" => {
                let op = self.op(n);
                let l = self.f(n, "left").or(self.f(n, "name"));
                let r = self.f(n, "right").or(self.f(n, "value"));
                let (Some(l), Some(r)) = (l, r) else { return e(K::Unknown, ln) };
                if self.lang == Lang::Js { self.require(l, r); }
                let mut v = self.x(r);
                let t = self.x(l);
                if let K::Func(id) = v.k { if self.funcs[id].name.is_empty() { self.funcs[id].name = path(&t).and_then(|p| p.rsplit('.').next().map(String::from)).unwrap_or_default(); } }
                if matches!(op, "||=" | "??=" | "&&=") { let old = self.x(l); v = e(K::Or(b(old), b(v)), ln); return e(K::Set(b(t), b(v), false), ln); }
                let add = op.ends_with('=') && op.len() > 1 && !matches!(op, ":=");
                if add && !matches!(op, "+=" | ".=" | "<<=") { K::Set(b(t), b(e(K::ToNum(b(v)), ln)), false) } else { K::Set(b(t), b(v), add || (n.kind().starts_with("augmented") && matches!(op, "+=" | ".="))) }
            }
            "update_expression" | "postfix_unary_expression" | "inc_statement" | "dec_statement" => return self.many(n),
            "array" | "list" | "tuple" | "array_initializer" | "array_creation_expression" | "expression_list" | "literal_value" | "initializer_expression" | "implicit_array_creation_expression" | "set" | "string_array" | "symbol_array" | "pattern_list" | "tuple_pattern" | "list_pattern" | "array_pattern" | "list_literal" | "left_assignment_list" | "right_assignment_list" | "collection_expression" | "tuple_expression" => {
                let v = named(n);
                let pairs = v.iter().any(|c| c.kind() == "keyed_element" || (c.kind() == "array_element_initializer" && c.named_child_count() == 2));
                if pairs {
                    let mut d = Vec::new();
                    for c in v { let kids = named(c); if kids.len() == 2 { let key = if c.kind() == "keyed_element" { self.key(c) } else if matches!(kids[0].kind(), "string" | "encapsed_string" | "integer") { Some(self.t(kids[0]).trim_matches(['"', '\'']).to_string()) } else { None }; let val = kids[1]; let val = if val.kind() == "literal_element" { named(val).first().copied().unwrap_or(val) } else { val }; let x = self.x(val); d.push((key, x)); } else if let Some(k) = kids.first() { let x = self.x(*k); d.push((None, x)); } }
                    K::Dict(d)
                } else {
                    let mut out = Vec::new();
                    for c in v { match c.kind() { "array_type" | "dimensions_expr" | "integral_type" | "type_identifier" | "dimensions" | "implicit_type" => {} "array_initializer" | "initializer_expression" if matches!(n.kind(), "array_creation_expression" | "implicit_array_creation_expression") => return self.x(c), "array_element_initializer" | "literal_element" => { let x = self.many(c); out.push(x); } _ => { let x = self.x(c); out.push(x); } } }
                    K::List(out)
                }
            }
            "object" | "dictionary" | "hash" | "object_pattern" => {
                let mut d = Vec::new();
                for c in named(n) {
                    match c.kind() {
                        "pair" | "pair_pattern" => {
                            let key = self.key(c);
                            let v = self.sub(c, "value");
                            if let (K::Func(id), Some(k)) = (&v.k, &key) { if self.funcs[*id].name.is_empty() { self.funcs[*id].name = k.clone(); } }
                            d.push((key, v));
                        }
                        "method_definition" => { let id = self.func(c, String::new()); d.push((Some(self.funcs[id].name.clone()), e(K::Func(id), line(c)))); }
                        "shorthand_property_identifier" | "shorthand_property_identifier_pattern" => d.push((Some(self.t(c).into()), e(K::Var(self.t(c).into()), line(c)))),
                        "object_assignment_pattern" => { if let Some(l) = named(c).first() { d.push((Some(self.t(*l).into()), e(K::Var(self.t(*l).into()), line(c)))); } }
                        _ => { let x = self.many(c); d.push((None, x)); }
                    }
                }
                K::Dict(d)
            }
            "arrow_function" | "function_expression" | "function" | "generator_function" | "lambda" | "lambda_expression" | "anonymous_function" | "anonymous_function_creation_expression" | "func_literal" | "anonymous_method_expression" | "do_block" | "block" | "function_declaration" | "method_definition" => K::Func(self.func(n, String::new())),
            "cast_expression" | "type_conversion_expression" | "type_assertion_expression" => {
                let ty = self.f(n, "type").map(|t| self.t(t).to_string()).unwrap_or_default();
                let v = match self.f(n, "value").or(self.f(n, "operand")) { Some(v) => self.x(v), None => { let k = named(n); k.last().map(|c| self.x(*c)).unwrap_or(e(K::Unknown, ln)) } };
                if is_number(&ty) { K::ToNum(b(v)) } else { return v; }
            }
            "include_expression" | "include_once_expression" | "require_expression" | "require_once_expression" => { let v = self.many(n); K::Include(b(v)) }
            "print_intrinsic" => { let v = self.all(n); K::Call(b(e(K::Var("print".into()), ln)), v.into_iter().map(|e| Arg { name: None, e }).collect()) }
            "exit_statement" => K::Stop(self.all(n)),
            "throw_expression" | "return_statement" | "return" => { let v = self.all(n); K::Stop(v) }
            "parenthesized_expression" | "await_expression" | "await" | "non_null_expression" | "as_pattern" | "spread_element" | "parenthesized_statements" | "satisfies_expression" | "template_substitution" | "interpolation" | "clone_expression" | "error_suppression_expression" | "checked_expression" | "dictionary_splat" | "list_splat" | "variadic_unpacking" | "by_ref" | "expression_statement" | "then" | "ref_expression" | "literal_element" | "argument" | "splat_argument" | "in" | "pattern" | "constant_pattern" => {
                let kids = named(n);
                if kids.len() == 1 || matches!(n.kind(), "as_pattern" | "satisfies_expression" | "non_null_expression") {
                    let Some(c) = kids.first() else { return e(K::Unknown, ln) };
                    let v = self.x(*c);
                    if n.kind() == "as_pattern" { if let Some(a) = self.f(n, "alias") { let t = self.many(a); return e(K::Set(b(t), b(v), false), ln); } }
                    return v;
                }
                return self.many(n);
            }
            "as_expression" => { let kids = named(n); let Some(c) = kids.first() else { return e(K::Unknown, ln) }; return self.x(*c); }
            "sequence_expression" => K::Many(self.all(n)),
            "list_comprehension" | "set_comprehension" | "generator_expression" | "dictionary_comprehension" => {
                // [f(i) for i in xs]: i takes the value of xs, then the body
                let mut v = Vec::new();
                for c in named(n) { if c.kind() == "for_in_clause" { let t = self.sub(c, "left"); let o = self.sub(c, "right"); v.push(e(K::Set(b(t), b(e(K::Index(b(o), b(e(K::Unknown, ln))), ln)), false), ln)); } }
                let bd = match self.f(n, "body") { Some(x) if x.kind() == "pair" => self.sub(x, "value"), Some(x) => self.x(x), None => e(K::Unknown, ln) };
                v.push(e(K::List(vec![bd]), ln));
                K::Call(b(e(K::Var("last of".into()), ln)), v.into_iter().map(|e| Arg { name: None, e }).collect())
            }
            "jsx_expression" => return self.many(n),
            "jsx_element" | "jsx_self_closing_element" | "jsx_fragment" | "jsx_opening_element" => {
                let mut v = Vec::new();
                for c in named(n) {
                    if c.kind() == "jsx_attribute" {
                        let kids = named(c);
                        let name = kids.first().map(|x| self.t(*x)).unwrap_or("");
                        let Some(val) = kids.get(1) else { continue };
                        let x = self.x(*val);
                        if name == "dangerouslySetInnerHTML" { v.push(e(K::Call(b(e(K::Var("dangerouslySetInnerHTML".into()), line(c))), vec![Arg { name: None, e: x }]), line(c))); } else { v.push(x); }
                    } else if c.named_child_count() > 0 { let x = self.x(c); v.push(x); }
                }
                K::List(v)
            }
            "switch_expression" | "match_expression" | "if" | "unless" | "case" | "begin" | "rescue_modifier" => {
                let mut s = Vec::new();
                if self.lang == Lang::Ruby {
                    // x = if a then b else c end
                    let mut v = Vec::new();
                    for f in ["condition", "consequence", "alternative"] { if let Some(c) = self.f(n, f) { let x = self.many(c); v.push(x); } }
                    if v.len() == 3 { let mut it = v.into_iter(); return e(K::If(b(it.next().unwrap()), b(it.next().unwrap()), b(it.next().unwrap())), ln); }
                    return self.many(n);
                }
                for c in named(n) { let x = self.many(c); s.push(x); }
                K::Many(s)
            }
            "switch_rule" | "switch_expression_arm" | "match_conditional_expression" => { let kids = named(n); return kids.last().map(|c| self.x(*c)).unwrap_or(e(K::Unknown, ln)); }
            "class" | "class_expression" => { let mut o = Vec::new(); self.stmt(n, &mut o); K::Unknown }
            "lexical_declaration" | "variable_declaration" | "if_statement" | "for_statement" | "return_statement_" => { let mut o = Vec::new(); self.stmt(n, &mut o); K::Unknown }
            _ => { if n.named_child_count() == 0 { K::Unknown } else { K::Many(self.all(n)) } }
        };
        e(k, ln)
    }
}

pub fn is_number(ty: &str) -> bool {
    matches!(ty.trim().trim_end_matches('?'), "int" | "integer" | "long" | "short" | "byte" | "float" | "double" | "bool" | "boolean" | "Integer" | "Long" | "Double" | "Float" | "Boolean" | "number" | "int64" | "int32" | "uint" | "uint64" | "uint32" | "float64" | "decimal" | "Decimal" | "Guid" | "UUID" | "uuid.UUID" | "DateTime" | "LocalDate" | "PositiveInt" | "real" | "BigDecimal" | "BigInteger")
}

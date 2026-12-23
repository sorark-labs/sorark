//! AST visitor that inspects a single function body for storage calls, TTL extensions,
//! `require_auth` guards, `update_current_contract_wasm` invocations, loop nesting,
//! and Soroban `Symbol` string literals.

use super::const_eval::{eval_u64_expr, expr_to_compact_string, pat_to_ident_string};
use super::context::{
    ArithmeticSite, ParsedFunction, SiteRef, StorageOp, StorageOpKind, StorageUnwrapSite,
    SymbolLiteralCall, WasmUpgradeCall, WeakRandomnessSite,
};
use super::types::syn_type_to_typeref;
use proc_macro2::Span;
use sorark_ir::{StorageTier, TypeRef};
use std::collections::{HashMap, HashSet};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    BinOp, Expr, ExprBinary, ExprCall, ExprForLoop, ExprLit, ExprLoop, ExprMacro, ExprMethodCall,
    ExprPath, ExprWhile, FnArg, Lit, Local, Pat, Stmt,
};

/// Intra-function AST visitor that tracks local variable types, storage operations,
/// loop depth, symbol literals, authorization checks, and helper calls.
pub(super) struct FnBodyAnalyzer<'a> {
    source_lines: &'a [&'a str],
    constants: &'a HashMap<String, u64>,
    local_var_types: HashMap<String, TypeRef>,
    storage_ops: Vec<StorageOp>,
    symbol_literals: Vec<SymbolLiteralCall>,
    loop_depth: usize,
    has_require_auth: bool,
    wasm_upgrade_calls: Vec<WasmUpgradeCall>,
    called_functions: Vec<String>,
    /// Next visit-order index handed out to storage ops and external calls.
    seq: usize,
    /// Locals bound to `XxxClient::new(...)`; their method calls are external.
    client_vars: HashSet<String>,
    external_calls: Vec<SiteRef>,
    storage_unwraps: Vec<StorageUnwrapSite>,
    arithmetic_ops: Vec<ArithmeticSite>,
    ledger_time_vars: HashMap<String, String>,
    weak_randomness_sites: Vec<WeakRandomnessSite>,
    has_event_publish: bool,
}

impl<'a> FnBodyAnalyzer<'a> {
    /// Creates a new body analyzer for a function within a file whose lines and constants are known.
    pub(super) fn new(source_lines: &'a [&'a str], constants: &'a HashMap<String, u64>) -> Self {
        Self {
            source_lines,
            constants,
            local_var_types: HashMap::new(),
            storage_ops: Vec::new(),
            symbol_literals: Vec::new(),
            loop_depth: 0,
            has_require_auth: false,
            wasm_upgrade_calls: Vec::new(),
            called_functions: Vec::new(),
            seq: 0,
            client_vars: HashSet::new(),
            external_calls: Vec::new(),
            storage_unwraps: Vec::new(),
            arithmetic_ops: Vec::new(),
            ledger_time_vars: HashMap::new(),
            weak_randomness_sites: Vec::new(),
            has_event_publish: false,
        }
    }

    /// Returns the next visit-order index.
    fn next_seq(&mut self) -> usize {
        let current = self.seq;
        self.seq += 1;
        current
    }

    /// Returns the ledger time method (`"timestamp"` or `"sequence"`) if `expr`
    /// originates from `env.ledger().timestamp()` / `sequence()` or a local bound to one.
    fn extract_ledger_time_source(&self, expr: &Expr) -> Option<String> {
        match expr {
            Expr::Paren(p) => self.extract_ledger_time_source(&p.expr),
            Expr::Reference(r) => self.extract_ledger_time_source(&r.expr),
            Expr::Cast(c) => self.extract_ledger_time_source(&c.expr),
            Expr::Path(ep) if ep.path.segments.len() == 1 => {
                let name = ep.path.segments[0].ident.to_string();
                self.ledger_time_vars.get(&name).cloned()
            }
            Expr::MethodCall(mc) => {
                let method = mc.method.to_string();
                if (method == "timestamp" || method == "sequence")
                    && let Expr::MethodCall(inner) = &*mc.receiver
                    && inner.method == "ledger"
                {
                    return Some(method);
                }
                None
            }
            _ => None,
        }
    }

    /// Returns the name of a 128-bit integer local used directly as an operand.
    fn wide_int_operand(&self, expr: &Expr) -> Option<String> {
        match expr {
            Expr::Paren(p) => self.wide_int_operand(&p.expr),
            Expr::Reference(r) => self.wide_int_operand(&r.expr),
            Expr::Path(ep) if ep.path.segments.len() == 1 => {
                let name = ep.path.segments[0].ident.to_string();
                match self.local_var_types.get(&name) {
                    Some(TypeRef::I128 | TypeRef::U128) => Some(name),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// Returns `true` if the method call invokes another contract.
    fn is_external_call(&self, node: &ExprMethodCall) -> bool {
        let name = node.method.to_string();
        if name == "invoke_contract" || name == "try_invoke_contract" {
            return true;
        }
        match &*node.receiver {
            Expr::Path(ep) if ep.path.segments.len() == 1 => self
                .client_vars
                .contains(&ep.path.segments[0].ident.to_string()),
            other => is_client_constructor(other),
        }
    }

    /// Seeds `local_var_types` with the declared parameter types of the function signature.
    pub(super) fn seed_fn_inputs(
        &mut self,
        inputs: &syn::punctuated::Punctuated<FnArg, syn::Token![,]>,
    ) {
        for arg in inputs {
            if let FnArg::Typed(pat_ty) = arg
                && let Some(ident) = pat_to_ident_string(&pat_ty.pat)
            {
                self.local_var_types
                    .insert(ident, syn_type_to_typeref(&pat_ty.ty));
            }
        }
    }

    /// Converts the accumulated visitor state into a [`ParsedFunction`].
    pub(super) fn into_parsed_function(
        self,
        name: String,
        kind: super::context::FunctionKind,
        file: &str,
        line: usize,
        column: usize,
    ) -> ParsedFunction {
        ParsedFunction {
            name,
            qualified_name: None,
            kind,
            file: file.to_string(),
            line,
            column,
            storage_ops: self.storage_ops,
            symbol_literals: self.symbol_literals,
            has_direct_require_auth: self.has_require_auth,
            wasm_upgrade_calls: self.wasm_upgrade_calls,
            called_functions: self.called_functions,
            external_calls: self.external_calls,
            storage_unwraps: self.storage_unwraps,
            arithmetic_ops: self.arithmetic_ops,
            weak_randomness_sites: self.weak_randomness_sites,
            has_event_publish: self.has_event_publish,
        }
    }

    /// Extracts `(1_based_line, 1_based_col, trimmed_source_line)` for a `proc_macro2::Span`.
    fn line_snippet(&self, span: Span) -> (usize, usize, String) {
        let start = span.start();
        let line = start.line.max(1);
        let col = start.column + 1;
        let snippet = self
            .source_lines
            .get(line - 1)
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        (line, col, snippet)
    }

    /// Records the type of a local `let` binding from either its explicit type annotation
    /// or its initializer expression.
    fn record_local_binding(&mut self, local: &Local) {
        match &local.pat {
            Pat::Type(pat_ty) => {
                if let Some(var_name) = pat_to_ident_string(&pat_ty.pat) {
                    self.local_var_types
                        .insert(var_name.clone(), syn_type_to_typeref(&pat_ty.ty));
                    if let Some(init) = &local.init
                        && let Some(src) = self.extract_ledger_time_source(&init.expr)
                    {
                        self.ledger_time_vars.insert(var_name, src);
                    }
                }
            }
            Pat::Ident(pat_ident) => {
                let var_name = pat_ident.ident.to_string();
                if let Some(init) = &local.init
                    && let Some(inferred) = self.infer_expr_type(&init.expr)
                {
                    self.local_var_types.insert(var_name.clone(), inferred);
                }
                if let Some(init) = &local.init
                    && let Some(src) = self.extract_ledger_time_source(&init.expr)
                {
                    self.ledger_time_vars.insert(var_name.clone(), src);
                }
                if let Some(init) = &local.init
                    && is_client_constructor(&init.expr)
                {
                    self.client_vars.insert(var_name);
                }
            }
            _ => {}
        }
    }

    /// Infers the [`TypeRef`] of a value expression passed to `storage().set(&key, &val)`.
    fn infer_expr_type(&self, expr: &Expr) -> Option<TypeRef> {
        match expr {
            Expr::Reference(r) => self.infer_expr_type(&r.expr),
            Expr::Paren(p) => self.infer_expr_type(&p.expr),
            Expr::Path(ep) if ep.path.segments.len() == 1 => {
                let var_name = ep.path.segments[0].ident.to_string();
                self.local_var_types.get(&var_name).cloned()
            }
            Expr::Struct(es) => es
                .path
                .segments
                .last()
                .map(|seg| TypeRef::Custom(seg.ident.to_string())),
            Expr::Call(call) => infer_constructor_call_type(call),
            Expr::MethodCall(mc) if mc.method == "clone" => self.infer_expr_type(&mc.receiver),
            Expr::Macro(mac) => infer_soroban_macro_type(mac),
            _ => None,
        }
    }

    /// Records a storage method call (`set`, `update`, `extend_ttl`, `get`, `remove`, `has`).
    fn record_storage_method_call(
        &mut self,
        node: &ExprMethodCall,
        tier: StorageTier,
        kind: StorageOpKind,
    ) {
        let (line, column, snippet) = self.line_snippet(node.method.span());
        let key_expr = node.args.first().map(expr_to_compact_string);
        let value_expr = node.args.get(1).map(expr_to_compact_string);
        let inferred_value_type = node.args.get(1).and_then(|arg| self.infer_expr_type(arg));
        let ttl_bounds = if kind == StorageOpKind::ExtendTtl {
            Some(self.extract_ttl_bounds(node, tier))
        } else {
            None
        };

        let seq = self.next_seq();
        self.storage_ops.push(StorageOp {
            seq,
            tier,
            kind,
            key_expr,
            value_expr,
            inferred_value_type,
            ttl_bounds,
            in_loop: self.loop_depth > 0,
            line,
            column,
            snippet,
        });
    }

    /// Evaluates `(threshold, extend_to)` arguments on an `extend_ttl` invocation.
    fn extract_ttl_bounds(
        &self,
        node: &ExprMethodCall,
        tier: StorageTier,
    ) -> (Option<u64>, Option<u64>) {
        let (thresh_idx, extend_idx) = match tier {
            StorageTier::Instance => (0, 1),
            StorageTier::Persistent | StorageTier::Temporary => (1, 2),
        };
        let threshold = node
            .args
            .get(thresh_idx)
            .and_then(|e| eval_u64_expr(e, self.constants));
        let extend_to = node
            .args
            .get(extend_idx)
            .and_then(|e| eval_u64_expr(e, self.constants));
        (threshold, extend_to)
    }

    /// Records `symbol_short!("...")` macro calls for static length/charset validation (`ARK-STOR-007`).
    fn check_symbol_short_macro(&mut self, node: &ExprMacro) {
        let Some(last) = node.mac.path.segments.last() else {
            return;
        };
        if last.ident != "symbol_short" {
            return;
        }
        if let Ok(Lit::Str(lit_str)) = syn::parse2::<Lit>(node.mac.tokens.clone()) {
            let (line, column, snippet) = self.line_snippet(last.ident.span());
            self.symbol_literals.push(SymbolLiteralCall {
                is_short: true,
                value: lit_str.value(),
                line,
                column,
                snippet,
            });
        }
    }

    /// Records `Symbol::new(&env, "...")` function calls for static length/charset validation (`ARK-STOR-007`).
    fn check_symbol_new_call(&mut self, node: &ExprCall) {
        let Expr::Path(ExprPath { path, .. }) = &*node.func else {
            return;
        };
        let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
        if segs.len() >= 2
            && segs[segs.len() - 2] == "Symbol"
            && segs[segs.len() - 1] == "new"
            && let Some(Expr::Lit(ExprLit {
                lit: Lit::Str(lit_str),
                ..
            })) = node.args.get(1)
        {
            let (line, column, snippet) = self.line_snippet(path.span());
            self.symbol_literals.push(SymbolLiteralCall {
                is_short: false,
                value: lit_str.value(),
                line,
                column,
                snippet,
            });
        }
    }
}

impl<'ast> Visit<'ast> for FnBodyAnalyzer<'_> {
    fn visit_stmt(&mut self, stmt: &'ast Stmt) {
        if let Stmt::Local(local) = stmt {
            self.record_local_binding(local);
        }
        visit::visit_stmt(self, stmt);
    }

    fn visit_expr_for_loop(&mut self, node: &'ast ExprForLoop) {
        visit::visit_expr(self, &node.expr);
        self.loop_depth += 1;
        visit::visit_block(self, &node.body);
        self.loop_depth -= 1;
    }

    fn visit_expr_while(&mut self, node: &'ast ExprWhile) {
        self.loop_depth += 1;
        visit::visit_expr_while(self, node);
        self.loop_depth -= 1;
    }

    fn visit_expr_loop(&mut self, node: &'ast ExprLoop) {
        self.loop_depth += 1;
        visit::visit_expr_loop(self, node);
        self.loop_depth -= 1;
    }

    fn visit_expr_macro(&mut self, node: &'ast ExprMacro) {
        self.check_symbol_short_macro(node);
        visit::visit_expr_macro(self, node);
    }

    fn visit_expr_binary(&mut self, node: &'ast ExprBinary) {
        visit::visit_expr_binary(self, node);
        if matches!(node.op, BinOp::Rem(_) | BinOp::RemAssign(_)) {
            if let Some(source_method) = self
                .extract_ledger_time_source(&node.left)
                .or_else(|| self.extract_ledger_time_source(&node.right))
            {
                let (line, column, snippet) = self.line_snippet(node.op.span());
                self.weak_randomness_sites.push(WeakRandomnessSite {
                    line,
                    column,
                    snippet,
                    source_method,
                });
            }
            return;
        }
        let operator = match &node.op {
            BinOp::Add(_) => "+",
            BinOp::Sub(_) => "-",
            BinOp::Mul(_) => "*",
            BinOp::AddAssign(_) => "+=",
            BinOp::SubAssign(_) => "-=",
            BinOp::MulAssign(_) => "*=",
            _ => return,
        };
        let operand = self
            .wide_int_operand(&node.left)
            .or_else(|| self.wide_int_operand(&node.right));
        if let Some(operand) = operand {
            let (line, column, snippet) = self.line_snippet(node.op.span());
            self.arithmetic_ops.push(ArithmeticSite {
                line,
                column,
                snippet,
                operator: operator.to_string(),
                operand,
            });
        }
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        // Visit receiver and arguments first so statement execution order is preserved.
        visit::visit_expr_method_call(self, node);

        let method_name = node.method.to_string();
        if method_name == "publish" {
            self.has_event_publish = true;
        }

        if self.is_external_call(node) {
            let seq = self.next_seq();
            let (line, column, snippet) = self.line_snippet(node.method.span());
            self.external_calls.push(SiteRef {
                seq,
                line,
                column,
                snippet,
            });
        }

        if (method_name == "unwrap" || method_name == "expect")
            && let Expr::MethodCall(get) = &*node.receiver
            && get.method == "get"
            && let Some(tier) = detect_storage_tier_on_receiver(&get.receiver)
        {
            let (line, column, snippet) = self.line_snippet(node.method.span());
            self.storage_unwraps.push(StorageUnwrapSite {
                tier,
                method: method_name.clone(),
                line,
                column,
                snippet,
            });
        }

        if method_name == "require_auth" || method_name == "require_auth_for_args" {
            self.has_require_auth = true;
            return;
        }

        if method_name == "update_current_contract_wasm" {
            let (line, column, snippet) = self.line_snippet(node.method.span());
            self.wasm_upgrade_calls.push(WasmUpgradeCall {
                line,
                column,
                snippet,
                auth_seen_before_call: self.has_require_auth,
            });
            return;
        }

        if let Some(tier) = detect_storage_tier_on_receiver(&node.receiver) {
            if let Some(kind) = StorageOpKind::from_method_name(&method_name) {
                self.record_storage_method_call(node, tier, kind);
            }
        } else {
            self.called_functions.push(method_name);
        }
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        visit::visit_expr_call(self, node);
        self.check_symbol_new_call(node);
        if let Expr::Path(ExprPath { path, .. }) = &*node.func {
            let segs: Vec<String> = path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .filter(|s| !matches!(s.as_str(), "crate" | "self" | "super" | "Self"))
                .collect();
            if segs.len() >= 2 {
                self.called_functions.push(format!(
                    "{}::{}",
                    segs[segs.len() - 2],
                    segs[segs.len() - 1]
                ));
            } else if let Some(last) = segs.last() {
                self.called_functions.push(last.clone());
            }
        }
    }
}

/// Returns `true` for `XxxClient::new(...)` constructor expressions.
fn is_client_constructor(expr: &Expr) -> bool {
    let Expr::Call(call) = expr else {
        return false;
    };
    let Expr::Path(ExprPath { path, .. }) = &*call.func else {
        return false;
    };
    let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    segs.len() >= 2 && segs[segs.len() - 1] == "new" && segs[segs.len() - 2].ends_with("Client")
}

/// Walks chained receiver calls (`env.storage().instance()`) to identify the [`StorageTier`].
fn detect_storage_tier_on_receiver(receiver: &Expr) -> Option<StorageTier> {
    let Expr::MethodCall(mc) = receiver else {
        return None;
    };
    StorageTier::from_accessor(&mc.method.to_string())
        .or_else(|| detect_storage_tier_on_receiver(&mc.receiver))
}

/// Infers collection/buffer types from constructor calls such as `Map::new(&env)` or `Vec::new(&env)`.
fn infer_constructor_call_type(call: &ExprCall) -> Option<TypeRef> {
    let Expr::Path(ExprPath { path, .. }) = &*call.func else {
        return None;
    };
    let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    if segs.len() < 2 {
        return None;
    }
    match segs[segs.len() - 2].as_str() {
        "Map" => Some(TypeRef::Map {
            key: Box::new(TypeRef::Val),
            value: Box::new(TypeRef::Val),
        }),
        "Vec" => Some(TypeRef::Vec(Box::new(TypeRef::Val))),
        "Bytes" => Some(TypeRef::Bytes),
        "String" => Some(TypeRef::String),
        _ => None,
    }
}

/// Infers collection types constructed via Soroban macros (`vec![&env, ...]`, `map![&env, ...]`).
fn infer_soroban_macro_type(mac: &syn::ExprMacro) -> Option<TypeRef> {
    let name = mac.mac.path.segments.last()?.ident.to_string();
    match name.as_str() {
        "vec" => Some(TypeRef::Vec(Box::new(TypeRef::Val))),
        "map" => Some(TypeRef::Map {
            key: Box::new(TypeRef::Val),
            value: Box::new(TypeRef::Val),
        }),
        "bytes" => Some(TypeRef::Bytes),
        _ => None,
    }
}

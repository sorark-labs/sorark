//! ARK-AUTH-002 helper: detect authorization checks placed after state mutations.

/// Returns true when a storage-mutating statement appears before the first
/// `require_auth` / `require_auth_for_args` call in an ordered statement list.
///
/// Each tuple is `(line_number, source_line)`. Lines containing
/// `// sorark-ignore: ARK-AUTH-002` are excluded from consideration.
#[must_use]
pub fn auth_after_state_mutation(statements: &[(usize, &str)]) -> bool {
    let mut saw_mutation = false;
    for (_, line) in statements {
        if line.contains("sorark-ignore: ARK-AUTH-002") {
            continue;
        }
        if line.contains("require_auth(") || line.contains("require_auth_for_args(") {
            return saw_mutation;
        }
        if line.contains(".set(&")
            || line.contains(".remove(&")
            || line.contains("env.storage()")
        {
            saw_mutation = true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::auth_after_state_mutation;

    #[test]
    fn flags_auth_after_mutation() {
        let lines = vec![
            (1, "env.storage().instance().set(&DataKey::Admin, &admin);"),
            (2, "admin.require_auth();"),
        ];
        assert!(auth_after_state_mutation(&lines));
    }

    #[test]
    fn allows_auth_before_mutation_and_ignore_comment() {
        let guarded = vec![
            (1, "admin.require_auth();"),
            (2, "env.storage().instance().set(&DataKey::Admin, &admin);"),
        ];
        assert!(!auth_after_state_mutation(&guarded));

        let ignored = vec![
            (1, "env.storage().instance().set(&DataKey::Admin, &admin); // sorark-ignore: ARK-AUTH-002"),
            (2, "admin.require_auth();"),
        ];
        assert!(!auth_after_state_mutation(&ignored));
    }
}

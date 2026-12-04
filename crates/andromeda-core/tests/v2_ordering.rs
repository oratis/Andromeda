use andromeda_core::{
    ConfirmationPolicy, NetworkNeed, PermissionMode, action::is_reserved_env_name,
};

#[test]
fn combination_uses_security_order_independently_of_declaration_order() {
    use ConfirmationPolicy::{Always, Never, OncePerSession};
    use NetworkNeed::{Allowlist, Full, GatewayOnly, None};
    use PermissionMode::{AskMutating, Auto, ReadOnly};
    let confirmations = [Never, OncePerSession, Always];
    let modes = [Auto, AskMutating, ReadOnly];
    let networks = [None, GatewayOnly, Allowlist, Full];
    for (i, a) in confirmations.iter().enumerate() {
        for (j, b) in confirmations.iter().enumerate() {
            assert_eq!(a.stricter(*b), confirmations[i.max(j)]);
            assert_eq!(modes[i].stricter(modes[j]), modes[i.max(j)]);
        }
    }
    for (i, a) in networks.iter().enumerate() {
        for (j, b) in networks.iter().enumerate() {
            assert_eq!(a.narrower(*b), networks[i.min(j)]);
        }
    }
}

#[test]
fn environment_reserved_names_match_the_posix_contract() {
    for name in [
        "PATH",
        "HOME",
        "LISA_TOKEN",
        "LD_PRELOAD",
        "andromeda_data",
        "NO_pRoxY",
    ] {
        assert!(is_reserved_env_name(name));
    }
    for name in [
        "USER",
        "EDITOR",
        "path",
        "HOMELESS",
        "lisa_note",
        "PROXY_HINT",
    ] {
        assert!(!is_reserved_env_name(name));
    }
}

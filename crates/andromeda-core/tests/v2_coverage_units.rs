use andromeda_core::{Action, EnvPolicy, ExecLimits, NetworkNeed};

#[test]
fn moving_requires_delete_at_source_and_write_at_destination() {
    let action = Action::MoveFile {
        source: "/work/old".into(),
        destination: "/archive/new".into(),
    };
    assert_eq!(
        action.coverage_units(),
        vec![
            Action::DeleteFile {
                path: "/work/old".into()
            },
            Action::WriteFile {
                path: "/archive/new".into()
            },
        ]
    );
}

#[test]
fn execution_preserves_its_exact_action_and_each_requested_write_root() {
    let mut execute = Action::Execute {
        program: "/usr/bin/cargo".into(),
        args: vec!["check".into()],
        cwd: "/work".into(),
        env: EnvPolicy::Minimal,
        network: NetworkNeed::None,
        write_roots: vec![],
        limits: ExecLimits {
            wall_seconds: 5,
            cpu_seconds: None,
            memory_bytes: None,
            max_processes: None,
            output_bytes: 1024,
        },
    };
    assert_eq!(execute.coverage_units(), vec![execute.clone()]);
    if let Action::Execute { write_roots, .. } = &mut execute {
        write_roots.extend(["/work/target".into(), "/tmp".into()]);
    }
    assert_eq!(
        execute.coverage_units(),
        vec![
            execute.clone(),
            Action::WriteFile {
                path: "/work/target".into()
            },
            Action::WriteFile {
                path: "/tmp".into()
            },
        ]
    );
}

#[test]
fn simple_actions_remain_single_units() {
    let read = Action::ReadFile {
        path: "/work/input".into(),
    };
    assert_eq!(read.coverage_units(), vec![read.clone()]);
    assert_eq!(Action::Reason.coverage_units(), vec![Action::Reason]);
}

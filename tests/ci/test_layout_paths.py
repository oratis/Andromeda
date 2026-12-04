import unittest
from pathlib import Path

from check_layout_paths import violations


class LayoutGuardTests(unittest.TestCase):
    def test_only_the_test_module_is_excluded(self):
        text = '''
const HELP: &str = "#[cfg(test)] mod fake {";
#[cfg(test)]
mod test_cases {
    fn fixture() { let expected = "/run/andromeda/test"; }
    const BRACES: &str = r##"} {"##;
}
fn runtime() { let path = "/run/andromeda/andromedad.sock"; }
'''
        self.assertEqual(violations(Path("crates/ex/src/main.rs"), text),
                         ["crates/ex/src/main.rs:8: /run/andromeda"])

    def test_standalone_test_function_keeps_following_production_in_scope(self):
        text = """
#[test]
fn fixture() { let file = "/etc/andromeda/fixture"; }
fn cli() { let file = "/etc/andromeda/andromedad.toml"; }
"""
        self.assertEqual(violations(Path("app.rs"), text), ["app.rs:4: /etc/andromeda"])

    def test_ring0_deploy_data_exceptions_match_only_the_three_named_declarations(self):
        protected = Path("crates/andromeda-policy/builtin/builtin.toml")
        for name, root, access in [("deploy_config", "/etc/andromeda", "any"),
                                   ("kernel_install", "/usr/lib/andromeda", "write"),
                                   ("runtime_dir", "/run/andromeda", "any")]:
            line = f'{{ id = "{name}", roots = ["{root}"], access = "{access}" }},'
            self.assertFalse(violations(protected, line))
            self.assertTrue(violations(protected, line.replace(name, "another")))
            self.assertTrue(violations(protected.with_name("extra.toml"), line))
            self.assertTrue(violations(protected, line + ' # see /run/andromeda'))

    def test_platform_paths_in_new_sources_and_config_are_detected(self):
        for file, literal in [("src/probe.ts", "/usr/local/lib/andromeda"),
                              ("images/linux/build.sh", "/usr/bin/andromedad"),
                              ("platforms/cfg.toml", "/var/lib/andromeda-taskd/state")]:
            self.assertTrue(violations(Path(file), literal))
        for file in ["crates/foo/tests/install.rs", "docs/guide.md", "images/linux/Containerfile"]:
            self.assertFalse(violations(Path(file), "/var/lib/andromeda"))

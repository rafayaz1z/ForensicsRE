"""Gap G23: a statically linked ELF program imports nothing, so the import rules never saw it. For an UNSTRIPPED static
program the names of the library functions linked into it are a new fact, "linked", and four rules ask for it too
(elf.exec.reverse_shell, elf.exec.bind_shell, any.net.sockets, elf.anti.debug): rule pack 0.6.0.
A stripped static program has no names: still not seen (the rest of G23)."""
import unittest

from forensicsre.engines.binary import capabilities, elf
from tests.builders import build_elf

SHELL = b"/bin/sh\x00"


def static(names, rodata=SHELL, stripped=False):
    return build_elf(etype=2, interp=None, dynamic=False, needed=(), imports=(), rodata=rodata,
                     static_symbols=None if stripped else [(n, "FUNC") for n in names])


def ids(data):
    parsed = elf.parse(data)
    return {c["id"] for c in capabilities.analyze(data, parsed)["capabilities"]}


class FactTests(unittest.TestCase):
    def test_static_program_has_the_linked_fact(self):
        f = capabilities.build_features(elf.parse(static(["dup2", "connect"])))
        self.assertEqual(f["linked"], {"dup2", "connect"})
        self.assertEqual(f["import"], set())

    def test_dynamic_program_has_no_linked_fact(self):
        data = build_elf(static_symbols=[("connect", "FUNC")])
        f = capabilities.build_features(elf.parse(data))
        self.assertNotIn("linked", f)

    def test_why_says_linked_in(self):
        data = static(["socket", "connect"], rodata=None)
        caps = capabilities.analyze(data, elf.parse(data))["capabilities"]
        why = next(c["why"] for c in caps if c["id"] == "any.net.sockets")
        self.assertTrue(any("links in" in w for w in why), why)


class MustFire(unittest.TestCase):
    def test_reverse_shell(self):
        self.assertIn("elf.exec.reverse_shell", ids(static(["dup2", "connect", "execve"])))

    def test_bind_shell(self):
        self.assertIn("elf.exec.bind_shell", ids(static(["bind", "listen", "accept", "dup2", "execve"])))

    def test_sockets(self):
        self.assertIn("any.net.sockets", ids(static(["socket", "connect"], rodata=None)))

    def test_anti_debug(self):
        self.assertIn("elf.anti.debug", ids(static(["ptrace"], rodata=None)))


class MustNotFire(unittest.TestCase):
    def test_shell_rule_still_needs_the_shell_path(self):
        self.assertNotIn("elf.exec.reverse_shell", ids(static(["dup2", "connect", "execve"], rodata=None)))

    def test_compact_rule_unchanged_for_static(self):
        self.assertNotIn("elf.exec.compact_remote_shell", ids(static(["dup2", "connect", "execve"])))

    def test_stripped_static_still_not_seen(self):
        self.assertEqual(ids(static(["dup2", "connect", "execve"], stripped=True)) &
                         {"elf.exec.reverse_shell", "any.net.sockets"}, set())

    def test_dynamic_program_with_own_function_names(self):
        data = build_elf(imports=("puts",), static_symbols=[("connect", "FUNC"), ("socket", "FUNC")], rodata=SHELL)
        self.assertNotIn("any.net.sockets", ids(data))


class PackVersion(unittest.TestCase):
    def test_pack_version(self):
        from forensicsre.engines.rules import load_rule_packs
        self.assertEqual(load_rule_packs(capabilities.project_root()).sources[0]["version"], "0.8.0")


if __name__ == "__main__":
    unittest.main()

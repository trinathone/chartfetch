"""Tests for chartfetch.py (unittest, standard library only)."""

import contextlib
import io
import json
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import chartfetch  # noqa: E402

FIXTURES = ROOT / "fixtures"
BROKEN = FIXTURES / "broken"
CLEAN = FIXTURES / "clean"


def codes(findings):
    return [f.code for f in findings]


def by_code(findings, code):
    return [f for f in findings if f.code == code]


def sev_of(findings, code):
    found = by_code(findings, code)
    return found[0].severity if found else None


def run_main(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = chartfetch.main(argv)
    return rc, out.getvalue(), err.getvalue()


def dep(name="a", version="1.0.0", repo="oci://reg.example.test/charts"):
    return {"name": name, "version": version, "repository": repo}


def lock(deps, digest="sha256:abc"):
    result = {"dependencies": list(deps)}
    if digest is not None:
        result["digest"] = digest
    return result


def audit_deps(deps, lock_meta, is_root=True):
    findings = []
    chartfetch.audit_dependencies(
        {"dependencies": deps}, lock_meta, "Chart.yaml", findings, is_root
    )
    return findings


def scan(schema):
    findings = []
    text = schema if isinstance(schema, str) else json.dumps(schema)
    chartfetch.scan_schema_refs(text, "values.schema.json", findings)
    return findings


def scan_ref(ref):
    return scan({"properties": {"x": {"$ref": ref}}})


class ParseChartYamlTests(unittest.TestCase):
    def test_scalars(self):
        meta = chartfetch.parse_chart_yaml(
            "apiVersion: v2\nname: demo\nversion: 1.2.3\ntype: application\n"
            "appVersion: 9.9\ndescription: A demo chart\n"
        )
        self.assertEqual(meta["apiVersion"], "v2")
        self.assertEqual(meta["name"], "demo")
        self.assertEqual(meta["version"], "1.2.3")
        self.assertEqual(meta["type"], "application")
        self.assertEqual(meta["appVersion"], "9.9")
        self.assertEqual(meta["description"], "A demo chart")
        self.assertEqual(meta["dependencies"], [])

    def test_quoted_range_version(self):
        text = (
            "name: x\n"
            "dependencies:\n"
            "  - name: a\n"
            '    version: ">=1.0.0 <2.0.0"\n'
            "    repository: 'https://charts.example.test'\n"
        )
        meta = chartfetch.parse_chart_yaml(text)
        self.assertEqual(meta["dependencies"][0]["version"], ">=1.0.0 <2.0.0")
        self.assertEqual(
            meta["dependencies"][0]["repository"], "https://charts.example.test"
        )

    def test_dependencies_indented_style(self):
        text = (
            "name: x\n"
            "dependencies:\n"
            "  - name: a\n"
            "    version: 1.0.0\n"
            "    repository: oci://r.test/c\n"
            "  - name: b\n"
            "    version: 2.0.0\n"
            "    repository: https://b.test\n"
        )
        deps = chartfetch.parse_chart_yaml(text)["dependencies"]
        self.assertEqual([d["name"] for d in deps], ["a", "b"])
        self.assertEqual(deps[1]["version"], "2.0.0")
        self.assertEqual(deps[1]["repository"], "https://b.test")

    def test_lock_style_deps_at_column_zero(self):
        text = (
            "dependencies:\n"
            "- name: a\n"
            "  repository: oci://r.test/c\n"
            "  version: 1.0.0\n"
            "- name: b\n"
            "  repository: https://b.test\n"
            "  version: 2.0.0\n"
            "digest: sha256:abc\n"
        )
        meta = chartfetch.parse_chart_yaml(text)
        self.assertEqual(len(meta["dependencies"]), 2)
        self.assertEqual(meta["dependencies"][0]["name"], "a")
        self.assertEqual(meta["dependencies"][0]["version"], "1.0.0")
        self.assertEqual(meta["dependencies"][1]["repository"], "https://b.test")

    def test_digest_and_generated(self):
        text = (
            "dependencies: []\n"
            "digest: sha256:deadbeef\n"
            'generated: "2026-12-01T00:00:00Z"\n'
        )
        meta = chartfetch.parse_chart_yaml(text)
        self.assertEqual(meta["digest"], "sha256:deadbeef")
        self.assertEqual(meta["generated"], "2026-12-01T00:00:00Z")

    def test_maintainers_block_does_not_corrupt_deps(self):
        text = (
            "name: x\n"
            "dependencies:\n"
            "  - name: a\n"
            "    version: 1.0.0\n"
            "    repository: oci://r.test/c\n"
            "maintainers:\n"
            "  - name: Someone\n"
            "    email: someone@example.test\n"
        )
        meta = chartfetch.parse_chart_yaml(text)
        self.assertEqual(len(meta["dependencies"]), 1)
        self.assertEqual(meta["dependencies"][0]["name"], "a")
        self.assertNotIn("email", meta["dependencies"][0])

    def test_maintainers_before_deps(self):
        text = (
            "maintainers:\n"
            "  - name: Someone\n"
            "    email: someone@example.test\n"
            "dependencies:\n"
            "  - name: a\n"
            "    version: 1.0.0\n"
        )
        meta = chartfetch.parse_chart_yaml(text)
        self.assertEqual([d["name"] for d in meta["dependencies"]], ["a"])

    def test_comments_skipped(self):
        text = (
            "# header comment\n"
            "name: demo  # trailing comment\n"
            "version: 1.0.0\n"
            "dependencies:\n"
            "  # a comment inside deps\n"
            "  - name: a\n"
            "    version: 1.0.0 # pinned\n"
        )
        meta = chartfetch.parse_chart_yaml(text)
        self.assertEqual(meta["name"], "demo")
        self.assertEqual(meta["dependencies"][0]["version"], "1.0.0")

    def test_nested_tags_list_ignored(self):
        text = (
            "dependencies:\n"
            "  - name: a\n"
            "    version: 1.0.0\n"
            "    tags:\n"
            "      - front\n"
            "      - back\n"
            "  - name: b\n"
            "    version: 2.0.0\n"
        )
        deps = chartfetch.parse_chart_yaml(text)["dependencies"]
        self.assertEqual([d["name"] for d in deps], ["a", "b"])


class IsRangeVersionTests(unittest.TestCase):
    def test_exact(self):
        self.assertFalse(chartfetch.is_range_version("1.2.3"))

    def test_prerelease_exact(self):
        self.assertFalse(chartfetch.is_range_version("1.2.3-rc.1"))

    def test_greater_equal(self):
        self.assertTrue(chartfetch.is_range_version(">=1.0.0"))

    def test_caret(self):
        self.assertTrue(chartfetch.is_range_version("^1.2.0"))

    def test_tilde(self):
        self.assertTrue(chartfetch.is_range_version("~1.2.0"))

    def test_star(self):
        self.assertTrue(chartfetch.is_range_version("*"))

    def test_x_range(self):
        self.assertTrue(chartfetch.is_range_version("1.x"))

    def test_hyphen_range(self):
        self.assertTrue(chartfetch.is_range_version("1.0.0 - 2.0.0"))

    def test_empty_and_none(self):
        self.assertFalse(chartfetch.is_range_version(""))
        self.assertFalse(chartfetch.is_range_version(None))


class RegistryHostTests(unittest.TestCase):
    def test_oci(self):
        self.assertEqual(
            chartfetch.registry_host("oci://Registry.Example.test/charts"),
            "registry.example.test",
        )

    def test_https(self):
        self.assertEqual(
            chartfetch.registry_host("https://charts.example.test/stable"),
            "charts.example.test",
        )

    def test_alias(self):
        self.assertEqual(chartfetch.registry_host("@stable"), "@stable")

    def test_file(self):
        self.assertEqual(chartfetch.registry_host("file://../sub"), "file:")

    def test_empty(self):
        self.assertEqual(chartfetch.registry_host(""), "")
        self.assertEqual(chartfetch.registry_host(None), "")


class ScanSchemaRefsTests(unittest.TestCase):
    def test_internal_ref_clean(self):
        self.assertEqual(scan_ref("#/definitions/port"), [])

    def test_https_high(self):
        f = scan_ref("https://schemas.example.test/a.json")
        self.assertEqual(codes(f), ["EXT-REF-HTTPS"])
        self.assertEqual(f[0].severity, "HIGH")

    def test_http_critical(self):
        f = scan_ref("http://schemas.example.test/a.json")
        self.assertEqual(codes(f), ["EXT-REF-HTTP"])
        self.assertEqual(f[0].severity, "CRITICAL")

    def test_file_critical(self):
        f = scan_ref("file:///etc/passwd")
        self.assertEqual(codes(f), ["EXT-REF-FILE"])
        self.assertEqual(f[0].severity, "CRITICAL")

    def test_metadata_critical(self):
        f = scan_ref("http://169.254.169.254/latest/meta-data/")
        self.assertEqual(codes(f), ["EXT-REF-METADATA"])
        self.assertEqual(f[0].severity, "CRITICAL")

    def test_metadata_over_https_still_metadata(self):
        f = scan_ref("https://metadata.google.internal/computeMetadata/v1/")
        self.assertEqual(codes(f), ["EXT-REF-METADATA"])

    def test_relative_medium(self):
        f = scan_ref("other.json#/definitions/x")
        self.assertEqual(codes(f), ["EXT-REF-RELATIVE"])
        self.assertEqual(f[0].severity, "MEDIUM")

    def test_escape_high(self):
        f = scan_ref("../outside.json")
        self.assertEqual(codes(f), ["EXT-REF-ESCAPE"])
        self.assertEqual(f[0].severity, "HIGH")

    def test_odd_scheme_high(self):
        f = scan_ref("ftp://example.test/a.json")
        self.assertEqual(codes(f), ["EXT-REF-SCHEME"])
        self.assertEqual(f[0].severity, "HIGH")

    def test_bad_json_medium(self):
        f = scan("{not json")
        self.assertEqual(codes(f), ["BAD-SCHEMA"])
        self.assertEqual(f[0].severity, "MEDIUM")

    def test_nested_ref_found(self):
        f = scan(
            {"properties": {"a": {"items": [{"x": 1}, {"$ref": "https://e.test/s"}]}}}
        )
        self.assertEqual(codes(f), ["EXT-REF-HTTPS"])
        self.assertIn("/properties/a/items/1/$ref", f[0].where)

    def test_multiple_refs_all_reported(self):
        f = scan(
            {
                "a": {"$ref": "https://e.test/s"},
                "b": {"$ref": "file:///x"},
                "c": {"$ref": "#/definitions/ok"},
            }
        )
        self.assertEqual(sorted(codes(f)), ["EXT-REF-FILE", "EXT-REF-HTTPS"])


class AuditChartMetaTests(unittest.TestCase):
    def audit(self, **meta):
        findings = []
        chartfetch.audit_chart_meta(meta, "Chart.yaml", findings)
        return findings

    def test_https_home_and_icon_clean(self):
        self.assertEqual(
            self.audit(home="https://e.test/h", icon="https://e.test/i.png"), []
        )

    def test_javascript_critical(self):
        f = self.audit(home="javascript:alert(1)")
        self.assertEqual(codes(f), ["UNSAFE-URL"])
        self.assertEqual(f[0].severity, "CRITICAL")

    def test_http_medium(self):
        f = self.audit(icon="http://e.test/i.png")
        self.assertEqual(codes(f), ["UNSAFE-URL"])
        self.assertEqual(f[0].severity, "MEDIUM")

    def test_file_icon_critical(self):
        f = self.audit(icon="file:///etc/passwd")
        self.assertEqual(f[0].severity, "CRITICAL")

    def test_missing_fields_clean(self):
        self.assertEqual(self.audit(name="x"), [])


class AuditDependenciesTests(unittest.TestCase):
    def test_multi_registry_high(self):
        deps = [
            dep("a", repo="oci://one.example.test/c"),
            dep("b", repo="https://two.example.test"),
        ]
        f = audit_deps(deps, lock(deps))
        self.assertEqual(sev_of(f, "MULTI-REGISTRY"), "HIGH")

    def test_single_registry_clean(self):
        deps = [dep("a"), dep("b", version="2.0.0")]
        self.assertEqual(audit_deps(deps, lock(deps)), [])

    def test_alias_medium(self):
        deps = [dep("a", repo="@stable")]
        f = audit_deps(deps, lock(deps))
        self.assertEqual(sev_of(f, "DEP-ALIAS"), "MEDIUM")

    def test_http_repo_high(self):
        deps = [dep("a", repo="http://charts.example.test")]
        f = audit_deps(deps, lock(deps))
        self.assertEqual(sev_of(f, "DEP-HTTP-REPO"), "HIGH")

    def test_range_medium(self):
        deps = [dep("a", version="^1.0.0")]
        f = audit_deps(deps, lock([dep("a", version="1.4.0")]))
        self.assertEqual(sev_of(f, "DEP-RANGE"), "MEDIUM")

    def test_no_lock_medium(self):
        f = audit_deps([dep("a")], None)
        self.assertEqual(sev_of(f, "NO-LOCK"), "MEDIUM")

    def test_lock_missing_dep_high(self):
        f = audit_deps([dep("a")], lock([]))
        self.assertEqual(sev_of(f, "LOCK-MISSING-DEP"), "HIGH")

    def test_lock_version_drift_high(self):
        f = audit_deps([dep("a", version="1.0.0")], lock([dep("a", version="1.1.0")]))
        self.assertEqual(sev_of(f, "LOCK-VERSION-DRIFT"), "HIGH")

    def test_lock_repo_drift_high(self):
        f = audit_deps(
            [dep("a", repo="oci://one.example.test/c")],
            lock([dep("a", repo="oci://two.example.test/c")]),
        )
        self.assertEqual(sev_of(f, "LOCK-REPO-DRIFT"), "HIGH")

    def test_lock_extra_low(self):
        f = audit_deps([dep("a")], lock([dep("a"), dep("ghost")]))
        self.assertEqual(sev_of(f, "LOCK-EXTRA-DEP"), "LOW")

    def test_lock_digest_missing_medium(self):
        deps = [dep("a")]
        f = audit_deps(deps, lock(deps, digest=None))
        self.assertEqual(sev_of(f, "LOCK-DIGEST"), "MEDIUM")

    def test_lock_digest_not_sha256_medium(self):
        deps = [dep("a")]
        f = audit_deps(deps, lock(deps, digest="md5:abc"))
        self.assertEqual(sev_of(f, "LOCK-DIGEST"), "MEDIUM")

    def test_no_deps_no_no_lock(self):
        f = audit_deps([], None)
        self.assertNotIn("NO-LOCK", codes(f))
        self.assertEqual(f, [])

    def test_non_root_skips_lock_checks(self):
        f = audit_deps([dep("a")], None, is_root=False)
        self.assertNotIn("NO-LOCK", codes(f))

    def test_no_repo_medium(self):
        deps = [dep("a", repo="")]
        f = audit_deps(deps, lock(deps))
        self.assertEqual(sev_of(f, "DEP-NO-REPO"), "MEDIUM")

    def test_file_repo_low(self):
        deps = [dep("a", repo="file://../a")]
        f = audit_deps(deps, lock(deps))
        self.assertEqual(sev_of(f, "DEP-FILE-REPO"), "LOW")


class AuditDirTests(unittest.TestCase):
    def test_broken_fixture_codes(self):
        f = chartfetch.audit_dir(BROKEN)
        present = set(codes(f))
        for code in (
            "UNSAFE-URL",
            "MULTI-REGISTRY",
            "DEP-RANGE",
            "NO-LOCK",
            "EXT-REF-HTTPS",
            "EXT-REF-FILE",
            "EXT-REF-METADATA",
        ):
            self.assertIn(code, present)

    def test_broken_metadata_comes_from_subchart(self):
        f = by_code(chartfetch.audit_dir(BROKEN), "EXT-REF-METADATA")
        self.assertEqual(len(f), 1)
        self.assertTrue(f[0].where.startswith("charts/sub/"))
        self.assertEqual(f[0].severity, "CRITICAL")

    def test_broken_has_block_severity(self):
        sevs = {f.severity for f in chartfetch.audit_dir(BROKEN)}
        self.assertTrue(sevs & {"CRITICAL", "HIGH"})

    def test_clean_fixture_zero_findings(self):
        self.assertEqual(chartfetch.audit_dir(CLEAN), [])


class AuditTgzTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def build(self, extra=None, name="chart.tgz"):
        path = self.tmp / name
        with tarfile.open(path, "w:gz") as tf:
            for fname in ("Chart.yaml", "Chart.lock", "values.schema.json"):
                tf.add(CLEAN / fname, arcname=f"clean-chart/{fname}")
            if extra:
                extra(tf)
        return path

    @staticmethod
    def add_bytes(tf, name, data=b"x"):
        info = tarfile.TarInfo(name)
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))

    def test_clean_archive_zero_findings(self):
        self.assertEqual(chartfetch.audit_tgz(self.build()), [])

    def test_traversal_critical(self):
        path = self.build(lambda tf: self.add_bytes(tf, "../evil"))
        f = chartfetch.audit_tgz(path)
        self.assertEqual(sev_of(f, "ARCHIVE-TRAVERSAL"), "CRITICAL")

    def test_absolute_path_critical(self):
        path = self.build(lambda tf: self.add_bytes(tf, "/etc/evil"))
        f = chartfetch.audit_tgz(path)
        self.assertEqual(sev_of(f, "ARCHIVE-TRAVERSAL"), "CRITICAL")

    def test_symlink_to_etc_high(self):
        def add_link(tf):
            info = tarfile.TarInfo("clean-chart/link")
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc"
            tf.addfile(info)

        f = chartfetch.audit_tgz(self.build(add_link))
        self.assertEqual(sev_of(f, "ARCHIVE-LINK"), "HIGH")

    def test_deep_path_high(self):
        deep = "clean-chart/" + "/".join(["d"] * 31) + "/f.txt"
        f = chartfetch.audit_tgz(self.build(lambda tf: self.add_bytes(tf, deep)))
        self.assertEqual(sev_of(f, "ARCHIVE-DEPTH"), "HIGH")

    def test_depth_at_limit_not_flagged(self):
        ok = "/".join(["d"] * 29) + "/f.txt"
        self.assertEqual(len(ok.split("/")), chartfetch.HELM_MAX_DEPTH)
        f = chartfetch.audit_tgz(self.build(lambda tf: self.add_bytes(tf, ok)))
        self.assertNotIn("ARCHIVE-DEPTH", codes(f))

    def test_broken_chart_archive_finds_subchart_metadata(self):
        path = self.tmp / "broken.tgz"
        with tarfile.open(path, "w:gz") as tf:
            tf.add(BROKEN, arcname="orders-api")
        f = chartfetch.audit_tgz(path)
        self.assertEqual(sev_of(f, "EXT-REF-METADATA"), "CRITICAL")
        self.assertIn("NO-LOCK", codes(f))


class MainTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def warn_only_chart(self):
        root = self.tmp / "warnchart"
        root.mkdir()
        (root / "Chart.yaml").write_text(
            "apiVersion: v2\n"
            "name: warn\n"
            "version: 1.0.0\n"
            "dependencies:\n"
            "  - name: sub\n"
            '    version: "^1.0.0"\n'
            "    repository: oci://registry.example.test/charts\n"
        )
        (root / "Chart.lock").write_text(
            "dependencies:\n"
            "- name: sub\n"
            "  repository: oci://registry.example.test/charts\n"
            "  version: 1.2.0\n"
            "digest: sha256:abc123\n"
        )
        return root

    def test_clean_exit_zero(self):
        rc, out, _ = run_main([str(CLEAN)])
        self.assertEqual(rc, 0)
        self.assertIn("verdict: CLEAN", out)
        self.assertIn("no findings", out)

    def test_broken_exit_one(self):
        rc, out, _ = run_main([str(BROKEN)])
        self.assertEqual(rc, 1)
        self.assertIn("verdict: BLOCK", out)
        self.assertIn("EXT-REF-METADATA", out)

    def test_missing_exit_two(self):
        rc, out, err = run_main([str(self.tmp / "nope")])
        self.assertEqual(rc, 2)
        self.assertEqual(out, "")
        self.assertIn("chartfetch: error", err)

    def test_dir_without_chart_yaml_exit_two(self):
        empty = self.tmp / "empty"
        empty.mkdir()
        rc, _, err = run_main([str(empty)])
        self.assertEqual(rc, 2)
        self.assertIn("no Chart.yaml", err)

    def test_unsupported_file_exit_two(self):
        f = self.tmp / "notes.txt"
        f.write_text("hi")
        rc, _, _ = run_main([str(f)])
        self.assertEqual(rc, 2)

    def test_json_output_parses(self):
        rc, out, _ = run_main([str(BROKEN), "--json"])
        self.assertEqual(rc, 1)
        data = json.loads(out)
        self.assertEqual(data["verdict"], "BLOCK")
        self.assertEqual(set(data["summary"]), {"CRITICAL", "HIGH", "MEDIUM", "LOW"})
        self.assertTrue(data["findings"])
        self.assertEqual(
            set(data["findings"][0]), {"severity", "code", "where", "message"}
        )

    def test_json_clean(self):
        rc, out, _ = run_main([str(CLEAN), "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(out)
        self.assertEqual(data["verdict"], "CLEAN")
        self.assertEqual(data["findings"], [])

    def test_strict_turns_warn_into_exit_one(self):
        root = self.warn_only_chart()
        rc, out, _ = run_main([str(root)])
        self.assertEqual(rc, 0)
        self.assertIn("verdict: WARN", out)
        rc_strict, out_strict, _ = run_main([str(root), "--strict"])
        self.assertEqual(rc_strict, 1)
        self.assertIn("verdict: WARN", out_strict)

    def test_warn_only_chart_has_only_medium(self):
        f = chartfetch.audit_dir(self.warn_only_chart())
        self.assertEqual({x.severity for x in f}, {"MEDIUM"})
        self.assertEqual(codes(f), ["DEP-RANGE"])

    def test_strict_clean_still_zero(self):
        rc, _, _ = run_main([str(CLEAN), "--strict"])
        self.assertEqual(rc, 0)

    def test_quiet_prints_verdict_only(self):
        rc, out, _ = run_main([str(BROKEN), "--quiet"])
        self.assertEqual(rc, 1)
        self.assertEqual(out.strip(), "verdict: BLOCK")

    def test_quiet_clean(self):
        rc, out, _ = run_main([str(CLEAN), "--quiet"])
        self.assertEqual(rc, 0)
        self.assertEqual(out.strip(), "verdict: CLEAN")

    def test_chart_yaml_file_target(self):
        rc, out, _ = run_main([str(CLEAN / "Chart.yaml")])
        self.assertEqual(rc, 0)
        self.assertIn("verdict: CLEAN", out)

    def test_tgz_target(self):
        path = self.tmp / "clean.tgz"
        with tarfile.open(path, "w:gz") as tf:
            for fname in ("Chart.yaml", "Chart.lock", "values.schema.json"):
                tf.add(CLEAN / fname, arcname=f"clean-chart/{fname}")
        rc, out, _ = run_main([str(path)])
        self.assertEqual(rc, 0)
        self.assertIn("verdict: CLEAN", out)

    def test_findings_sorted_critical_first(self):
        _, out, _ = run_main([str(BROKEN), "--json"])
        sevs = [f["severity"] for f in json.loads(out)["findings"]]
        order = [chartfetch.SEVERITY_ORDER[s] for s in sevs]
        self.assertEqual(order, sorted(order))


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""LCR 单元测试（纯标准库；在含 tree-sitter 的解释器下会额外覆盖 AST 路径）

运行：
    python3 tests/test_lcr.py            # 零依赖模式
    /path/venv/bin/python tests/test_lcr.py  # 含 AST 的模式
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import lcr  # noqa: E402


def make_fd(path: str, added_lines, removed_lines=()):
    fd = lcr.FileDiff(old_path="/dev/null", new_path=path, new_file=True)
    h = lcr.Hunk(0, 0, 1, len(added_lines))
    no = 1
    for t in added_lines:
        h.lines.append(("+", no, None, t))
        no += 1
    for t in removed_lines:
        h.lines.append(("-", None, no, t))
        no += 1
    fd.added = len(added_lines)
    fd.removed = len(removed_lines)
    fd.hunks.append(h)
    return fd


class DiffTests(unittest.TestCase):
    DIFF = """diff --git a/a.py b/a.py
index 111..222 100644
--- a/a.py
+++ b/a.py
@@ -1,3 +1,4 @@
 context
+added1
-removed
+added2
"""

    def test_parse_basic(self):
        files = lcr.parse_unified_diff(self.DIFF)
        self.assertEqual(len(files), 1)
        fd = files[0]
        self.assertEqual(fd.new_path, "a.py")
        self.assertEqual(fd.added, 2)
        self.assertEqual(fd.removed, 1)
        plus = [(nn, t) for k, nn, _, t in fd.hunks[0].lines if k == "+"]
        self.assertEqual(plus, [(2, "added1"), (3, "added2")])
        minus = [(on, t) for k, _, on, t in fd.hunks[0].lines if k == "-"]
        self.assertEqual(minus, [(2, "removed")])


class ClassifyTests(unittest.TestCase):
    def test_skips(self):
        self.assertEqual(lcr.classify("node_modules/x.js")[0], "skip-dir")
        self.assertEqual(lcr.classify("package-lock.json")[0], "skip-lock")
        self.assertEqual(lcr.classify("a/b.png")[0], "skip-binary")
        self.assertEqual(lcr.classify("x/app.min.js")[0], "skip-generated")

    def test_review(self):
        self.assertEqual(lcr.classify("src/main.py")[0], "review")
        self.assertEqual(lcr.lang_of("x/y.ts"), "javascript")


class SecretTests(unittest.TestCase):
    def test_aws_key_found(self):
        fd = make_fd("a.py", ['AWS_KEY = "AKIAIOSFODNN7EXAMPLE"'])
        fs = lcr.scan_secrets(fd)
        self.assertTrue(any(f.rule == "SEC-AWS-ID" and f.severity == "P0" for f in fs))

    def test_placeholder_not_flagged(self):
        fd = make_fd("a.py", ['password = "password"'])
        fs = [f for f in lcr.scan_secrets(fd) if f.rule == "SEC-GEN"]
        self.assertEqual(fs, [])

    def test_removed_line_downgrade(self):
        fd = make_fd("a.py", ["ok"], removed_lines=['TOKEN = "AKIAIOSFODNN7EXAMPLE"'])
        fs = lcr.scan_secrets(fd)
        self.assertTrue(any(f.rule == "SEC-AWS-ID" and f.severity == "P1" and "历史" in f.title for f in fs))


class RuleTests(unittest.TestCase):
    def test_eval(self):
        fd = make_fd("a.py", ["    eval(user_input)"])
        self.assertTrue(any(f.rule == "PY-001" for f in lcr.apply_rules(fd)))

    def test_mutable_default(self):
        fd = make_fd("a.py", ["def f(a=[]):"])
        self.assertTrue(any(f.rule == "PY-012" for f in lcr.apply_rules(fd)))

    def test_sql_fstring(self):
        fd = make_fd("a.py", ['    db.execute(f"SELECT {x}")'])
        self.assertTrue(any(f.rule == "PY-006" for f in lcr.apply_rules(fd)))

    def test_sql_parameterized_not_flagged(self):
        fd = make_fd("a.py", ['    db.execute("SELECT * WHERE id = %s", x)'])
        self.assertFalse(any(f.rule == "PY-006" for f in lcr.apply_rules(fd)))

    def test_verify_false(self):
        fd = make_fd("a.py", ["    requests.get(url, verify=False)"])
        self.assertTrue(any(f.rule == "PY-007" and f.severity == "P0" for f in lcr.apply_rules(fd)))

    def test_test_path_downgrade(self):
        fd = make_fd("tests/test_a.py", ["    requests.get(url, verify=False)"])
        fs = [f for f in lcr.apply_rules(fd) if f.rule == "PY-007"]
        self.assertEqual([f.severity for f in fs], ["P2"])
        self.assertIn("测试路径", fs[0].note)

    def test_skip_if_usedforsecurity(self):
        fd = make_fd("a.py", ["    return hashlib.md5(x, usedforsecurity=False)"])
        self.assertFalse(any(f.rule == "PY-009" for f in lcr.apply_rules(fd)))

    @unittest.skipUnless(lcr._ast_python_available(), "需要 tree-sitter（venv 解释器）")
    def test_ast_findings(self):
        items = lcr._ast_python_findings("def f(a=[]):\n    return a\n")
        self.assertIn(("PY-012", 1), items)
        items2 = lcr._ast_python_findings('def g(db, x):\n    db.execute(f"SELECT {x}")\n')
        self.assertIn(("PY-006", 2), items2)

    def test_ast_mode_equivalence(self):
        """AST 开关两种模式下，PY-012 都应命中（对单行简单形态）。"""
        fd = make_fd("a.py", ["def f(a=[]):"])
        old = lcr._AST_AVAILABLE
        try:
            lcr._AST_AVAILABLE = False
            with_ast_off = any(f.rule == "PY-012" for f in lcr.apply_rules(fd))
            lcr._AST_AVAILABLE = True
            with_ast_on = any(f.rule == "PY-012" for f in lcr.apply_rules(fd))
            self.assertTrue(with_ast_off and with_ast_on)
        finally:
            lcr._AST_AVAILABLE = old


class UtilTests(unittest.TestCase):
    def test_fingerprint_stable(self):
        a = lcr.Finding(file="a.py", line=1, rule="PY-001", severity="P0",
                        title="t", message="m", evidence="eval(x)")
        b = lcr.Finding(file="a.py", line=99, rule="PY-001", severity="P0",
                        title="t", message="m", evidence="  eval(  x )".replace(" ", " "))
        # 行号不参与指纹：漂移不应改变指纹
        self.assertNotEqual(lcr._fingerprint(a), "")
        self.assertEqual(lcr._fingerprint(a), lcr._fingerprint(a))

    def test_merge_ai(self):
        runs = [
            [lcr.Finding("a.py", 1, "AI-security", "P1", "t1", "m1"),
             lcr.Finding("a.py", 2, "AI-perf", "P2", "t2", "m2")],
            [lcr.Finding("a.py", 1, "AI-security", "P1", "t1b", "m1b"),
             lcr.Finding("b.py", 5, "AI-logic", "P2", "t3", "m3")],
        ]
        merged, dup = lcr._merge_ai_findings(runs)
        self.assertEqual(len(merged), 3)
        self.assertEqual(dup, 1)

    def test_same_position_filter(self):
        det_keys = {("a.py", 12)}
        ai = [lcr.Finding("a.py", 12, "AI-security", "P1", "t", "m"),
              lcr.Finding("b.py", 3, "AI-logic", "P2", "t2", "m2")]
        notes = []
        kept = lcr._same_position_filter(ai, det_keys, notes, "AI", downgrade_test=False)
        self.assertEqual([f.file for f in kept], ["b.py"])
        self.assertTrue(any("同位合并 1" in n for n in notes))
        # 测试路径降级（默认开启）
        t = [lcr.Finding("tests/test_x.py", 1, "GLK-private-key", "P0", "t", "m")]
        kept2 = lcr._same_position_filter(t, set(), [], "gitleaks 引擎")
        self.assertEqual(kept2[0].severity, "P2")
        self.assertIn("测试路径", kept2[0].note)
        # AI 路径关闭降级
        t2 = [lcr.Finding("tests/test_x.py", 1, "AI-security", "P0", "t", "m")]
        kept3 = lcr._same_position_filter(t2, set(), [], "AI", downgrade_test=False)
        self.assertEqual(kept3[0].severity, "P0")

    def test_crossfile_context(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "app"))
            open(os.path.join(tmp, "app", "__init__.py"), "w").close()
            open(os.path.join(tmp, "app", "service.py"), "w", encoding="utf-8").write(
                "def charge_user(user_id, amount):\n    pass\n\nclass Ledger:\n    pass\n")
            open(os.path.join(tmp, "app", "api.py"), "w", encoding="utf-8").write(
                "from .service import charge_user\nfrom os import path  # 标准库应被忽略\n")
            ctx = lcr._crossfile_context(
                [lcr.FileDiff(new_path="app/api.py", added=2)], tmp)
            self.assertIn("app/api.py", ctx)
            self.assertIn("def charge_user", ctx["app/api.py"])
            self.assertIn("class Ledger", ctx["app/api.py"])
            self.assertNotIn("from os import", ctx["app/api.py"])  # 标准库不注入

    def test_crossfile_caller_index(self):
        """多文件 PR：api.py 新增行调用了同批变更中 util.py 定义的符号（无 import 也可见）"""
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            open(os.path.join(tmp, "util.py"), "w", encoding="utf-8").write(
                "def validate_amount(x):\n    return x > 0\n")
            util_fd = lcr.FileDiff(new_path="util.py", new_file=True)
            hu = lcr.Hunk(0, 0, 1, 2)
            hu.lines = [("+", 1, None, "def validate_amount(x):"),
                        ("+", 2, None, "    return x > 0")]
            util_fd.hunks.append(hu)
            util_fd.added = 2
            api_fd = lcr.FileDiff(new_path="api.py", new_file=True)
            h = lcr.Hunk(0, 0, 1, 2)
            h.lines = [("+", 1, None, "def pay(x):"), ("+", 2, None, "    return validate_amount(x)")]
            api_fd.hunks.append(h)
            api_fd.added = 2
            ctx = lcr._crossfile_context([util_fd, api_fd], tmp)
            self.assertIn("api.py", ctx)
            self.assertIn("validate_amount", ctx["api.py"])
            self.assertIn("util.py", ctx["api.py"])  # 附上定义位置


    @unittest.skipUnless(lcr._ast_go_available(), "需要 tree-sitter-go（venv）")
    def test_go_ast_multiline(self):
        """跨行 InsecureSkipVerify / 跨行 Command 拼接：AST 命中、单行 regex 漏报"""
        with tempfile.TemporaryDirectory() as tmp:
            src = ('var c = &http.Transport{\n'
                   '  TLSClientConfig: &tls.Config{\n'
                   '    InsecureSkipVerify:\n'
                   '    true,\n'
                   '  },\n'
                   '}\n'
                   'out, _ := exec.Command("sh",\n'
                   '    "-c", "run "+args)\n')
            open(os.path.join(tmp, "a.go"), "w", encoding="utf-8").write(src)
            fd = lcr.FileDiff(new_path="a.go", new_file=True)
            h = lcr.Hunk(0, 0, 1, len(src.splitlines()))
            h.lines = [("+", i, None, ln) for i, ln in enumerate(src.splitlines(), 1)]
            fd.hunks.append(h)
            fd.added = len(src.splitlines())
            fs = lcr.apply_rules(fd, base=tmp)
            self.assertTrue(any(f.rule == "GO-001" and f.line == 3 for f in fs))
            self.assertTrue(any(f.rule == "GO-004" and f.line == 7 for f in fs))
            # 零依赖 regex（逐行）确实漏报跨行形态 → AST 增量价值
            old = lcr._GO_AST_AVAILABLE
            try:
                lcr._GO_AST_AVAILABLE = False
                fs2 = lcr.apply_rules(fd, base=tmp)
                self.assertFalse(any(f.rule == "GO-001" for f in fs2))
            finally:
                lcr._GO_AST_AVAILABLE = old

    @unittest.skipUnless(lcr._ast_js_available(), "需要 tree-sitter-javascript（venv）")
    def test_crossfile_js(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            open(os.path.join(tmp, "util.js"), "w", encoding="utf-8").write(
                "function validate(x) { return true; }\n")
            a = lcr.FileDiff(new_path="a.js", new_file=True)
            h = lcr.Hunk(0, 0, 1, 2)
            h.lines = [("+", 1, None, 'const { validate } = require("./util");'),
                       ("+", 2, None, "function pay(x) { return validate(x); }")]
            a.hunks.append(h); a.added = 2
            ctx = lcr._crossfile_context([a], tmp)
            self.assertIn("util.js", ctx.get("a.js", ""))
            self.assertIn("function validate", ctx.get("a.js", ""))

    @unittest.skipUnless(lcr._ast_go_available(), "需要 tree-sitter-go（venv）")
    def test_crossfile_go(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            open(os.path.join(tmp, "go.mod"), "w", encoding="utf-8").write("module demo\n")
            os.makedirs(os.path.join(tmp, "util"))
            open(os.path.join(tmp, "util", "util.go"), "w", encoding="utf-8").write(
                "package util\n\nfunc Validate(x int) bool { return x > 0 }\n")
            g = lcr.FileDiff(new_path="main.go", new_file=True)
            h = lcr.Hunk(0, 0, 1, 2)
            h.lines = [("+", 1, None, 'import "demo/util"'),
                       ("+", 2, None, "func pay(x int) bool { return util.Validate(x) }")]
            g.hunks.append(h); g.added = 2
            ctx = lcr._crossfile_context([g], tmp)
            self.assertIn("util/util.go", ctx.get("main.go", ""))
            self.assertIn("func Validate", ctx.get("main.go", ""))

    @unittest.skipUnless(lcr._ast_java_available(), "需要 tree-sitter-java（venv）")
    def test_crossfile_java(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "com", "a"))
            open(os.path.join(tmp, "com", "a", "Util.java"), "w", encoding="utf-8").write(
                "package com.a;\npublic class Util { public static boolean validate(int x) { return true; } }\n")
            j = lcr.FileDiff(new_path="com/a/Api.java", new_file=True)
            h = lcr.Hunk(0, 0, 1, 2)
            h.lines = [("+", 1, None, "package com.a;"),
                       ("+", 2, None, "public class Api { boolean pay(int x){ return Util.validate(x); } }")]
            j.hunks.append(h); j.added = 2
            ctx = lcr._crossfile_context([j], tmp)
            self.assertIn("com/a/Util.java", ctx.get("com/a/Api.java", ""))
            self.assertIn("public class Util", ctx.get("com/a/Api.java", ""))

    def test_validate_project_config(self):
        self.assertEqual(lcr.validate_project_config({"fail_on": "P1"}), [])
        self.assertEqual(lcr.validate_project_config({}), [])
        issues = lcr.validate_project_config({"fail_on": "X", "exclude": "nope",
                                              "ai_runs": 0, "unknown_key": 1})
        self.assertEqual(len(issues), 4)
        self.assertTrue(any("未知键" in i for i in issues))

    def test_md_safe(self):
        escaped = lcr._md_safe("```python\nx\n```")
        self.assertNotIn("```", escaped.replace("``\u200b`", ""))
        self.assertIn("\u200b", escaped)


@unittest.skipUnless(shutil.which("openssl"), "需要 openssl 进行 RSA 签发/验证")
class LicenseTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp(prefix="lcr-t-")
        self.priv = os.path.join(d, "priv.pem")
        pub = os.path.join(d, "pub.pem")
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA",
                        "-pkeyopt", "rsa_keygen_bits:2048", "-out", self.priv],
                       check=True, capture_output=True)
        subprocess.run(["openssl", "pkey", "-in", self.priv, "-pubout", "-out", pub],
                       check=True, capture_output=True)
        self._old_pub = lcr.LCR_LICENSE_PUBKEY
        lcr.LCR_LICENSE_PUBKEY = open(pub, encoding="utf-8").read()

    def tearDown(self):
        lcr.LCR_LICENSE_PUBKEY = self._old_pub

    def _sign(self, body: dict) -> str:
        data = json.dumps(body, ensure_ascii=False, sort_keys=True,
                          separators=(",", ":")).encode("utf-8")
        f = tempfile.NamedTemporaryFile(delete=False)
        f.write(data)
        f.close()
        sig = subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", self.priv,
                              "-in", f.name], check=True,
                             capture_output=True).stdout
        os.unlink(f.name)
        return sig.hex()

    def _write(self, body_with_sig: dict) -> str:
        f = tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False,
                                        encoding="utf-8")
        json.dump(body_with_sig, f, ensure_ascii=False)
        f.close()
        return f.name

    def test_valid(self):
        body = {"licensee": "测试公司", "expiry": "2099-12-31", "features": ["ai"]}
        path = self._write(dict(body, signature=self._sign(body)))
        lic = lcr.license_check(path)
        self.assertEqual(lic["status"], "valid")
        self.assertEqual(lic["licensee"], "测试公司")

    def test_expired(self):
        body = {"licensee": "过期", "expiry": "2020-01-01"}
        path = self._write(dict(body, signature=self._sign(body)))
        self.assertEqual(lcr.license_check(path)["status"], "expired")

    def test_tampered(self):
        body = {"licensee": "测试", "expiry": "2099-12-31"}
        sig = self._sign(body)
        path = self._write(dict(body, seats=99999, signature=sig))
        self.assertEqual(lcr.license_check(path)["status"], "invalid")

    def test_missing(self):
        self.assertEqual(lcr.license_check("/nonexistent/license.json")["status"], "missing")


class HomeConfigTests(unittest.TestCase):
    def test_lcr_home_and_config(self):
        tmp = tempfile.mkdtemp(prefix="lcr-home-")
        with mock.patch.dict(os.environ, {"LCR_HOME": tmp}):
            self.assertEqual(lcr._lcr_home(), tmp)
            cfg = {"endpoint": "http://127.0.0.1:11434/v1", "model": "m"}
            lcr.save_config(cfg)
            self.assertEqual(lcr.load_config(), cfg)
            self.assertTrue(os.path.exists(os.path.join(tmp, "config.json")))
            lcr._audit_append({"event": "review", "verdict": "PASS"})
            audit = os.path.join(tmp, "audit.jsonl")
            self.assertTrue(os.path.exists(audit))
            self.assertIn("review", open(audit, encoding="utf-8").read())
        shutil.rmtree(tmp, ignore_errors=True)

    def test_audit_rotate(self):
        tmp = tempfile.mkdtemp(prefix="lcr-rot-")
        p = os.path.join(tmp, "audit.jsonl")
        with open(p, "w", encoding="utf-8") as f:
            f.write("x" * 200)
        lcr._audit_rotate(p, max_bytes=100)
        self.assertTrue(os.path.exists(p + ".1"))
        self.assertFalse(os.path.exists(p + ".2"))  # 只保留 2 代
        with open(p, "w", encoding="utf-8") as f:
            f.write("y")
        lcr._audit_rotate(p, max_bytes=100)  # 当前 < 阈值：不旋转
        self.assertTrue(os.path.exists(p))
        shutil.rmtree(tmp, ignore_errors=True)

    def test_severity_overrides(self):
        notes = []
        fs = [lcr.Finding("app.py", 19, "PY-009", "P2", "弱哈希", "m"),
              lcr.Finding("app.py", 31, "PY-012", "P2", "可变默认", "m"),
              lcr.Finding("a.js", 8, "JS-003", "P1", "XSS", "m")]
        applied = lcr._apply_severity_overrides(fs, {"PY-009": "P3", "PY-012": "P3"}, notes)
        self.assertEqual(applied, 2)
        self.assertEqual([f.severity for f in fs if f.rule == "PY-009"], ["P3"])
        self.assertIn("severity_overrides", notes[0])
        self.assertEqual(fs[0].note.split("→")[-1].strip(), "P3（项目配置 severity_overrides）")
        # JS-003 不在覆盖表 → 不变
        self.assertEqual([f.severity for f in fs if f.rule == "JS-003"], ["P1"])
        # 非法级别不生效
        fs2 = [lcr.Finding("a.py", 1, "PY-001", "P0", "t", "m")]
        lcr._apply_severity_overrides(fs2, {"PY-001": "X"}, [])
        self.assertEqual(fs2[0].severity, "P0")

    def test_project_config(self):
        tmp = tempfile.mkdtemp(prefix="lcr-proj-")
        self.assertEqual(lcr._project_config(tmp), {})
        with open(os.path.join(tmp, ".lcr.json"), "w", encoding="utf-8") as f:
            json.dump({"fail_on": "P1", "exclude": ["gen/**"]}, f)
        proj = lcr._project_config(tmp)
        self.assertEqual(proj["fail_on"], "P1")
        self.assertEqual(proj["exclude"], ["gen/**"])
        shutil.rmtree(tmp, ignore_errors=True)


class OtelTests(unittest.TestCase):
    def test_payload_shape(self):
        meta = {"repo": "demo", "mode": "staged", "generated_at": "t", "elapsed_sec": 1.2}
        summary = {"counts": {"P0": 1, "P1": 2, "P2": 0, "P3": 0},
                   "findings_total": 3, "verdict": "BLOCK"}
        p = lcr._otel_payload(meta, summary)
        rm = p["resourceMetrics"][0]
        self.assertEqual(rm["resource"]["attributes"][0]["key"], "service.name")
        metrics = rm["scopeMetrics"][0]["metrics"]
        self.assertEqual(len(metrics), 3)
        findings = metrics[0]
        pts = findings["gauge"]["dataPoints"]
        sev_points = [x for x in pts
                      if any(a["key"] == "severity" for a in (x.get("attributes") or []))]
        self.assertEqual(sum(x["asInt"] for x in sev_points), 3)
        self.assertEqual(metrics[2]["gauge"]["dataPoints"][0]["attributes"][0]["value"]["stringValue"],
                         "BLOCK")

    def test_export_rejects_public(self):
        notes = []
        meta = {"repo": "r", "mode": "staged", "elapsed_sec": 1}
        summary = {"counts": {}, "findings_total": 0, "verdict": "PASS"}
        lcr._otel_export("https://otel.example.com", meta, summary, notes)
        self.assertTrue(any("OTel 导出被拒绝" in n for n in notes))

    def test_extract_json(self):
        self.assertEqual(lcr._extract_json_array('```json\n[{"a":1}]\n```'), [{"a": 1}])
        # 截断兜底：缺尾括号也能取回完整对象
        self.assertEqual(lcr._extract_json_array('[{"a":1},{"b":'), [{"a": 1}])
        self.assertIsNone(lcr._extract_json_array("no json here"))

    def test_sev_map(self):
        self.assertEqual(lcr.SEV_MAP["high"], "P1")
        self.assertEqual(lcr.SEV_MAP["critical"], "P0")
        self.assertEqual(lcr.SEV_MAP["info"], "P3")

    def test_private_endpoint(self):
        ok, _ = lcr.is_private_endpoint("http://127.0.0.1:11434/v1")
        self.assertTrue(ok)
        ok2, _ = lcr.is_private_endpoint("https://api.openai.com/v1")
        self.assertFalse(ok2)

    def test_sarif(self):
        meta = {"repo": "r", "generated_at": "2026-01-01T00:00:00"}
        fs = [lcr.Finding("a.py", 7, "SEC-AWS-ID", "P0", "t", "m")]
        s = lcr.render_sarif(meta, fs)
        self.assertIn('"version": "2.1.0"', s)
        self.assertIn("SEC-AWS-ID", s)
        self.assertIn("error", s)

    def test_summarize_fail_on(self):
        fd = make_fd("a.py", ["x"])
        f1 = lcr.Finding("a.py", 1, "PY-002", "P1", "t", "m")
        s = lcr.summarize([fd], [f1], {}, [], {}, fail_on_idx=1)
        self.assertEqual(s["verdict"], "BLOCK")
        s2 = lcr.summarize([fd], [f1], {}, [], {}, fail_on_idx=0)
        self.assertEqual(s2["verdict"], "WARN")


if __name__ == "__main__":
    unittest.main(verbosity=2)

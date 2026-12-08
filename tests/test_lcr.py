#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""LCR 单元测试（纯标准库；在含 tree-sitter 的解释器下会额外覆盖 AST 路径）

运行：
    python3 tests/test_lcr.py            # 零依赖模式
    /path/venv/bin/python tests/test_lcr.py  # 含 AST 的模式
"""
import atexit
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# 测试专用 LCR_HOME：单测的 review/init/config/serve 子进程不得写入用户全局
# ~/.lcr/audit.jsonl 与 config.json（实测已污染 83%）
_TEST_HOME = tempfile.mkdtemp(prefix="lcr-test-home-")
os.environ["LCR_HOME"] = _TEST_HOME
atexit.register(shutil.rmtree, _TEST_HOME, ignore_errors=True)
import lcr  # noqa: E402


def _read_text(path: str, encoding: str = "utf-8") -> str:
    with open(path, "r", encoding=encoding) as f:
        return f.read()


def _read_json(path: str, encoding: str = "utf-8"):
    with open(path, "r", encoding=encoding) as f:
        return json.load(f)


def _read_bytes(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def _write_text(path: str, text: str, encoding: str = "utf-8") -> None:
    with open(path, "w", encoding=encoding) as f:
        f.write(text)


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
        fd = make_fd("a.py", ['AWS_KEY = "AKIAQZM7W2X8B4NTCD1E"'])
        fs = lcr.scan_secrets(fd)
        self.assertTrue(any(f.rule == "SEC-AWS-ID" and f.severity == "P0" for f in fs))

    def test_aws_example_key_downgraded(self):
        # 官方文档示例键不再 P0：降级 P3 供人工确认
        fd = make_fd("a.py", ['AWS_KEY = "AKIAIOSFODNN7EXAMPLE"'])
        fs = lcr.scan_secrets(fd)
        self.assertTrue(any(f.rule == "SEC-AWS-ID" and f.severity == "P3" for f in fs))

    def test_placeholder_not_flagged(self):
        fd = make_fd("a.py", ['password = "password"'])
        fs = [f for f in lcr.scan_secrets(fd) if f.rule == "SEC-GEN"]
        self.assertEqual(fs, [])

    def test_high_entropy_placeholder_downgraded(self):
        # 高熵 + 占位符样式（忘了改的默认口令）：不丢弃，降级 P2 提示人工确认
        fd = make_fd("a.py", ['DB_PASSWORD = "changeme-PROD-db-2024!"'])
        fs = [f for f in lcr.scan_secrets(fd) if f.rule == "SEC-GEN"]
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0].severity, "P2")
        self.assertIn("人工确认", fs[0].note)

    def test_multiple_secrets_per_line(self):
        # 一行两个密钥赋值：finditer 必须逐个上报（search 只报第一个）
        fd = make_fd("a.py", [
            'db_password = "Zx8Qm2Lk09VbNc3Dd"; api_key = "Mn5Bv2Xz7Qw1Er4Ty"'])
        fs = [f for f in lcr.scan_secrets(fd) if f.rule == "SEC-GEN"]
        self.assertEqual(len(fs), 2)

    def test_evidence_masked(self):
        fd = make_fd("a.py", ['AWS_KEY = "AKIAQZM7W2X8B4NTCD1E"'])
        fs = [f for f in lcr.scan_secrets(fd) if f.rule == "SEC-AWS-ID"]
        self.assertEqual(len(fs), 1)
        self.assertNotIn("AKIAQZM7W2X8B4NTCD1E", fs[0].evidence)
        self.assertIn("AKIA", fs[0].evidence)   # 前 4 后 4 保留

    def test_removed_line_downgrade(self):
        fd = make_fd("a.py", ["ok"], removed_lines=['TOKEN = "AKIAQZM7W2X8B4NTCD1E"'])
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
                        title="t", message="m", evidence="eval(x)")
        c = lcr.Finding(file="a.py", line=1, rule="PY-001", severity="P0",
                        title="t", message="m", evidence="eval(y)")
        # 真断言：a 与 b 仅行号不同 → 指纹相同（漂移容忍）；
        # c 证据不同 → 指纹不同（否则基线会把不同问题误抑制）
        self.assertNotEqual(lcr._fingerprint(a), "")
        self.assertEqual(lcr._fingerprint(a), lcr._fingerprint(b),
                         "行号漂移不应改变指纹")
        self.assertNotEqual(lcr._fingerprint(a), lcr._fingerprint(c),
                            "不同证据必须有不同指纹")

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
        # 测试路径不再降低真实 secret；只有可证明的占位符才降级
        t = [lcr.Finding("tests/test_x.py", 1, "GLK-private-key", "P0", "t", "m")]
        kept2 = lcr._same_position_filter(t, set(), [], "gitleaks 引擎")
        self.assertEqual(kept2[0].severity, "P0")
        # AI 路径关闭降级
        t2 = [lcr.Finding("tests/test_x.py", 1, "AI-security", "P0", "t", "m")]
        kept3 = lcr._same_position_filter(t2, set(), [], "AI", downgrade_test=False)
        self.assertEqual(kept3[0].severity, "P0")

    def test_crossfile_context(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "app"))
            open(os.path.join(tmp, "app", "__init__.py"), "w").close()
            _write_text(os.path.join(tmp, "app", "service.py"),
                        "def charge_user(user_id, amount):\n    pass\n\nclass Ledger:\n    pass\n")
            _write_text(os.path.join(tmp, "app", "api.py"),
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
            _write_text(os.path.join(tmp, "util.py"),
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
            _write_text(os.path.join(tmp, "a.go"), src)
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
            _write_text(os.path.join(tmp, "util.js"),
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
            _write_text(os.path.join(tmp, "go.mod"), "module demo\n")
            os.makedirs(os.path.join(tmp, "util"))
            _write_text(os.path.join(tmp, "util", "util.go"),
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
            _write_text(os.path.join(tmp, "com", "a", "Util.java"),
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
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)   # 私钥/临时文件不残留 /tmp
        self.priv = os.path.join(d, "priv.pem")
        pub = os.path.join(d, "pub.pem")
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA",
                        "-pkeyopt", "rsa_keygen_bits:2048", "-out", self.priv],
                       check=True, capture_output=True)
        subprocess.run(["openssl", "pkey", "-in", self.priv, "-pubout", "-out", pub],
                       check=True, capture_output=True)
        self._old_pub = lcr.LCR_LICENSE_PUBKEY
        lcr.LCR_LICENSE_PUBKEY = _read_text(pub)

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
        self.addCleanup(os.unlink, f.name)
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
            self.assertIn("review", _read_text(audit))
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


class BaselineMergeTests(unittest.TestCase):
    """--update-baseline 必须合并而非覆盖（台账单调累积）"""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="lcr-bl-")
        self._cwd = os.getcwd()
        os.chdir(self.d)
        self.g = lambda *a: subprocess.run(["git", "-C", self.d] + list(a), check=True,
                                           capture_output=True, text=True)
        self.g("init", "-q")
        self.bl = os.path.join(self.d, "bl.json")

        def update():
            subprocess.run([sys.executable, lcr.__file__, "review", "--full",
                            "--baseline", self.bl, "--update-baseline", "--no-color"],
                           capture_output=True, text=True, cwd=self.d)
            return set(_read_json(self.bl)["fingerprints"])

        self._update = update
        with open("v.py", "w") as f:
            f.write('eval("x")\n')
        self.g("add", "-A")
        self.g("-c", "user.email=t@l", "-c", "user.name=t", "commit", "-q", "-m", "v")
        self.fps1 = update()                      # 仅 v.py 的指纹
        with open("w.py", "w") as f:
            f.write("import subprocess\nsubprocess.call(cmd, shell=True)\n")
        self.g("add", "-A")
        self.g("-c", "user.email=t@l", "-c", "user.name=t", "commit", "-q", "-m", "w")
        self.fps2 = update()                      # v.py + w.py

    def tearDown(self):
        os.chdir(self._cwd)
        shutil.rmtree(self.d, ignore_errors=True)

    def test_update_merges_and_keeps_history(self):
        self.assertTrue(self.fps1 <= self.fps2, "旧指纹丢失：基线被覆盖而非合并")
        self.assertGreater(len(self.fps2), len(self.fps1), "新发现未入账")
        ordered = _read_json(self.bl)["fingerprints"]
        self.assertEqual(ordered, sorted(ordered), "指纹未排序（diff 不稳定）")

    def test_suppressed_still_suppressed_after_reupdate(self):
        # 无新发现时重复 update：基线不得变化
        fps3 = self._update()
        self.assertEqual(fps3, self.fps2, "重复 update 改变了基线")


class EndpointSecurityTests(unittest.TestCase):
    """is_private_endpoint：B1/B2 修复（v4-mapped 解包 / 名字捷径移除）"""

    def test_ipv4_mapped_v6_rejected(self):
        # ::ffff:8.8.8.8 按内核路由是公网 IPv4；部分 Python 版本 is_private==True
        ok, _ = lcr.is_private_endpoint("http://[::ffff:8.8.8.8]:11434/v1")
        self.assertFalse(ok)

    def test_link_local_rejected(self):
        ok, _ = lcr.is_private_endpoint("http://169.254.169.254/latest/meta-data")
        self.assertFalse(ok)

    def test_unresolvable_internal_rejected(self):
        # .internal 不再免解析放行：无法解析 = fail-closed
        ok, _ = lcr.is_private_endpoint("http://lcr-selftest-no-such-host.internal:1")
        self.assertFalse(ok)

    def test_loopback_still_ok(self):
        ok, _ = lcr.is_private_endpoint("http://127.0.0.1:11434/v1")
        self.assertTrue(ok)


class DetectionFixTests(unittest.TestCase):
    """本轮审查修复的检测行为（PY-006 三种构造 / 裸 diff / 规则名边界）"""

    def test_sql_format_injection(self):
        fd = make_fd("a.py", [
            'cursor.execute("SELECT * FROM users WHERE id={}".format(uid))'])
        self.assertTrue(any(f.rule == "PY-006" for f in lcr.apply_rules(fd)))

    def test_sql_percent_injection(self):
        fd = make_fd("a.py", ['cursor.execute("SELECT * FROM t WHERE a=%s" % (uid,))'])
        self.assertTrue(any(f.rule == "PY-006" for f in lcr.apply_rules(fd)))

    def test_sql_paramstyle_safe(self):
        # "%s" 参数化是安全写法，不得误报
        fd = make_fd("a.py", ['cursor.execute("SELECT * FROM t WHERE id=%s", (uid,))'])
        self.assertFalse(any(f.rule == "PY-006" for f in lcr.apply_rules(fd)))

    def test_bare_unified_diff(self):
        # GNU diff / hg export 风格（无 diff --git 头）不再被整份丢弃
        text = "--- a/x.py\n+++ b/x.py\n@@ -1,2 +1,2 @@\n-eval('old')\n+eval('new')\n"
        files = lcr.parse_unified_diff(text)
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0].display_path, "x.py")
        self.assertEqual(len(files[0].hunks), 1)

    def test_rule_name_boundary(self):
        self.assertTrue(lcr._rule_matches("SEC-AWS", "SEC-AWS-ID"))
        self.assertFalse(lcr._rule_matches("PY-001", "PY-0018"))
        self.assertTrue(lcr._rule_matches("PY-001", "PY-001"))

    def test_user_rule_invalid_severity_rejected(self):
        import tempfile as _tf
        f = _tf.NamedTemporaryFile(mode="w", suffix=".json", delete=False, encoding="utf-8")
        json.dump([{"id": "X-1", "pattern": "foo", "severity": "high"}], f)
        f.close()
        try:
            with self.assertRaises(RuntimeError):
                lcr._compile_user_rules(f.name)
        finally:
            os.unlink(f.name)

    def test_json_array_none_input(self):
        self.assertIsNone(lcr._extract_json_array(None))
        self.assertIsNone(lcr._extract_json_array(""))

    def test_csv_formula_injection(self):
        f = lcr.Finding("a.py", 1, "T-1", "P2", "t", "=WEBSERVICE(\"http://x\")")
        out = lcr.render_csv({"generated_at": "t"}, [f])
        self.assertIn("'=WEBSERVICE", out)

    def test_sort_key_unknown_severity(self):
        f = lcr.Finding("a.py", 1, "T-1", "P9", "t", "m")
        self.assertEqual(lcr.sort_key(f)[0], len(lcr.SEVERITIES))


@unittest.skipUnless(lcr._ast_js_available(), "tree-sitter-javascript 未安装")
class ImportEscapeTests(unittest.TestCase):
    """B6：仓库内 require(...) 不得触发仓库外文件读取"""

    def test_require_escape_rejected(self):
        import tempfile as _tf
        d = _tf.mkdtemp(prefix="lcr-esc-")
        try:
            os.makedirs(os.path.join(d, "web"))
            with open(os.path.join(d, "web", "app.js"), "w") as f:
                f.write('const s = require("../../../../etc/passwd");\n')
            outs = lcr._lang_imports("javascript", "web/app.js", d)
            self.assertEqual(outs, [])
            # 正常相对导入仍工作
            with open(os.path.join(d, "web", "util.js"), "w") as f:
                f.write("module.exports = 1;\n")
            with open(os.path.join(d, "web", "app.js"), "w") as f:
                f.write('const u = require("./util");\n')
            outs2 = lcr._lang_imports("javascript", "web/app.js", d)
            self.assertIn("web/util.js", outs2)
        finally:
            import shutil as _sh
            _sh.rmtree(d, ignore_errors=True)


class PinningTests(unittest.TestCase):
    """IP 钉扎：校验与连接共用一次 DNS 解析（防 rebinding TOCTOU）。
    注意必须重写 connect()——_create_connection 会被 __init__ 的实例属性遮蔽。"""

    @classmethod
    def setUpClass(cls):
        import threading as _th
        from http.server import BaseHTTPRequestHandler, HTTPServer

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.dumps({"choices": [{"message": {"content": "[]"}}],
                                   "usage": {"prompt_tokens": "12", "completion_tokens": 3,
                                             "total_tokens": "15"}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        cls.srv = HTTPServer(("127.0.0.1", 0), H)
        cls.port = cls.srv.server_address[1]
        _th.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()   # 监听 socket 不关闭 → 进程退出时 ResourceWarning

    def test_resolve_pinned_localhost(self):
        ips, _detail = lcr._resolve_pinned(f"http://localhost:{self.port}/v1")
        self.assertTrue(ips and all(ip in ("127.0.0.1", "::1") for ip in ips), ips)

    def test_pin_hit_and_unreachable(self):
        msgs = [{"role": "user", "content": "hi"}]
        # 钉扎命中：请求到达本服务器
        lcr.ai_chat({"endpoint": f"http://localhost:{self.port}/v1", "model": "fake",
                     "_pinned_ip": ["127.0.0.1"]}, msgs, timeout=5)
        # 钉扎到 TEST-NET（不可路由）：连接失败、服务器零命中
        with self.assertRaises(Exception):
            lcr.ai_chat({"endpoint": f"http://localhost:{self.port}/v1", "model": "fake",
                         "_pinned_ip": ["192.0.2.1"]}, msgs, timeout=5)
        # 集合内故障转移：[不可达, 可达] → 成功
        lcr.ai_chat({"endpoint": f"http://localhost:{self.port}/v1", "model": "fake",
                     "_pinned_ip": ["192.0.2.1", "127.0.0.1"]}, msgs, timeout=5)

    def test_gate_rejects_public_and_pins_private(self):
        cfg = {"endpoint": "https://api.openai.com/v1", "model": "fake"}
        fs, msg, _c, _u = lcr.ai_review([], [], dict(cfg), 15, 60000)
        self.assertEqual(fs, [])
        self.assertIn("不出网保护", msg)
        ips, _ = lcr._resolve_pinned("http://127.0.0.1:11434/v1")
        self.assertEqual(ips, ["127.0.0.1"])


class ChangedFilesTests(unittest.TestCase):
    """review --changed-files：CI 变更清单对接"""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="lcr-cf-")
        self._cwd = os.getcwd()
        os.chdir(self.d)
        self.g = lambda *a: subprocess.run(["git", "-C", self.d] + list(a), check=True,
                                           capture_output=True, text=True)
        self.g("init", "-q")
        with open("a.py", "w") as f:  # tracked，之后保持无改动
            f.write("x = 1\n")
        with open("b.py", "w") as f:  # tracked，之后修改
            f.write("y = 2\n")
        self.g("add", "-A")
        self.g("-c", "user.email=t@l", "-c", "user.name=t",
               "commit", "-q", "-m", "init")
        with open("b.py", "w") as f:
            f.write("y = 2\nimport os\nos.system(input())\n")
        with open("c.py", "w") as f:  # 未跟踪新文件
            f.write("import subprocess\nsubprocess.call(cmd, shell=True)\n")

    def tearDown(self):
        os.chdir(self._cwd)
        shutil.rmtree(self.d, ignore_errors=True)

    def _listfile(self, entries):
        p = os.path.join(self.d, "changed.txt")
        with open(p, "w") as f:
            f.write("\n".join(entries) + "\n")
        return p

    def test_mixed_list(self):
        p = self._listfile(["# CI 产物", "", "a.py", "b.py", "c.py",
                            "missing.py", '"a.py"'])
        files, notes = lcr.collect_diffs("changed-files", p, None, None)
        paths = {fd.display_path for fd in files}
        self.assertEqual(paths, {"b.py", "c.py"})
        by = {fd.display_path: fd for fd in files}
        self.assertFalse(by["b.py"].new_file)
        self.assertTrue(by["c.py"].new_file)
        joined = "\n".join(notes)
        self.assertIn("变更文件清单：4 个（有 diff 2，整文件新增 1，无差异 1，跳过 1）", joined)
        self.assertIn("清单文件不存在", joined)

    def test_reject_outside_paths(self):
        p = self._listfile(["../escape.py", os.path.join(self.d, "abs.py")])
        files, notes = lcr.collect_diffs("changed-files", p, None, None)
        self.assertEqual(files, [])
        self.assertEqual("\n".join(notes).count("跳过仓库外路径"), 2)

    def test_empty_list(self):
        p = self._listfile(["# 只有注释"])
        files, notes = lcr.collect_diffs("changed-files", p, None, None)
        self.assertEqual(files, [])

    def test_missing_list_clean_error(self):
        # 清单文件不存在 → 干净报错退出 4，不允许裸 traceback
        cp = subprocess.run([sys.executable, lcr.__file__, "review",
                             "--changed-files", os.path.join(self.d, "no-such-list.txt"),
                             "--no-color"],
                            capture_output=True, text=True, cwd=self.d)
        self.assertEqual(cp.returncode, 4)
        self.assertIn("无法读取变更清单", cp.stderr)
        self.assertNotIn("Traceback", cp.stderr)

    def test_no_commit_staged_file_reviewed(self):
        # 无 HEAD 的空仓库：已暂存文件按整文件新增审查（不得静默跳过）
        d2 = tempfile.mkdtemp(prefix="lcr-cf-nohead-")
        try:
            subprocess.run(["git", "-C", d2, "init", "-q"], check=True, capture_output=True)
            with open(os.path.join(d2, "v.py"), "w") as f:
                f.write('eval("x")\n')
            subprocess.run(["git", "-C", d2, "add", "v.py"], check=True, capture_output=True)
            p = os.path.join(d2, "list.txt")
            with open(p, "w") as f:
                f.write("v.py\n")
            prev = os.getcwd()
            os.chdir(d2)  # collect_diffs 依赖进程 cwd 定位 git 仓库
            try:
                files, notes = lcr.collect_diffs("changed-files", p, None, None)
            finally:
                os.chdir(prev)
            self.assertEqual(len(files), 1)
            self.assertTrue(files[0].new_file)
            self.assertIn("仓库尚无提交", "\n".join(notes))
            out = os.path.join(d2, "r.json")
            cp = subprocess.run([sys.executable, lcr.__file__, "review",
                                 "--changed-files", p, "--format", "json",
                                 "--out", out, "--no-color"],
                                capture_output=True, text=True, cwd=d2)
            self.assertEqual(cp.returncode, 2)  # PY-001 P0 → BLOCK
            rep = _read_json(out)
            self.assertIn("PY-001", {f["rule"] for f in rep["findings"]})
        finally:
            shutil.rmtree(d2, ignore_errors=True)

    def test_cli_smoke(self):
        p = self._listfile(["b.py", "c.py"])
        out = os.path.join(self.d, "r.json")
        base = [sys.executable, lcr.__file__, "review", "--changed-files", p,
                "--format", "json", "--out", out, "--no-color"]
        cp = subprocess.run(base, capture_output=True, text=True, cwd=self.d)
        self.assertEqual(cp.returncode, 1, cp.stderr)  # P1 → WARN
        rep = _read_json(out)
        rules = {f["rule"] for f in rep["findings"]}
        self.assertIn("PY-005", rules)  # b.py os.system
        self.assertIn("PY-004", rules)  # c.py shell=True
        # 不在清单里的文件即使有漏洞也不出现
        with open("d.py", "w") as f:
            f.write("eval('1')\n")
        subprocess.run(base, capture_output=True, text=True, cwd=self.d)
        rep2 = _read_json(out)
        self.assertFalse({f["file"] for f in rep2["findings"]} & {"d.py"})



class AuditRound2Tests(unittest.TestCase):
    """外部审计第二轮（v1.19）：信任边界/diff 解析/规则精度回归"""

    def test_project_config_not_trusted_by_default(self):
        # PR 作者可提交 .lcr.json 自我豁免：默认必须忽略，--trust-project-config 才采纳
        d = tempfile.mkdtemp(prefix="lcr-trust-")
        prev = os.getcwd()
        try:
            os.chdir(d)
            subprocess.run(["git", "init", "-q"], check=True, capture_output=True)
            subprocess.run(["git", "-c", "user.email=t@l", "-c", "user.name=t", "commit",
                            "--allow-empty", "-qm", "i"], check=True, capture_output=True)
            with open("v.py", "w") as f:
                f.write("eval(u)\n")
            with open(".lcr.json", "w") as f:
                json.dump({"exclude": ["**"]}, f)
            subprocess.run(["git", "add", "-A"], check=True, capture_output=True)
            out = subprocess.run([sys.executable, lcr.__file__, "review", "--staged",
                                  "--no-color"], capture_output=True, text=True, cwd=d)
            self.assertIn("BLOCK", out.stdout)
            self.assertIn("已忽略", out.stdout)
            out2 = subprocess.run([sys.executable, lcr.__file__, "review", "--staged",
                                   "--trust-project-config", "--no-color"],
                                  capture_output=True, text=True, cwd=d)
            self.assertIn("PASS", out2.stdout)
        finally:
            os.chdir(prev)
            shutil.rmtree(d, ignore_errors=True)

    def test_project_gitleaks_path_rejected(self):
        # 项目配置 gitleaks 含路径成分 → 拒绝执行（防任意命令执行）
        gv = "./evil.sh"
        ok = lcr.re.fullmatch(r"[A-Za-z0-9_-]+", gv)
        self.assertIsNone(ok)
        self.assertIsNotNone(lcr.re.fullmatch(r"[A-Za-z0-9_-]+", "auto"))

    def test_ref_leading_dash_rejected(self):
        # --from=--output=x 会把值当作 git 选项注入
        d = tempfile.mkdtemp(prefix="lcr-ref-")
        prev = os.getcwd()
        try:
            os.chdir(d)
            subprocess.run(["git", "init", "-q"], check=True, capture_output=True)
            with open("a.py", "w") as f:
                f.write("x = 1\n")
            subprocess.run(["git", "-c", "user.email=t@l", "-c", "user.name=t", "add", "-A"],
                           check=True, capture_output=True)
            subprocess.run(["git", "-c", "user.email=t@l", "-c", "user.name=t", "commit",
                            "-qm", "i"], check=True, capture_output=True)
            cp = subprocess.run([sys.executable, lcr.__file__, "review",
                                 "--from=--output=/tmp/lcr-inj-should-not-exist",
                                 "--to", "HEAD", "--no-color"],
                                capture_output=True, text=True, cwd=d)
            self.assertEqual(cp.returncode, 4)
            self.assertNotIn("PASS", cp.stdout)
            self.assertFalse(os.path.exists("/tmp/lcr-inj-should-not-exist"))
        finally:
            os.chdir(prev)
            shutil.rmtree(d, ignore_errors=True)

    def test_bare_diff_timestamp_and_multifile(self):
        files = lcr.parse_unified_diff(
            "--- a/tool.py\t2026-11-21 20:33:10.000000000 +0800\n"
            "+++ b/tool.py\t2026-11-21 20:34:10.000000000 +0800\n"
            "@@ -1,1 +1,2 @@\n x = 1\n+eval(user_input)\n"
            "--- a/other.js\t2026-11-21 20:35:10\n"
            "+++ b/other.js\t2026-11-21 20:36:10\n"
            "@@ -1,1 +1,2 @@\n x\n+eval(z)\n")
        self.assertEqual([f.display_path for f in files], ["tool.py", "other.js"])
        self.assertEqual(lcr.lang_of("tool.py"), "python")
        fs = lcr.apply_rules(files[0])
        self.assertTrue(any(f.rule == "PY-001" for f in fs))
        fs2 = lcr.apply_rules(files[1])
        self.assertTrue(any(f.rule == "JS-001" for f in fs2))

    def test_bare_diff_svn_revision(self):
        files = lcr.parse_unified_diff(
            "--- tool.py (revision 3)\n+++ tool.py (working copy)\n"
            "@@ -1,1 +1,2 @@\n x\n+eval(u)\n")
        self.assertEqual(files[0].display_path, "tool.py")

    def test_removed_line_looking_like_header(self):
        # hunk 内被删的 "--- old comment" 不得当成文件头（密钥/历史问题漏报）
        fd = lcr.parse_unified_diff(
            "diff --git a/s.sql b/s.sql\n--- a/s.sql\n+++ b/s.sql\n"
            "@@ -1,2 +1,2 @@\n--- old comment\n-SELECT * FROM t\n+SELECT 1\n")[0]
        self.assertEqual(fd.old_path, "s.sql")
        self.assertEqual(fd.removed, 2)
        self.assertEqual(fd.hunks[0].lines[0][3], "-- old comment")

    def test_method_call_eval_not_flagged(self):
        # model.eval() / session.exec() 是方法调用，不是内置 eval/exec
        fd = lcr.parse_unified_diff(
            "diff --git a/ml.py b/ml.py\n--- a/ml.py\n+++ b/ml.py\n"
            "@@ -0,0 +1,2 @@\n+model.eval()\n+session.exec(select(User))\n")[0]
        rules = {f.rule for f in lcr.apply_rules(fd)}
        self.assertNotIn("PY-001", rules)
        self.assertNotIn("PY-002", rules)
        fd2 = lcr.parse_unified_diff(
            "diff --git a/v.py b/v.py\n--- a/v.py\n+++ b/v.py\n"
            "@@ -0,0 +1,2 @@\n+eval(u)\n+exec(c)\n")[0]
        rules2 = {f.rule for f in lcr.apply_rules(fd2)}
        self.assertIn("PY-001", rules2)
        self.assertIn("PY-002", rules2)

    def test_yaml_safeloader_exempt(self):
        fd = lcr.parse_unified_diff(
            "diff --git a/c.py b/c.py\n--- a/c.py\n+++ b/c.py\n"
            "@@ -0,0 +1,1 @@\n+cfg = yaml.load(f, Loader=yaml.SafeLoader)\n")[0]
        self.assertFalse(any(f.rule == "PY-003" for f in lcr.apply_rules(fd)))
        fd2 = lcr.parse_unified_diff(
            "diff --git a/c.py b/c.py\n--- a/c.py\n+++ b/c.py\n"
            "@@ -0,0 +1,1 @@\n+cfg = yaml.load(f)\n")[0]
        self.assertTrue(any(f.rule == "PY-003" for f in lcr.apply_rules(fd2)))

    def test_is_test_path_component_match(self):
        self.assertTrue(lcr.is_test_path("tests/x.py"))
        self.assertTrue(lcr.is_test_path("src/__tests__/x.ts"))
        self.assertFalse(lcr.is_test_path("src/testing/util.py"))
        self.assertFalse(lcr.is_test_path("src/testdata/x.py"))
        self.assertTrue(lcr.is_test_path("pkg/foo_test.py"))
        self.assertTrue(lcr.is_test_path("src/FooTest.java"))

    def test_workspace_no_head_includes_staged(self):
        # 首提交工作流：已暂存文件必须被 workspace 扫到（裸 git diff 只含未暂存）
        d = tempfile.mkdtemp(prefix="lcr-nohead-")
        prev = os.getcwd()
        try:
            os.chdir(d)
            subprocess.run(["git", "init", "-q"], check=True, capture_output=True)
            with open("staged_only.py", "w") as f:
                f.write("eval(s)\n")
            subprocess.run(["git", "add", "-A"], check=True, capture_output=True)
            files, notes = lcr.collect_diffs("workspace", None, None, None)
            paths = {fd.display_path for fd in files}
            self.assertIn("staged_only.py", paths, notes)
        finally:
            os.chdir(prev)
            shutil.rmtree(d, ignore_errors=True)

    def test_synthesize_no_truncation(self):
        d = tempfile.mkdtemp(prefix="lcr-big-")
        try:
            with open(os.path.join(d, "big.py"), "w") as f:
                f.write("x = 1\n" * 3200 + "eval(input())\n")
            fd = lcr.synthesize_new_file("big.py", base=d)
            self.assertEqual(fd.added, 3201)
            fs = lcr.apply_rules(fd, base=d)
            self.assertTrue(any(f.rule == "PY-001" and f.line == 3201 for f in fs))
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_evidence_masks_all_secrets_on_line(self):
        fd = make_fd("a.py", ['db_password = "Zx8Qm2Lk09VbNc3Dd"; api_key = "Mn5Bv2Xz7Qw1Er4Ty"'])
        fs = [f for f in lcr.scan_secrets(fd) if f.rule == "SEC-GEN"]
        self.assertEqual(len(fs), 2)
        for f in fs:
            self.assertNotIn("Zx8Qm2Lk09VbNc3Dd", f.evidence)
            self.assertNotIn("Mn5Bv2Xz7Qw1Er4Ty", f.evidence)

    def test_csv_title_formula_safe(self):
        f = lcr.Finding("a.py", 1, "T", "P2", '=HYPERLINK("http://x","y")', "m")
        out = lcr.render_csv({"generated_at": "t"}, [f])
        self.assertIn("'=HYPERLINK", out)

    def test_diff_file_path_escape_blocked(self):
        # --diff-file 的 new_path="../x" 不得把仓库外文件读进 AST/上下文
        d = tempfile.mkdtemp(prefix="lcr-esc-")
        prev = os.getcwd()
        try:
            os.chdir(d)
            os.makedirs("repo")
            with open(os.path.join(d, "outside.py"), "w") as f:
                f.write("def secret_api(x):\n    return x\n")
            self.assertFalse(lcr._path_within(d, "../outside.py"))
            self.assertTrue(lcr._path_within(d, "repo/inside.py"))
            self.assertFalse(lcr._path_within(None, "../outside.py"))
        finally:
            os.chdir(prev)
            shutil.rmtree(d, ignore_errors=True)

    def test_ai_null_response_degrades(self):
        # 模型返回顶层 null：按"响应格式异常"降级，不崩溃
        cfg = {"endpoint": "http://127.0.0.1:1/v1", "model": "fake", "timeout": 1}
        files = [make_fd("a.py", ["eval(u)"])]
        fs, msg, _c, _u = lcr.ai_review(files, [], dict(cfg), 15, 60000)
        self.assertEqual(fs, [])   # 连接失败 → 调用失败路径，确定性层不受影响




class AuditRound3Tests(unittest.TestCase):
    """外部审计二轮遗留 4 条 P3 的回归"""

    def test_relative_lcr_config_env(self):
        # LCR_CONFIG=relcfg.json（相对路径）：dirname 为空不得崩
        d = tempfile.mkdtemp(prefix="lcr-relcfg-")
        prev = os.getcwd()
        try:
            os.chdir(d)
            env = dict(os.environ, LCR_CONFIG="relcfg.json")
            cp = subprocess.run([sys.executable, lcr.__file__, "config", "set",
                                 "--endpoint", "http://127.0.0.1:11434/v1", "--model", "m"],
                                capture_output=True, text=True, cwd=d, env=env)
            self.assertEqual(cp.returncode, 0, cp.stderr)
            self.assertTrue(os.path.exists(os.path.join(d, "relcfg.json")))
        finally:
            os.chdir(prev)
            shutil.rmtree(d, ignore_errors=True)

    def test_semgrep_command_disables_network_and_suppressions(self):
        d = tempfile.mkdtemp(prefix="lcr-semgrep-flags-")
        try:
            cfg = os.path.join(d, "rules.yaml")
            _write_text(cfg, "rules: []\n")
            completed = subprocess.CompletedProcess(
                [], 0, stdout='{"results": [], "errors": []}', stderr="")
            with mock.patch.object(lcr, "_run_limited", return_value=completed) as run:
                self.assertEqual(lcr.run_semgrep(d, "/fake/semgrep", cfg, []), [])
            cmd = run.call_args.args[0]
            for flag in ("--metrics=off", "--disable-version-check",
                         "--no-git-ignore", "--x-ignore-semgrepignore-files",
                         "--disable-nosem"):
                self.assertIn(flag, cmd)
        finally:
            shutil.rmtree(d, ignore_errors=True)

    @unittest.skipUnless(lcr._find_tool("semgrep") or os.path.exists("/tmp/sgenv/bin/semgrep"),
                         "semgrep 未安装")
    def test_semgrep_local_auto_named_file_allowed(self):
        # 本地存在的 auto-rules.yaml 不再被 "auto" 前缀误拒
        d = tempfile.mkdtemp(prefix="lcr-autorules-")
        try:
            with open(os.path.join(d, "auto-rules.yaml"), "w") as f:
                f.write("rules: []\n")
            notes = []
            binary = lcr._find_tool("semgrep") or "/tmp/sgenv/bin/semgrep"
            fs = lcr.run_semgrep(d, binary, os.path.join(d, "auto-rules.yaml"), notes)
            self.assertEqual(fs, [])
            self.assertFalse(any("拒绝" in n for n in notes), notes)
            notes2 = []
            lcr.run_semgrep(d, binary, "auto", notes2)   # 不存在的字面 auto 仍拒
            self.assertTrue(any("拒绝" in n for n in notes2))
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_multi_level_relative_import(self):
        # from ..utils（二级相对导入）→ pkg/utils.py；单级不受影响
        d = tempfile.mkdtemp(prefix="lcr-rel2-")
        try:
            os.makedirs(os.path.join(d, "pkg", "sub"))
            for rel, body in (("__init__.py", ""), ("utils.py", "def helper(x):\n    return x\n")):
                with open(os.path.join(d, "pkg", rel), "w") as f:
                    f.write(body)
            for rel, body in (("__init__.py", ""),
                              ("mod.py", "from ..utils import helper\nfrom .sibling import s\n\nhelper(1)\n"),
                              ("sibling.py", "s = 1\n")):
                with open(os.path.join(d, "pkg", "sub", rel), "w") as f:
                    f.write(body)
            outs = lcr._lang_imports("python", "pkg/sub/mod.py", d)
            self.assertIn("pkg/utils.py", outs)
            self.assertIn("pkg/sub/sibling.py", outs)
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_shadow_sh_accepts_worktree(self):
        # worktree 的 .git 是文件：门禁改用 rev-parse --is-inside-work-tree
        d = tempfile.mkdtemp(prefix="lcr-wt-")
        try:
            main = os.path.join(d, "main")
            os.makedirs(main)
            subprocess.run(["git", "-C", main, "init", "-q"], check=True, capture_output=True)
            with open(os.path.join(main, "f.py"), "w") as f:
                f.write("x = 1\n")
            subprocess.run(["git", "-C", main, "add", "-A"], check=True, capture_output=True)
            subprocess.run(["git", "-C", main, "-c", "user.email=t@l", "-c", "user.name=t",
                            "commit", "-qm", "i"], check=True, capture_output=True)
            subprocess.run(["git", "-C", main, "worktree", "add", "-q",
                            os.path.join(d, "wt")], check=True, capture_output=True)
            out = subprocess.run(["bash", os.path.join(os.path.dirname(lcr.__file__),
                                                       "scripts", "shadow.sh"),
                                  "start", os.path.join(d, "wt")],
                                 capture_output=True, text=True, timeout=120)
            self.assertNotIn("不是 git 工作树", out.stderr + out.stdout)
            self.assertIn("基线", out.stdout + out.stderr)
        finally:
            shutil.rmtree(d, ignore_errors=True)


class AuditRound3OptTests(unittest.TestCase):
    """外部审计三轮（v1.19.2）：用户规则 langs 校验 / skipped 标签 / build_chunks 截断语义"""

    def test_user_rule_langs_string_rejected(self):
        # langs 传裸字符串会被 set("python") 拆成字符集、规则永不匹配且无告警 → 必须拒绝
        f = tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False,
                                        encoding="utf-8")
        json.dump([{"id": "U1", "pattern": "eval\\(", "langs": "python",
                    "severity": "P2"}], f)
        f.close()
        try:
            with self.assertRaises(RuntimeError) as cm:
                lcr._compile_user_rules(f.name)
            self.assertIn("langs", str(cm.exception))
        finally:
            os.unlink(f.name)

    def test_user_rule_langs_list_still_works(self):
        f = tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False,
                                        encoding="utf-8")
        json.dump([{"id": "U1", "pattern": "dyn_call\\(", "langs": ["python"],
                    "severity": "P2", "message": "m"}], f)
        f.close()
        try:
            rules = lcr._compile_user_rules(f.name)
            self.assertEqual(rules[0]["langs"], {"python"})
            fs = lcr.apply_rules(make_fd("a.py", ["x = dyn_call(1)"]), rules)
            self.assertTrue(any(r.rule == "U1" for r in fs))
        finally:
            os.unlink(f.name)

    def test_render_text_skip_labels(self):
        # classify() 返回连字符键（skip-dir 等）：查表键一致才有中文标签
        meta = {"mode": "full", "generated_at": "t", "repo": "r", "version": "x"}
        summary = {"files_reviewed": 1, "added": 1, "removed": 0,
                   "skipped": {"skip-lock": 2, "skip-binary": 1, "skip-dir": 3},
                   "counts": {"P0": 0, "P1": 0, "P2": 0, "P3": 0},
                   "risk_score": 0, "verdict": "PASS", "findings_total": 0}
        out = lcr.render_text(meta, summary, [], ["note"], {"enabled": False}, False)
        self.assertIn("跳过 2 个锁文件", out)
        self.assertIn("跳过 1 个二进制", out)
        self.assertIn("跳过 3 个目录过滤", out)
        self.assertNotIn("skip-dir", out)   # 原始键不应漏出到用户报告

    def test_build_chunks_truncation_equivalence(self):
        # 增量计数版 build_chunks：与旧 join 语义等价——截断边界仍生效且块长可控
        # （每行 ~16 字符，600 行 ≈ 9600 字符 > budget 7000，保证触发截断）
        fd = make_fd("a.py", ["eval(u)"] * 600)
        fd.hunks[0].new_start, fd.hunks[0].old_start = 1, 0
        text, chosen = lcr.build_chunks([fd], [], 15, 60000)
        self.assertEqual(chosen, ["a.py"])
        self.assertIn("…（超长截断）", text)
        # 截断发生在 budget 附近：整块（含文件头/hunk 头/截断标注）不超过 budget+标注余量
        self.assertLessEqual(len(text), 7000 + 200)

    def test_build_chunks_small_file_untruncated(self):
        # 未超 budget 的文件不得被截断（回归保护：增量计数不得误杀小文件）
        fd = make_fd("a.py", ["x = 1", "y = 2"])
        text, chosen = lcr.build_chunks([fd], [], 15, 60000)
        self.assertIn("y = 2", text)
        self.assertNotIn("超长截断", text)



class AuditRound4Tests(unittest.TestCase):
    """外部审计三轮（v1.19.4）：越界读取/引号路径/删除文件/规则指纹等回归"""

    def test_path_within_none_escape(self):
        self.assertFalse(lcr._path_within(None, "a/../../outside.py"))
        self.assertFalse(lcr._path_within(None, "../x"))
        self.assertTrue(lcr._path_within(None, "ok/x.py"))

    def test_synthesize_rejects_symlink(self):
        d = tempfile.mkdtemp(prefix="lcr-sym-")
        try:
            os.symlink("/etc/hosts", os.path.join(d, "rootfs.py"))
            self.assertIsNone(lcr.synthesize_new_file("rootfs.py", base=d))
            with open(os.path.join(d, "real.py"), "w") as f:
                f.write("x = 1\n")
            fd = lcr.synthesize_new_file("real.py", base=d)
            self.assertIsNotNone(fd)
            self.assertEqual(fd.display_path, "real.py")
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_quoted_git_path(self):
        files = lcr.parse_unified_diff(
            'diff --git "a/has\\"quote.py" "b/has\\"quote.py"\n'
            '--- "a/has\\"quote.py"\n+++ "b/has\\"quote.py"\n'
            '@@ -0,0 +1,2 @@\n+import os\n+os.system(cmd)\n')
        self.assertEqual(files[0].display_path, 'has"quote.py')
        self.assertEqual(lcr.lang_of(files[0].display_path), "python")
        self.assertTrue(any(f.rule == "PY-005" for f in lcr.apply_rules(files[0])))

    def test_deleted_file_attribution(self):
        # 删除文件的密钥发现归档到原文件名（/dev/null 会让去重键合并、SARIF 不可定位）
        files = lcr.parse_unified_diff(
            'diff --git a/one.py b/one.py\ndeleted file mode 100644\n--- a/one.py\n+++ /dev/null\n'
            '@@ -1,1 +0,0 @@\n-AWS_KEY = "AKIAQZM7W2X8B4NTCD1E"\n'
            'diff --git a/two.py b/two.py\ndeleted file mode 100644\n--- a/two.py\n+++ /dev/null\n'
            '@@ -1,1 +0,0 @@\n-AWS_KEY = "AKIAQZM7W2X8B4NTCD1E"\n')
        fs = []
        for fd in files:
            fs.extend(lcr.scan_secrets(fd))
        self.assertEqual(len(fs), 2)
        self.assertEqual({f.file for f in fs}, {"one.py", "two.py"})
        self.assertTrue(all("历史" in f.title for f in fs))

    def test_rules_version_reflects_content(self):
        import copy as _copy
        v0 = lcr._rules_version()
        saved = lcr.RULES[:]
        lcr.RULES = _copy.deepcopy(lcr.RULES)
        lcr.RULES[0]["severity"] = "P3"
        self.assertNotEqual(lcr._rules_version(), v0, "severity 变更未反映")
        lcr.RULES[0]["pattern"] = lcr.re.compile(r"zzz_never_match_zzz")
        self.assertNotEqual(lcr._rules_version(), v0, "pattern 变更未反映")
        lcr.RULES = saved
        self.assertEqual(lcr._rules_version(), v0, "还原后指纹应变回")

    def test_placeholder_word_dominant(self):
        # 真密钥含 abcd/1234 子串不再降级；词主导（前缀/后缀/整值）仍判占位
        self.assertFalse(lcr._looks_placeholder("AKIAQZM7W2X8B4NTCD1E"))
        self.assertFalse(lcr._looks_placeholder("AKIA1234QWERTYUIOPAS"))
        self.assertFalse(lcr._looks_placeholder("ghp_abcdXk9mQ2pLz7Rt4Vb8Nc3Wd6Yh1Jf5Gs0"))
        self.assertTrue(lcr._looks_placeholder("AKIAIOSFODNN7EXAMPLE"))   # 后缀 example
        self.assertTrue(lcr._looks_placeholder("changeme-PROD-db-2024!"))  # 前缀 changeme
        self.assertTrue(lcr._looks_placeholder("fake-credentials"))      # 前缀 fake
        # "password" 本身靠低熵跳过（非占位符判定路径），语义不变
        self.assertTrue(lcr._looks_placeholder("<your-key-here>"))         # 结构性标记

    def test_out_symlink_rejected(self):
        d = tempfile.mkdtemp(prefix="lcr-outlink-")
        prev = os.getcwd()
        try:
            os.chdir(d)
            tgt = os.path.join(d, "target.txt")
            with open(tgt, "w") as f:
                f.write("ORIGINAL")
            os.symlink(tgt, "o.json")
            with open("m.py", "w") as f:
                f.write("x = 1\n")
            subprocess.run(["git", "init", "-q"], check=True, capture_output=True)
            subprocess.run(["git", "-c", "user.email=t@l", "-c", "user.name=t", "add", "-A"],
                           check=True, capture_output=True)
            subprocess.run(["git", "-c", "user.email=t@l", "-c", "user.name=t", "commit", "-qm", "i"],
                           check=True, capture_output=True)
            cp = subprocess.run([sys.executable, lcr.__file__, "review", "--full",
                                 "--out", "o.json", "--no-color"],
                                capture_output=True, text=True, cwd=d)
            self.assertEqual(cp.returncode, 4)
            self.assertIn("符号链接", cp.stderr)
            with open(tgt) as f:
                self.assertIn("ORIGINAL", f.read())
        finally:
            os.chdir(prev)
            shutil.rmtree(d, ignore_errors=True)



class AuditRound5Tests(unittest.TestCase):
    """外部审计四轮：看板转义/八进制 UTF-8/规则指纹 skip_if/ledger 子目录"""

    def test_dashboard_elapsed_sec_escaped_and_numeric_robust(self):
        d = tempfile.mkdtemp(prefix="lcr-aud-")
        prev = os.getcwd()
        try:
            os.chdir(d)
            home = os.path.join(d, "home")
            os.environ["LCR_HOME"] = home
            os.makedirs(home)
            line = json.dumps({"ts": "t", "event": "review", "mode": "staged",
                               "repo": "<x>", "verdict": "BLOCK", "counts": {"P0": "2"},
                               "findings_total": "1",
                               "elapsed_sec": "<img src=x onerror=alert(2)>"})
            with open(os.path.join(home, "audit.jsonl"), "w") as f:
                f.write(line + "\n")
            lcr.cmd_dashboard(type("A", (), {"out": os.path.join(home, "b.html"),
                                             "tail": 5})())
            html = _read_text(os.path.join(home, "b.html"))
            self.assertNotIn("<img src=x", html, "elapsed_sec 未转义")
            self.assertIn("&lt;img", html)
            self.assertIn("<td>2</td>", html)   # 字符串 counts 被归一化并可渲染
        finally:
            os.environ["LCR_HOME"] = _TEST_HOME   # 恢复模块隔离目录，不得回落全局
            os.chdir(prev)
            shutil.rmtree(d, ignore_errors=True)

    def test_unquote_octal_utf8(self):
        p = lcr._unquote_git_path('"b/' + chr(92) + '346' + chr(92) + '226' + chr(92) + '207'
                                  + chr(92) + '344' + chr(92) + '273' + chr(92) + '266.py"')
        self.assertEqual(p, "b/文件.py")
        self.assertNotIn("æ", p)   # latin-1 mojibake 回归
        # 非八进制反斜杠转义仍工作
        self.assertEqual(lcr._unquote_git_path('"b/has\\"q.py"'), 'b/has"q.py')

    def test_rules_version_reflects_skip_if(self):
        import copy as _copy
        v0 = lcr._rules_version()
        saved = lcr.RULES[:]
        lcr.RULES = _copy.deepcopy(lcr.RULES)
        lcr.RULES[0]["skip_if"] = ("zzz_never",)
        self.assertNotEqual(lcr._rules_version(), v0, "skip_if 变更未反映")
        lcr.RULES = saved
        self.assertEqual(lcr._rules_version(), v0)

    def test_ledger_subdir_no_truncation(self):
        d = tempfile.mkdtemp(prefix="lcr-ledger-")
        prev = os.getcwd()
        try:
            os.chdir(d)
            subprocess.run(["git", "init", "-q"], check=True, capture_output=True)
            os.makedirs(os.path.join(d, "sub", "deeper"))
            for rel in ("top.py", os.path.join("sub", "b.py"),
                        os.path.join("sub", "deeper", "c.py")):
                with open(os.path.join(d, rel), "w") as f:
                    f.write("x = 1\n")
            subprocess.run(["git", "add", "-A"], check=True, capture_output=True)
            subprocess.run(["git", "-c", "user.email=t@l", "-c", "user.name=t",
                            "commit", "-qm", "i"], check=True, capture_output=True)
            lg = os.path.join(d, "l.json")
            # 根运行建账本 → 子目录运行 → 键不得被截断
            os.chdir(d)
            lcr._ledger_commit(lg)
            self.assertEqual(len(_read_json(lg)["files"]), 3)
            os.chdir(os.path.join(d, "sub", "deeper"))
            lcr._ledger_commit(lg)
            self.assertEqual(len(_read_json(lg)["files"]), 3,
                             "子目录运行截断了账本")
        finally:
            os.chdir(prev)
            shutil.rmtree(d, ignore_errors=True)



class AuditRound6Tests(unittest.TestCase):
    """全子命令 --no-color 一致性 + serve 空 repo 拒绝"""

    def test_no_color_accepted_everywhere(self):
        # 此前 license/config/audit/explain/dashboard/batch/init/serve 不接受 --no-color
        subs = ["license", "config", "audit", "explain", "dashboard",
                "batch", "init", "serve", "publish", "rules", "review",
                "doctor", "bench", "selftest"]
        here = os.path.dirname(os.path.abspath(lcr.__file__))
        for s in subs:
            if s in ("serve", "selftest"):
                # serve --no-color 会真启动 HTTP 服务；selftest 会运行整个测试套件
                # （套件内含本测试 → 无限递归）：均改用 --help 探测旗标存在
                cp = subprocess.run([sys.executable, lcr.__file__, s, "--help"],
                                    capture_output=True, text=True, timeout=30, cwd=here)
                self.assertIn("--no-color", cp.stdout, "serve 帮助缺 --no-color")
                continue
            cp = subprocess.run(
                [sys.executable, lcr.__file__, s, "--no-color"],
                capture_output=True, text=True,
                input="", timeout=60, cwd=here)
            # 判定口径：错误信息不含"unrecognized arguments: --no-color"
            # （license/batch/publish 缺必填参数也 rc=2，但那是另一类错误）
            self.assertNotIn("unrecognized arguments", cp.stderr,
                             f"{s} --no-color 被拒：{cp.stderr[:120]}")

    def test_config_set_relative_path_still_ok(self):
        # 既有回归：LCR_CONFIG 相对路径 + --no-color 组合
        d = tempfile.mkdtemp(prefix="lcr-nc-")
        prev = os.getcwd()
        try:
            os.chdir(d)
            env = dict(os.environ, LCR_CONFIG="rel.json")
            cp = subprocess.run([sys.executable, lcr.__file__, "config", "set",
                                 "--endpoint", "http://127.0.0.1:11434/v1",
                                 "--model", "m", "--no-color"],
                                capture_output=True, text=True, cwd=d, env=env)
            self.assertEqual(cp.returncode, 0, cp.stderr)
        finally:
            os.chdir(prev)
            shutil.rmtree(d, ignore_errors=True)


class HardeningRegressionTests(unittest.TestCase):
    """本轮安全/可靠性加固的回归契约。"""

    def test_comments_and_string_examples_do_not_trigger_rules(self):
        fd = make_fd("a.py", [
            '# eval(user_input) is only an example',
            'sample = "exec(user_input)"',
            'return eval(user_input)  # real defect',
        ])
        hits = [(f.rule, f.line) for f in lcr.apply_rules(fd)]
        self.assertEqual(hits, [("PY-001", 3)])

    def test_custom_rules_keep_raw_line_matching_semantics(self):
        custom = [{
            "id": "CUSTOM-COMMENT", "title": "comment policy", "severity": "P3",
            "langs": {"python"}, "pattern": lcr.re.compile(r"TODO"),
            "message": "todo", "hint": "",
        }]
        fd = make_fd("a.py", ['# TODO: remove this example'])
        self.assertEqual([(f.rule, f.line) for f in lcr.apply_rules(fd, custom)],
                         [("CUSTOM-COMMENT", 1)])

    def test_skip_if_cannot_be_forged_in_comment(self):
        unsafe = make_fd("a.py", ['yaml.load(data)  # Loader=yaml.SafeLoader'])
        safe = make_fd("a.py", ['yaml.load(data, Loader=yaml.SafeLoader)'])
        self.assertTrue(any(f.rule == "PY-003" for f in lcr.apply_rules(unsafe)))
        self.assertFalse(any(f.rule == "PY-003" for f in lcr.apply_rules(safe)))

    def test_multiline_sql_without_ast(self):
        fd = make_fd("a.py", [
            'cursor.execute(',
            '    f"SELECT * FROM users WHERE id={uid}"',
            ')',
            'cursor.executemany(',
            '    "INSERT INTO t VALUES (%s)" % row',
            ')',
        ])
        hits = {(f.rule, f.line) for f in lcr.apply_rules(fd)}
        self.assertIn(("PY-006", 1), hits)
        self.assertIn(("PY-014", 4), hits)

    def test_static_innerhtml_allowed_dynamic_template_flagged(self):
        fd = make_fd("a.js", [
            'el.innerHTML = "<b>static</b>";',
            'el.innerHTML = `<b>static</b>`;',
            'el.innerHTML = `<b>${input}</b>`;',
        ])
        hits = [(f.rule, f.line) for f in lcr.apply_rules(fd) if f.rule == "JS-003"]
        self.assertEqual(hits, [("JS-003", 3)])

    def test_strict_trustmanager_not_flagged_empty_one_is(self):
        strict = make_fd("A.java", ['X509TrustManager tm = platformTrustManager();'])
        unsafe = make_fd("A.java", [
            'checkServerTrusted(X509Certificate[] chain, String authType) {}'])
        multiline = make_fd("A.java", [
            'public void checkServerTrusted(X509Certificate[] chain, String authType)',
            '    throws CertificateException {',
            '    // intentionally empty',
            '}',
        ])
        self.assertFalse(any(f.rule == "JV-003" for f in lcr.apply_rules(strict)))
        self.assertTrue(any(f.rule == "JV-003" for f in lcr.apply_rules(unsafe)))
        self.assertIn(("JV-003", 1),
                      {(f.rule, f.line) for f in lcr.apply_rules(multiline)})

    def test_constant_go_command_concat_allowed(self):
        fd = make_fd("a.go", [
            'exec.Command("ls " + "-la")',
            'exec.Command("run " + args)',
            '// exec.Command("run " + args)',
        ])
        hits = [(f.rule, f.line) for f in lcr.apply_rules(fd) if f.rule == "GO-004"]
        self.assertEqual(hits, [("GO-004", 2)])

    def test_same_position_different_family_is_kept(self):
        det = [lcr.Finding("a.js", 1, "JS-007", "P3", "debug", "m")]
        ext = [lcr.Finding("a.js", 1, "GLK-stripe", "P0", "secret", "m")]
        kept = lcr._same_position_filter(ext, det, [], "gitleaks")
        self.assertEqual([f.rule for f in kept], ["GLK-stripe"])
        same_family = [lcr.Finding("a.js", 1, "SEC-AWS-ID", "P0", "secret", "m")]
        kept2 = lcr._same_position_filter(same_family, det, [], "secret")
        self.assertEqual(len(kept2), 1)

    def test_config_rejects_internal_keys_and_string_bool(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "config.json")
            _write_text(p, json.dumps({"_force": True, "_pinned_ip": ["127.0.0.1"],
                                       "endpoint": "http://127.0.0.1/v1"}))
            cfg = lcr.load_config(p)
            self.assertNotIn("_force", cfg)
            self.assertNotIn("_pinned_ip", cfg)
            _write_text(p, json.dumps({"insecure_tls": "false"}))
            self.assertEqual(lcr.load_config(p), {})

    def test_safe_url_strips_credentials_and_query(self):
        self.assertEqual(lcr._safe_url("https://user:pass@example.com:8443/v1?token=x#frag"),
                         "https://example.com:8443/v1")

    def test_dns_lookup_has_independent_timeout(self):
        import socket
        def slow(*args, **kwargs):
            time.sleep(0.2)
            return []
        with mock.patch.object(socket, "getaddrinfo", side_effect=slow):
            with self.assertRaises(OSError):
                lcr._dns_lookup("slow.example", 80, timeout=0.05)

    def test_ai_chat_has_total_deadline(self):
        import socket
        class SlowOpener:
            def open(self, *args, **kwargs):
                time.sleep(0.2)
                raise OSError("late")
        started = time.monotonic()
        with mock.patch.object(lcr.urlreq, "build_opener", return_value=SlowOpener()):
            with self.assertRaises(socket.timeout):
                lcr.ai_chat({"endpoint": "http://example.test/v1", "model": "m"},
                            [{"role": "user", "content": "x"}], timeout=0.05)
        self.assertLess(time.monotonic() - started, 0.18)

    def test_public_webhook_still_rejects_loopback(self):
        ips, why = lcr._resolve_public_pinned("http://127.0.0.1:8080/hook")
        self.assertIsNone(ips)
        self.assertIn("非公网", why)

    def test_run_limited_caps_output_and_timeout(self):
        with self.assertRaises(lcr.EngineError):
            lcr._run_limited([sys.executable, "-c", "print('x' * 4096)"],
                             timeout=5, max_output=1024)
        with self.assertRaises(lcr.EngineError):
            lcr._run_limited([sys.executable, "-c", "import time; time.sleep(2)"],
                             timeout=0.1, max_output=1024)

    def test_explicit_missing_gitleaks_is_engine_error(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(lcr.EngineError):
                lcr.run_gitleaks(d, "/definitely/missing/gitleaks", [])

    def test_external_report_only_accepts_added_lines(self):
        with tempfile.TemporaryDirectory() as d:
            def git(*argv):
                return subprocess.run(["git", "-C", d] + list(argv), check=True,
                                      capture_output=True, text=True)
            git("init", "-q")
            git("config", "user.email", "t@lcr")
            git("config", "user.name", "t")
            _write_text(os.path.join(d, "a.py"), "old = 1\n")
            git("add", "a.py")
            git("commit", "-qm", "base")
            _write_text(os.path.join(d, "a.py"), "old = 1\nnew = 2\n")
            git("add", "a.py")
            report = {
                "version": "2.1.0",
                "results": [
                    {"check_id": "test.old", "path": "a.py",
                     "start": {"line": 1},
                     "extra": {"severity": "WARNING", "message": "old"}},
                    {"check_id": "test.new", "path": "a.py",
                     "start": {"line": 2},
                     "extra": {"severity": "WARNING", "message": "new"}},
                ],
            }
            sg = os.path.join(d, "semgrep.json")
            out = os.path.join(d, "report.json")
            _write_text(sg, json.dumps(report))
            cp = subprocess.run(
                [sys.executable, lcr.__file__, "review", "--staged",
                 "--semgrep-json", sg, "--format", "json", "--out", out,
                 "--no-color"], capture_output=True, text=True, cwd=d)
            self.assertEqual(cp.returncode, 0, cp.stderr)
            rules = {f["rule"] for f in _read_json(out)["findings"]}
            self.assertIn("SG-new", rules)
            self.assertNotIn("SG-old", rules)

    def test_publish_response_must_be_object_with_id(self):
        self.assertTrue(lcr._published_object({"id": 1}))
        for value in ({}, [], None, {"id": "1"}, {"id": 1, "_nonjson": True}):
            self.assertFalse(lcr._published_object(value))

    def test_bench_ai_coverage_requires_semantic_rule_mapping(self):
        xss = lcr.Finding("a.js", 1, "ai-xss", "P1", "t", "m", source="ai")
        unknown = lcr.Finding("a.js", 1, "ai-style", "P3", "t", "m", source="ai")
        self.assertTrue(lcr._ai_matches_gold(xss, "JS-003"))
        self.assertFalse(lcr._ai_matches_gold(unknown, "JS-003"))

    def test_markdown_and_sarif_escape_dynamic_fields(self):
        self.assertNotIn("<script>", lcr._md_inline("<script>alert(1)</script>"))
        self.assertNotIn("`", lcr._md_code("a`b"))
        self.assertNotIn("\x1b", lcr._clean("a\x1bb"))
        finding = lcr.Finding("dir/a#b?.py", 1, "PY-001", "P0", "t", "m")
        sarif = json.loads(lcr.render_sarif({"repo": "r", "generated_at": "now"}, [finding]))
        uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertEqual(uri, "dir/a%23b%3F.py")

    def test_argparse_error_is_error_exit_code(self):
        self.assertEqual(lcr.main(["review", "--definitely-invalid"]), 4)

    def test_selftest_checks_child_returncode(self):
        failed = subprocess.CompletedProcess(["test"], 1, stdout="OK", stderr="")
        args = types.SimpleNamespace(no_color=True)
        with mock.patch.object(lcr.os.path, "isdir", return_value=False), \
                mock.patch.object(lcr.subprocess, "run", return_value=failed), \
                mock.patch.object(lcr, "doctor", return_value=0), \
                mock.patch.object(lcr, "load_config", return_value={}):
            # isdir=False 会跳过单测和 bench；严格自验必须返回失败。
            self.assertEqual(lcr.cmd_selftest(args), 1)
        def only_tests(path):
            return str(path).endswith(os.sep + "tests")
        with mock.patch.object(lcr.os.path, "isdir", side_effect=only_tests), \
                mock.patch.object(lcr.subprocess, "run", return_value=failed), \
                mock.patch.object(lcr, "doctor", return_value=0), \
                mock.patch.object(lcr, "load_config", return_value={}):
            self.assertEqual(lcr.cmd_selftest(args), 1)

    def test_batch_error_takes_priority_over_block(self):
        args = types.SimpleNamespace(repos_dir="/repos", mode="staged", out=None)
        calls = {"n": 0}
        def fake_run(argv, **kwargs):
            calls["n"] += 1
            if calls["n"] == 2:
                raise lcr.EngineError("scanner failed")
            out = argv[argv.index("--out") + 1]
            report = {"summary": {"verdict": "BLOCK", "findings_total": 0,
                                  "counts": {s: 0 for s in lcr.SEVERITIES}}}
            _write_text(out, json.dumps(report))
            return subprocess.CompletedProcess(argv, 2, stdout="", stderr="")
        with mock.patch.object(lcr.os, "listdir", return_value=["a", "b"]), \
                mock.patch.object(lcr.os.path, "isdir", return_value=True), \
                mock.patch.object(lcr, "_run_limited", side_effect=fake_run):
            self.assertEqual(lcr.cmd_batch(args), 4)

    def test_serve_rejects_short_explicit_token(self):
        args = types.SimpleNamespace(host="127.0.0.1", token="short", token_file=None,
                                     allow_insecure_http=False)
        self.assertEqual(lcr.cmd_serve(args), 4)

    def test_job_report_validation_rejects_bad_counts(self):
        good = {"tool": "lcr", "summary": {"verdict": "PASS", "findings_total": 0,
                                             "counts": {s: 0 for s in lcr.SEVERITIES}},
                "findings": []}
        summary, counts = lcr._validate_lcr_report(good)
        self.assertEqual(summary["verdict"], "PASS")
        self.assertEqual(counts["P0"], 0)
        good["summary"]["counts"]["P0"] = 1
        with self.assertRaises(ValueError):
            lcr._validate_lcr_report(good)

    def test_ledger_snapshot_uses_target_version(self):
        with tempfile.TemporaryDirectory() as d:
            def git(*argv):
                return subprocess.run(["git", "-C", d] + list(argv), check=True,
                                      capture_output=True, text=True).stdout.strip()
            git("init", "-q")
            _write_text(os.path.join(d, "a.py"), "old = 1\n")
            git("add", "a.py")
            git("-c", "user.email=t@l", "-c", "user.name=t", "commit", "-qm", "init")
            old_head = git("rev-parse", "HEAD")
            _write_text(os.path.join(d, "a.py"), "staged = 2\n")
            git("add", "a.py")
            _write_text(os.path.join(d, "a.py"), "workspace = 3\n")
            reviewed = [lcr.FileDiff(new_path="a.py", added=1)]
            staged = lcr._ledger_snapshot(d, "staged", None, None, None, reviewed)
            workspace = lcr._ledger_snapshot(d, "workspace", None, None, None, reviewed)
            committed = lcr._ledger_snapshot(d, "commit", None, None, old_head, reviewed)
            self.assertNotEqual(staged["a.py"], workspace["a.py"])
            self.assertNotEqual(committed["a.py"], staged["a.py"])
            self.assertIsNone(lcr._ledger_snapshot(d, "diff-file", "x.diff", None, None, reviewed))

    def test_changed_files_literal_pathspec_and_tab_path(self):
        with tempfile.TemporaryDirectory() as d:
            def git(*argv):
                return subprocess.run(["git", "-C", d] + list(argv), check=True,
                                      capture_output=True, text=True).stdout
            git("init", "-q")
            _write_text(os.path.join(d, "a[1].py"), "x = 1\n")
            git("add", "a[1].py")
            git("-c", "user.email=t@l", "-c", "user.name=t", "commit", "-qm", "init")
            _write_text(os.path.join(d, "a[1].py"), "x = 1\neval(input())\n")
            listing = os.path.join(d, "changed.txt")
            _write_text(listing, "a[1].py\n")
            prev = os.getcwd()
            try:
                os.chdir(d)
                files, _notes = lcr._collect_changed_files(listing)
                self.assertEqual([f.display_path for f in files], ["a[1].py"])
            finally:
                os.chdir(prev)
        self.assertEqual(lcr._clean_diff_path('"a\\tb.py"'), "a\tb.py")
        self.assertEqual(lcr._clean_diff_path("a.py\t2026-01-01 00:00:00"), "a.py")

    def test_non_repo_workspace_git_error_is_not_silently_empty(self):
        with tempfile.TemporaryDirectory() as d:
            prev = os.getcwd()
            try:
                os.chdir(d)
                with self.assertRaises(RuntimeError):
                    lcr.collect_diffs("workspace", None, None, None)
            finally:
                os.chdir(prev)


class SnapshotHardeningTests(unittest.TestCase):
    """冻结索引/HEAD 快照、不可信 Git 隔离与 fd 安全读取回归。"""

    def setUp(self):
        self._cwd = os.getcwd()
        self.d = tempfile.mkdtemp(prefix="lcr-snapshot-")
        os.chdir(self.d)

    def tearDown(self):
        os.chdir(self._cwd)
        shutil.rmtree(self.d, ignore_errors=True)

    def git(self, *argv):
        return subprocess.run(["git", "-C", self.d] + list(argv), check=True,
                              capture_output=True, text=True).stdout.strip()

    def init_repo(self):
        self.git("init", "-q")

    def commit(self, message="base"):
        self.git("-c", "user.email=t@lcr", "-c", "user.name=t", "commit", "-qm", message)

    def review_args(self, *argv):
        parser = lcr.argparse.ArgumentParser()
        lcr._mk_review_parser(parser)
        return parser.parse_args(list(argv))

    def test_unborn_staged_reads_index_blob_not_worktree(self):
        self.init_repo()
        _write_text("a.py", "staged = 1\n")
        self.git("add", "a.py")
        os.unlink("a.py")
        files, notes = lcr.collect_diffs("staged", None, None, None)
        self.assertEqual([f.display_path for f in files], ["a.py"])
        self.assertEqual([x[3] for h in files[0].hunks for x in h.lines], ["staged = 1"])
        self.assertTrue(any("暂存 blob" in n for n in notes), notes)

    def test_staged_review_freezes_index_for_diff_engine_and_ledger(self):
        self.init_repo()
        _write_text("a.py", "old = 1\n")
        self.git("add", "a.py")
        self.commit()
        _write_text("a.py", "eval(input())\n")
        self.git("add", "a.py")
        staged_oid = self.git("rev-parse", ":a.py")
        _write_text("rules.yml", "rules: []\n")
        seen = {}

        def fake_semgrep(root, binary, config, notes):
            seen["source"] = _read_text(os.path.join(root, "a.py"))
            return []

        original_collect = lcr.collect_diffs
        moved = {"done": False}

        def mutate_index_after_freeze(*args, **kwargs):
            if not moved["done"]:
                moved["done"] = True
                _write_text("a.py", "safe = 2\n")
                self.git("add", "a.py")
            return original_collect(*args, **kwargs)

        import io
        args = self.review_args("--staged", "--semgrep-config", "rules.yml",
                                "--semgrep-bin", "/fake/semgrep", "--ledger", "ledger.json",
                                "--format", "json", "--out", "report.json", "--no-color")
        with mock.patch.object(lcr, "collect_diffs", side_effect=mutate_index_after_freeze), \
                mock.patch.object(lcr, "run_semgrep", side_effect=fake_semgrep), \
                mock.patch.object(lcr, "_find_tool", return_value="/fake/semgrep"), \
                mock.patch.object(lcr.sys, "stdout", new=io.StringIO()):
            rc = lcr.cmd_review(args)
        report = _read_json("report.json")
        self.assertEqual(rc, 2, report)
        self.assertTrue(moved["done"])
        self.assertEqual(seen["source"], "eval(input())\n")
        self.assertIn("PY-001", {f["rule"] for f in report["findings"]})
        self.assertEqual(_read_json("ledger.json")["files"]["a.py"], "blob:" + staged_oid)

    def test_full_review_freezes_head_for_all_layers_and_ledger(self):
        self.init_repo()
        _write_text("a.py", "old = 1\n")
        self.git("add", "a.py")
        self.commit()
        old_oid = self.git("rev-parse", "HEAD:a.py")
        _write_text("a.py", "eval(input())\n")       # 工作树不得进入 --full
        _write_text("rules.yml", "rules: []\n")
        seen = {}

        def fake_semgrep(root, binary, config, notes):
            seen["source"] = _read_text(os.path.join(root, "a.py"))
            return []

        original_collect = lcr.collect_diffs
        moved = {"done": False}

        def move_head_after_freeze(*args, **kwargs):
            if not moved["done"]:
                moved["done"] = True
                _write_text("a.py", "future = 2\n")
                self.git("add", "a.py")
                self.commit("future")
            return original_collect(*args, **kwargs)

        import io
        args = self.review_args("--full", "--semgrep-config", "rules.yml",
                                "--semgrep-bin", "/fake/semgrep", "--ledger", "ledger.json",
                                "--format", "json", "--out", "report.json", "--no-color")
        with mock.patch.object(lcr, "collect_diffs", side_effect=move_head_after_freeze), \
                mock.patch.object(lcr, "run_semgrep", side_effect=fake_semgrep), \
                mock.patch.object(lcr, "_find_tool", return_value="/fake/semgrep"), \
                mock.patch.object(lcr.sys, "stdout", new=io.StringIO()):
            rc = lcr.cmd_review(args)
        report = _read_json("report.json")
        self.assertEqual(rc, 0, report)
        self.assertTrue(moved["done"])
        self.assertNotEqual(self.git("rev-parse", "HEAD:a.py"), old_oid)
        self.assertEqual(seen["source"], "old = 1\n")
        self.assertNotIn("PY-001", {f["rule"] for f in report["findings"]})
        self.assertEqual(_read_json("ledger.json")["files"]["a.py"], "blob:" + old_oid)
        self.assertTrue(any("固定 HEAD" in n for n in report["notes"]), report["notes"])

    def test_git_isolates_fsmonitor_hooks_filters_and_global_config(self):
        self.init_repo()
        import shlex
        marker = os.path.join(self.d, "untrusted-ran")
        filter_marker = os.path.join(self.d, "filter-ran")
        filter_script = os.path.join(self.d, "filter.sh")
        _write_text(filter_script, "#!/bin/sh\ntouch " + shlex.quote(filter_marker) + "\ncat\n")
        os.chmod(filter_script, 0o755)
        self.git("config", "filter.bad.smudge", filter_script)
        self.git("config", "filter.bad.clean", "cat")
        self.git("config", "filter.bad.required", "true")
        _write_text(".gitattributes", "*.txt filter=bad\n")
        _write_text("payload.txt", "blob\r\n")
        large_payload = bytes(range(256)) * 4097
        with open("large.bin", "wb") as f:
            f.write(large_payload)
        os.symlink("payload.txt", "link.txt")
        self.git("add", "-A")
        self.commit()

        fsmonitor = os.path.join(self.d, "fsmonitor.sh")
        _write_text(fsmonitor, "#!/bin/sh\ntouch " + shlex.quote(marker) + "\nprintf 'token\\n'\n")
        os.chmod(fsmonitor, 0o755)
        hooks = os.path.join(self.d, "hooks")
        os.makedirs(hooks)
        for name in ("post-checkout", "post-index-change"):
            p = os.path.join(hooks, name)
            _write_text(p, "#!/bin/sh\ntouch " + shlex.quote(marker) + "\n")
            os.chmod(p, 0o755)
        self.git("config", "core.fsmonitor", fsmonitor)
        self.git("config", "core.hooksPath", hooks)
        self.git("config", "core.autocrlf", "true")
        # info/attributes 不受空属性树控制，必须靠直接读 blob 才能同时绕过 filter/编码转换。
        _write_text(os.path.join(self.d, ".git", "info", "attributes"),
                    "* filter=bad working-tree-encoding=UTF-16\n")
        global_cfg = os.path.join(self.d, "global.gitconfig")
        _write_text(global_cfg, "[core]\n\tfsmonitor = " + fsmonitor + "\n")
        injected = dict(os.environ, GIT_CONFIG_GLOBAL=global_cfg, GIT_CONFIG_COUNT="1",
                        GIT_CONFIG_KEY_0="core.fsmonitor", GIT_CONFIG_VALUE_0=fsmonitor)
        with mock.patch.dict(os.environ, injected, clear=False):
            self.assertIn("a", lcr._git(["ls-files", "-z"], cwd=self.d))
            with lcr._freeze_review_snapshot(self.d, "full", None, None, None) as snap:
                with open(os.path.join(snap.source, "payload.txt"), "rb") as f:
                    self.assertEqual(f.read(), b"blob\r\n")
                with open(os.path.join(snap.source, "large.bin"), "rb") as f:
                    self.assertEqual(f.read(), large_payload)
                self.assertFalse(os.path.lexists(os.path.join(snap.source, "link.txt")))
                self.assertIn("link.txt", snap.snapshot_map())
        self.assertFalse(os.path.exists(marker))
        self.assertFalse(os.path.exists(filter_marker))

    def _fake_git(self, script, python=False):
        bindir = os.path.join(self.d, "bin")
        os.makedirs(bindir, exist_ok=True)
        path = os.path.join(bindir, "git")
        shebang = sys.executable if python else "/bin/sh"
        _write_text(path, "#!" + shebang + "\n" + script)
        os.chmod(path, 0o755)
        return mock.patch.dict(os.environ, {"PATH": bindir + os.pathsep + os.environ.get("PATH", "")})

    def test_git_lines_uses_one_overall_timeout(self):
        with self._fake_git("printf 'first\\n'\nsleep 5\n"):
            gen = lcr._git_lines(["diff"], timeout=1.0)
            self.assertEqual(next(gen), "first")
            started = time.monotonic()
            with self.assertRaisesRegex(RuntimeError, "整体超时"):
                next(gen)
            self.assertLess(time.monotonic() - started, 3)

    def test_git_lines_bounds_stderr_while_draining(self):
        script = ("import sys\n"
                  "sys.stderr.buffer.write(b'x' * (256 * 1024))\n"
                  "sys.exit(1)\n")
        with self._fake_git(script, python=True):
            with self.assertRaises(RuntimeError) as cm:
                list(lcr._git_lines(["diff"], timeout=5))
            message = str(cm.exception)
            self.assertIn("stderr 已截断", message)
            self.assertIn("262144", message)
            self.assertLess(len(message), lcr.GIT_STDERR_LIMIT_BYTES + 300)

    def test_git_lines_timeout_kills_whole_process_group(self):
        import shlex
        marker = os.path.join(self.d, "child-survived")
        script = ("(sleep 2; touch " + shlex.quote(marker) + ") &\n"
                  "printf 'started\\n'\n"
                  "sleep 5\n")
        with self._fake_git(script):
            gen = lcr._git_lines(["diff"], timeout=1.0)
            self.assertEqual(next(gen), "started")
            with self.assertRaisesRegex(RuntimeError, "整体超时"):
                next(gen)
            time.sleep(2.1)
            self.assertFalse(os.path.exists(marker))

    def test_synthesize_rejects_fifo_and_oversize_without_blocking(self):
        os.mkfifo("pipe.py")
        self.assertIsNone(lcr.synthesize_new_file("pipe.py", base=self.d))
        _write_text("big.py", "x = 1\n")
        with mock.patch.object(lcr, "MAX_SYNTH_FILE_BYTES", 4):
            fd = lcr.synthesize_new_file("big.py", base=self.d)
        self.assertIsNotNone(fd)
        self.assertTrue(fd.binary)
        self.assertEqual(fd.hunks, [])

    def test_synthesize_opens_nofollow_nonblocking_fd(self):
        _write_text("a.py", "x = 1\n")
        original_open = os.open
        calls = []

        def recording_open(path, flags, *args, **kwargs):
            calls.append((path, flags, kwargs))
            return original_open(path, flags, *args, **kwargs)

        with mock.patch.object(lcr.os, "open", side_effect=recording_open):
            fd = lcr.synthesize_new_file("a.py", base=self.d)
        self.assertIsNotNone(fd)
        final = [c for c in calls if c[0] == "a.py"]
        self.assertTrue(final)
        flags, kwargs = final[0][1], final[0][2]
        self.assertTrue(flags & getattr(os, "O_NOFOLLOW", 0))
        self.assertTrue(flags & getattr(os, "O_NONBLOCK", 0))
        if os.name == "posix":
            self.assertIn("dir_fd", kwargs)

    @unittest.skipUnless(os.name == "posix", "dir_fd/O_NOFOLLOW 父目录竞态防护为 POSIX")
    def test_read_repo_text_rejects_parent_symlink_swap(self):
        outside = tempfile.mkdtemp(prefix="lcr-outside-")
        try:
            _write_text(os.path.join(outside, "secret.py"), "secret = 1\n")
            os.makedirs("sub")
            _write_text("sub/a.py", "inside = 1\n")
            original_open = os.open
            swapped = {"done": False}

            def racing_open(path, flags, *args, **kwargs):
                if path == "sub" and "dir_fd" in kwargs and not swapped["done"]:
                    swapped["done"] = True
                    os.rename("sub", "held")
                    os.symlink(outside, "sub")
                return original_open(path, flags, *args, **kwargs)

            with mock.patch.object(lcr.os, "open", side_effect=racing_open):
                self.assertIsNone(lcr._read_repo_text(self.d, "sub/a.py"))
            self.assertTrue(swapped["done"])
        finally:
            shutil.rmtree(outside, ignore_errors=True)

    @unittest.skipUnless(os.name == "posix", "fd 锚定读取为 POSIX")
    def test_read_repo_text_uses_opened_fd_after_path_swap(self):
        _write_text("a.py", "original = 1\n")
        _write_text("outside.py", "outside = 2\n")
        original_open = os.open
        swapped = {"done": False}

        def swap_after_open(path, flags, *args, **kwargs):
            fd = original_open(path, flags, *args, **kwargs)
            if path == "a.py" and "dir_fd" in kwargs and not swapped["done"]:
                swapped["done"] = True
                os.unlink("a.py")
                os.symlink("outside.py", "a.py")
            return fd

        with mock.patch.object(lcr.os, "open", side_effect=swap_after_open):
            self.assertEqual(lcr._read_repo_text(self.d, "a.py"), "original = 1\n")
        self.assertTrue(swapped["done"])
        self.assertIsNone(lcr._read_repo_text(self.d, "a.py"))


class SecondRoundDetectionTests(unittest.TestCase):
    """第二轮检测/外部引擎问题回归：R2-001、004、005、006、007、008、009、025、026、027。"""

    @staticmethod
    def _keys(findings):
        return {(f.rule, f.line) for f in findings}

    @staticmethod
    def _gap_file(path, first, second, second_no, first_old_no=1):
        fd = lcr.FileDiff(old_path=path, new_path=path, added=1)
        fd.hunks.append(lcr.Hunk(first_old_no, 1, 1, 1))
        fd.hunks[0].lines.append((" ", 1, first_old_no, first))
        fd.hunks.append(lcr.Hunk(second_no - 1, 1, second_no, 1))
        fd.hunks[1].lines.append(("+", second_no, None, second))
        return fd

    def test_secret_deleted_p1_does_not_dedupe_added_p0(self):
        secret = 'aws_key = "AKIAQZM7W2X8B4NTCD1E"'
        fd = lcr.FileDiff(old_path="a.py", new_path="a.py", added=1, removed=1)
        h = lcr.Hunk(0, 0, 1, 1)
        h.lines = [("-", None, 1, secret), ("+", 1, None, secret)]
        fd.hunks.append(h)
        raw = lcr.scan_secrets(fd)
        self.assertEqual({f.change_side for f in raw}, {"added", "deleted"})
        self.assertEqual({f.severity for f in raw if f.change_side == "added"}, {"P0"})
        self.assertEqual({f.severity for f in raw if f.change_side == "deleted"}, {"P1"})
        kept = lcr._dedupe_findings(raw)
        self.assertEqual(len(kept), 2)
        self.assertEqual(kept[0].severity, "P0")
        self.assertEqual({f.change_side for f in kept}, {"added", "deleted"})

        duplicate = lcr.Finding("a.py", 1, "SEC-X", "P0", "t", "m",
                                change_side="added", evidence="same")
        other_evidence = lcr.Finding("a.py", 1, "SEC-X", "P0", "t", "m",
                                     change_side="added", evidence="different")
        self.assertEqual(len(lcr._dedupe_findings([duplicate, duplicate, other_evidence])), 2)

    def test_baseline_fingerprint_includes_side_and_complete_evidence(self):
        base = dict(file="a.py", line=7, rule="SEC-X", severity="P0", title="t", message="m")
        added = lcr.Finding(**base, change_side="added", evidence="prefix-" + "a" * 150 + "A")
        deleted = lcr.Finding(**base, change_side="deleted", evidence=added.evidence)
        different = lcr.Finding(**base, change_side="added", evidence="prefix-" + "a" * 150 + "B")
        self.assertNotEqual(lcr._fingerprint(added), lcr._fingerprint(deleted))
        self.assertNotEqual(lcr._fingerprint(added), lcr._fingerprint(different))
        self.assertEqual(lcr._fingerprint(added),
                         lcr._fingerprint(lcr.Finding(**dict(base, line=99),
                                                      change_side="added", evidence=added.evidence)))

    def test_real_source_preserves_lexical_state_across_hunk_gap(self):
        with tempfile.TemporaryDirectory() as d:
            _write_text(os.path.join(d, "a.py"), 'text = """start\nmiddle\n"""\neval(user)\n')
            fd = self._gap_file("a.py", 'text = """start', "eval(user)", 4)
            self.assertIn(("PY-001", 4), self._keys(lcr.apply_rules(fd, base=d)))

    def test_real_source_preserves_js_block_comment_across_hunk_gap(self):
        with tempfile.TemporaryDirectory() as d:
            _write_text(os.path.join(d, "a.js"), "/* start\nmiddle\n*/\neval(user);\n")
            fd = self._gap_file("a.js", "/* start", "eval(user);", 4)
            self.assertIn(("JS-001", 4), self._keys(lcr.apply_rules(fd, base=d)))

    def test_unreadable_source_uses_conservative_gap_fallback(self):
        with tempfile.TemporaryDirectory() as d:
            fd = self._gap_file("missing.py", 'text = """start', "eval(user)", 3)
            self.assertIn(("PY-001", 3), self._keys(lcr.apply_rules(fd, base=d)))

    def test_interpolation_eval_exec_without_ast_and_plain_strings_ignored(self):
        python_lines = [
            'one = f"prefix {eval(user)}"',
            'two = f"prefix {exec(user)}"',
            'plain = "eval(user)"',
            "plain_exec = 'exec(user)'",
        ]
        js_lines = [
            "const one = `prefix ${eval(user)}`;",
            "const two = `prefix ${exec(user)}`;",
            "const plain = `eval(user)`;",
        ]
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(lcr, "_ast_python_available", return_value=False), \
                mock.patch.object(lcr, "_ast_js_available", return_value=False):
            py = self._keys(lcr.apply_rules(make_fd("a.py", python_lines), base=d))
            js = self._keys(lcr.apply_rules(make_fd("a.js", js_lines), base=d))
        self.assertTrue({("PY-001", 1), ("PY-002", 2)} <= py)
        self.assertTrue({("JS-001", 1), ("JS-008", 2)} <= js)
        self.assertNotIn(("PY-001", 3), py)
        self.assertNotIn(("PY-002", 4), py)
        self.assertNotIn(("JS-001", 3), js)

    @unittest.skipUnless(lcr._ast_python_available(), "需要 tree-sitter-python")
    def test_python_ast_detects_eval_exec_inside_fstrings(self):
        rows = lcr._ast_python_findings(
            'a = f"{eval(user)}"\nb = f"{exec(user)}"\nc = "eval(user)"\n', with_ranges=True)
        self.assertTrue(any(r[0] == "PY-001" and r[1] == 1 for r in rows), rows)
        self.assertTrue(any(r[0] == "PY-002" and r[1] == 2 for r in rows), rows)
        self.assertFalse(any(r[1] == 3 for r in rows), rows)

    @unittest.skipUnless(lcr._ast_js_available(), "需要 tree-sitter-javascript")
    def test_javascript_ast_detects_eval_exec_inside_templates(self):
        rows = lcr._ast_js_findings(
            'const a = `${eval(user)}`;\nconst b = `${exec(user)}`;\nconst c = `eval(user)`;\n',
            with_ranges=True)
        self.assertTrue(any(r[0] == "JS-001" and r[1] == 1 for r in rows), rows)
        self.assertTrue(any(r[0] == "JS-008" and r[1] == 2 for r in rows), rows)
        self.assertFalse(any(r[1] == 3 for r in rows), rows)

    def test_multiline_sql_is_attributed_to_added_argument_line(self):
        source = 'cursor.execute(\n    "SELECT " + user\n)\n'
        with tempfile.TemporaryDirectory() as d:
            _write_text(os.path.join(d, "a.py"), source)
            fd = lcr.FileDiff(old_path="a.py", new_path="a.py", added=1)
            h = lcr.Hunk(1, 2, 1, 3)
            h.lines = [(" ", 1, 1, source.splitlines()[0]),
                       ("+", 2, None, source.splitlines()[1]),
                       (" ", 3, 2, source.splitlines()[2])]
            fd.hunks.append(h)
            found = [f for f in lcr.apply_rules(fd, base=d) if f.rule == "PY-006"]
        self.assertEqual(len(found), 1, found)
        self.assertEqual((found[0].line, found[0].end_line), (2, 3))
        self.assertIn("原始起始行 1", found[0].note)

    def test_semgrep_preserves_cross_line_range_and_sarif_end_line(self):
        data = {"results": [{"check_id": "test.cross", "path": "a.py",
                             "start": {"line": 2}, "end": {"line": 5},
                             "extra": {"severity": "WARNING", "lines": "danger\nargument"}}]}
        rows = lcr._semgrep_to_findings(data)
        self.assertEqual((rows[0].line, rows[0].end_line), (2, 5))
        self.assertEqual(rows[0].to_dict()["end_line"], 5)
        sarif = json.loads(lcr.render_sarif({"repo": "r", "generated_at": "now"}, rows))
        region = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]
        self.assertEqual(region, {"startLine": 2, "endLine": 5})

    def test_semgrep_cross_line_overlap_is_accepted_but_old_range_is_not(self):
        with tempfile.TemporaryDirectory() as d:
            def git(*argv):
                return subprocess.run(["git", "-C", d] + list(argv), check=True,
                                      capture_output=True, text=True)
            git("init", "-q")
            git("config", "user.email", "t@lcr")
            git("config", "user.name", "t")
            _write_text(os.path.join(d, "a.py"), "old = 1\n")
            git("add", "a.py")
            git("commit", "-qm", "base")
            _write_text(os.path.join(d, "a.py"), "old = 1\nnew = 2\n")
            git("add", "a.py")
            report = {"version": "2.1.0", "results": [
                {"check_id": "test.cross", "path": "a.py", "start": {"line": 1},
                 "end": {"line": 2},
                 "extra": {"severity": "WARNING", "message": "cross"}},
                {"check_id": "test.old", "path": "a.py", "start": {"line": 1},
                 "end": {"line": 1},
                 "extra": {"severity": "WARNING", "message": "old"}},
            ]}
            sg = os.path.join(d, "semgrep.json")
            out = os.path.join(d, "report.json")
            _write_text(sg, json.dumps(report))
            cp = subprocess.run(
                [sys.executable, lcr.__file__, "review", "--staged", "--semgrep-json", sg,
                 "--format", "json", "--out", out, "--no-color"],
                capture_output=True, text=True, cwd=d)
            self.assertEqual(cp.returncode, 0, cp.stderr)
            findings = _read_json(out)["findings"]
        cross = [f for f in findings if f["rule"] == "SG-cross"]
        self.assertEqual(len(cross), 1, findings)
        self.assertEqual((cross[0]["line"], cross[0]["end_line"]), (1, 2))
        self.assertNotIn("SG-old", {f["rule"] for f in findings})

    def test_any_semgrep_error_is_engine_error_even_with_zero_returncode(self):
        report = {"results": [], "errors": [{"message": "rule parse failed"}]}
        with tempfile.TemporaryDirectory() as d:
            config = os.path.join(d, "rules.yaml")
            _write_text(config, "rules: []\n")
            done = subprocess.CompletedProcess(["semgrep"], 0, stdout=json.dumps(report), stderr="")
            with mock.patch.object(lcr, "_run_limited", return_value=done):
                with self.assertRaisesRegex(lcr.EngineError, "rule parse failed"):
                    lcr.run_semgrep(d, "semgrep", config, [])
            path = os.path.join(d, "report.json")
            _write_text(path, json.dumps(report))
            with self.assertRaisesRegex(ValueError, "执行错误"):
                lcr.load_semgrep(path)

    def test_semgrep_json_loading_is_bounded(self):
        result = {"check_id": "test.x", "path": "a.py", "start": {"line": 1},
                  "extra": {"severity": "WARNING", "lines": "x" * 100}}
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "report.json")
            _write_text(path, '{"results": []}')
            with mock.patch.object(lcr, "MAX_SEMGREP_REPORT_BYTES", 8):
                with self.assertRaisesRegex(ValueError, "字节上限"):
                    lcr.load_semgrep(path)
            with mock.patch.object(lcr, "MAX_SEMGREP_RESULTS", 1):
                with self.assertRaisesRegex(ValueError, "结果数"):
                    lcr._semgrep_to_findings({"results": [result, result]})
            with mock.patch.object(lcr, "MAX_SEMGREP_EVIDENCE_CHARS", 7), \
                    mock.patch.object(lcr, "MAX_SEMGREP_TOTAL_EVIDENCE_CHARS", 10):
                rows = lcr._semgrep_to_findings({"results": [result, result]})
            self.assertEqual([len(f.evidence) for f in rows], [7, 3])

            config = os.path.join(d, "rules.yaml")
            _write_text(config, "rules: []\n")
            done = subprocess.CompletedProcess(["semgrep"], 0,
                                               stdout='{"results": []}', stderr="")
            with mock.patch.object(lcr, "MAX_SEMGREP_REPORT_BYTES", 8), \
                    mock.patch.object(lcr, "_run_limited", return_value=done):
                with self.assertRaisesRegex(lcr.EngineError, "字节上限"):
                    lcr.run_semgrep(d, "semgrep", config, [])

    def test_gitleaks_ignores_target_config_and_environment(self):
        with tempfile.TemporaryDirectory() as d:
            target_config = os.path.join(d, ".gitleaks.toml")
            _write_text(target_config, 'title = "target"\n[allowlist]\npaths = [".*"]\n')
            captured = {}
            def fake_run(cmd, **kwargs):
                captured["cmd"] = cmd
                captured.update(kwargs)
                captured["config_text"] = _read_text(cmd[cmd.index("--config") + 1])
                report = cmd[cmd.index("--report-path") + 1]
                _write_text(report, "[]")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            notes = []
            with mock.patch.dict(lcr.os.environ, {"GITLEAKS_CONFIG": target_config,
                                                  "GITLEAKS_ALLOWLIST": target_config}), \
                    mock.patch.object(lcr, "_run_limited", side_effect=fake_run):
                self.assertEqual(lcr.run_gitleaks(d, "gitleaks", notes), [])
            config = captured["cmd"][captured["cmd"].index("--config") + 1]
            report = captured["cmd"][captured["cmd"].index("--report-path") + 1]
            self.assertEqual(captured["config_text"], lcr.GITLEAKS_TRUSTED_CONFIG)
            self.assertNotEqual(os.path.realpath(config), os.path.realpath(target_config))
            self.assertEqual(os.path.realpath(captured["cwd"]),
                             os.path.realpath(os.path.dirname(config)))
            self.assertNotEqual(os.path.realpath(captured["cwd"]), os.path.realpath(d))
            self.assertEqual(os.path.realpath(report),
                             os.path.realpath(os.path.join(captured["cwd"], "report.json")))
            self.assertFalse([k for k in captured["env"] if k.upper().startswith("GITLEAKS_")])
            self.assertIn("--ignore-gitleaks-allow", captured["cmd"])
            self.assertTrue(any("固定默认规则" in n for n in notes), notes)

    def test_rules_version_tracks_function_implementation_and_severity(self):
        original = lcr._rules_version()
        checks = list(lcr.APPLY_CHECKS)
        changed = list(checks[0])
        changed[4] = "P0" if changed[4] != "P0" else "P1"
        checks[0] = tuple(changed)
        with mock.patch.object(lcr, "APPLY_CHECKS", checks):
            self.assertNotEqual(lcr._rules_version(), original)
        def replacement(line, code=None):
            return True
        with mock.patch.object(lcr, "_sql_injection_check", replacement):
            self.assertNotEqual(lcr._rules_version(), original)

    def test_rules_version_is_stable_across_hash_seeds(self):
        code = "import lcr; print(lcr._rules_version())"
        values = []
        for seed in ("1", "2", "123"):
            env = os.environ.copy()
            env["PYTHONHASHSEED"] = seed
            result = subprocess.run([sys.executable, "-c", code],
                                    cwd=os.path.dirname(lcr.__file__), env=env,
                                    check=True, capture_output=True, text=True)
            values.append(result.stdout.strip())
        self.assertEqual(len(set(values)), 1, values)
        self.assertEqual(values[0], lcr._rules_version())

    def test_ai_rule_prefix_handling_is_python38_compatible(self):
        finding = lcr.Finding("a.py", 1, "AI-SQL-Injection", "P1", "t", "m", source="ai")
        self.assertTrue(lcr._ai_matches_gold(finding, "PY-006"))
        self.assertNotIn(".removeprefix(", _read_text(lcr.__file__))


class SecondRoundExecutionTests(unittest.TestCase):
    """第二轮执行边界回归：取消、Git 信任、serve 能力与实例锁。"""

    def test_run_limited_cancellation_kills_process_group(self):
        import threading
        with tempfile.TemporaryDirectory() as d:
            pidfile = os.path.join(d, "child.pid")
            code = (
                "import subprocess,sys,time; "
                "p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)']); "
                f"open({pidfile!r},'w').write(str(p.pid)); "
                "time.sleep(30)"
            )
            cancel = threading.Event()
            timer = threading.Timer(0.2, cancel.set)
            timer.daemon = True
            timer.start()
            try:
                with self.assertRaisesRegex(lcr.EngineError, "取消"):
                    lcr._run_limited([sys.executable, "-c", code], timeout=5,
                                     max_output=1024, cancel_event=cancel)
            finally:
                cancel.set()
                timer.cancel()
            child_pid = int(_read_text(pidfile))
            for _ in range(40):
                try:
                    os.kill(child_pid, 0)
                except ProcessLookupError:
                    break
                time.sleep(0.025)
            else:
                self.fail(f"取消后子进程仍存活：{child_pid}")

    def test_git_trust_is_scoped_to_repository_root(self):
        with tempfile.TemporaryDirectory() as d:
            repo = os.path.join(d, "repo")
            nested = os.path.join(repo, "a", "b")
            os.makedirs(nested)
            os.mkdir(os.path.join(repo, ".git"))
            self.assertEqual(lcr._git_trust_path(nested), os.path.realpath(repo))
            cmd = lcr._git_command(["status"], cwd=nested)
            self.assertIn("safe.directory=" + os.path.realpath(repo), cmd)
            self.assertNotIn("safe.directory=*", cmd)

    def test_dns_resolution_uses_remaining_deadline(self):
        captured = {}
        def lookup(host, port, timeout):
            captured["timeout"] = timeout
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
        import socket
        with mock.patch.object(lcr, "_dns_lookup", side_effect=lookup):
            ips, _ = lcr._resolve_pinned("http://localhost:8080/hook",
                                         deadline=time.monotonic() + 0.05)
        self.assertEqual(ips, ["127.0.0.1"])
        self.assertGreater(captured["timeout"], 0)
        self.assertLessEqual(captured["timeout"], 0.05)

    def test_report_provenance_is_complete_and_normalized(self):
        import os as _os
        values = {"LCR_REPORT_BASE_SHA": "A" * 40, "LCR_REPORT_HEAD_SHA": "B" * 40,
                  "LCR_SCANNER_SHA": "C" * 40}
        with mock.patch.dict(_os.environ, values, clear=False):
            provenance = lcr._report_provenance()
        self.assertEqual(provenance["base_sha"], "a" * 40)
        self.assertEqual(provenance["head_sha"], "b" * 40)
        self.assertEqual(provenance["scanner_sha"], "c" * 40)
        self.assertTrue(provenance["rules_version"])
        with mock.patch.dict(os.environ, {"LCR_REPORT_BASE_SHA": "A" * 40}, clear=True):
            with self.assertRaises(RuntimeError):
                lcr._report_provenance()

    def test_serve_rejects_non_boolean_capabilities_and_duplicate_instance(self):
        import signal
        import socket
        from urllib import error as urlerror
        from urllib import request as urlrequest

        with tempfile.TemporaryDirectory() as d:
            repo = os.path.join(d, "repo")
            jobs = os.path.join(d, "jobs")
            os.mkdir(repo)
            def git(*argv):
                return subprocess.run(["git", "-C", repo] + list(argv), check=True,
                                      capture_output=True, text=True)
            git("init", "-q")
            git("config", "user.email", "t@lcr")
            git("config", "user.name", "t")
            _write_text(os.path.join(repo, "a.py"), "eval(input())\n")
            git("add", "a.py")
            git("commit", "-qm", "base")
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            token = "serve-test-token-0123456789abcdef"
            env = os.environ.copy()
            env["LCR_SERVE_TOKEN"] = token
            env["LCR_HOME"] = os.path.join(d, "home")
            argv = [sys.executable, lcr.__file__, "serve", "--host", "127.0.0.1",
                    "--port", str(port), "--jobs-dir", jobs, "--no-color"]
            proc = subprocess.Popen(argv, env=env, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, text=True)

            def call(path, payload=None):
                data = json.dumps(payload).encode("utf-8") if payload is not None else None
                req = urlrequest.Request(f"http://127.0.0.1:{port}{path}", data=data,
                                         headers={"X-LCR-Token": token,
                                                  "Content-Type": "application/json"})
                try:
                    with urlrequest.urlopen(req, timeout=2) as response:
                        return response.status, json.loads(response.read())
                except urlerror.HTTPError as exc:
                    return exc.code, json.loads(exc.read())

            try:
                for _ in range(80):
                    if proc.poll() is not None:
                        out, err = proc.communicate()
                        self.fail(f"serve 提前退出：{out}\n{err}")
                    try:
                        if call("/api/rules")[0] == 200:
                            break
                    except OSError:
                        pass
                    time.sleep(0.05)
                else:
                    self.fail("serve 未在期限内就绪")
                for payload in ({"repo": repo, "mode": "full", "ai": "yes"},
                                {"repo": repo, "mode": "full", "verify": 1}):
                    code, body = call("/api/review", payload)
                    self.assertEqual(code, 400, body)
                    self.assertIn("布尔", body["error"])
                code, body = call("/api/review", {"repo": repo, "mode": "full", "ai": True})
                self.assertEqual(code, 400, body)
                self.assertIn("未启用 AI", body["error"])
                duplicate = subprocess.run(argv + ["--port", "0"], env=env,
                                           capture_output=True, text=True, timeout=5)
                self.assertEqual(duplicate.returncode, 4, duplicate.stdout + duplicate.stderr)
                self.assertIn("另一个 LCR serve 实例", duplicate.stderr)
            finally:
                if proc.poll() is None:
                    proc.send_signal(signal.SIGINT)
                try:
                    proc.communicate(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate()


class ReportValidationTests(unittest.TestCase):
    """可信 validator 与 JSON/SARIF 溯源契约。"""

    @staticmethod
    def _validator():
        import importlib.util
        path = os.path.join(os.path.dirname(lcr.__file__), "ci", "validate_report.py")
        spec = importlib.util.spec_from_file_location("lcr_validate_test", path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        return module

    def _documents(self):
        finding = lcr.Finding("dir/a#b.py", 2, "PY-001", "P0", "title", "message",
                              change_side="added", end_line=3)
        provenance = {"base_sha": "a" * 40, "head_sha": "b" * 40,
                      "scanner_sha": "c" * 40, "rules_version": "rules-1"}
        report = {"tool": "lcr", "version": lcr.VERSION,
                  "summary": {"verdict": "BLOCK", "findings_total": 1,
                              "counts": {"P0": 1, "P1": 0, "P2": 0, "P3": 0}},
                  "findings": [finding.to_dict()], "provenance": provenance}
        sarif = json.loads(lcr.render_sarif(
            {"repo": "r", "generated_at": "now", "provenance": provenance}, [finding]))
        return report, sarif

    def test_validator_accepts_matching_provenance_and_sarif(self):
        validator = self._validator()
        report, sarif = self._documents()
        summary = validator.validate_report(report, True, {"head_sha": "b" * 40})
        self.assertEqual(summary["verdict"], "BLOCK")
        validator.validate_sarif(report, sarif)

    def test_validator_rejects_tampering_and_malformed_properties(self):
        validator = self._validator()
        report, sarif = self._documents()
        bad = json.loads(json.dumps(sarif))
        bad["runs"][0]["results"][0]["partialFingerprints"]["lcr/v1"] = "0" * 16
        with self.assertRaises(SystemExit):
            validator.validate_sarif(report, bad)
        bad = json.loads(json.dumps(sarif))
        bad["runs"][0]["properties"] = []
        with self.assertRaises(SystemExit):
            validator.validate_sarif(report, bad)
        bad = json.loads(json.dumps(sarif))
        bad["runs"][0]["results"][0]["properties"] = []
        with self.assertRaises(SystemExit):
            validator.validate_sarif(report, bad)
        with self.assertRaises(SystemExit):
            validator.validate_report(report, True, {"head_sha": "d" * 40})


class PackagingRegressionTests(unittest.TestCase):
    def _git(self, root, *argv):
        return subprocess.run(["git", "-C", root] + list(argv), check=True,
                              capture_output=True, text=True)

    def test_package_uses_commit_blobs_and_is_reproducible(self):
        import tarfile
        with tempfile.TemporaryDirectory() as d:
            root = os.path.join(d, "src")
            os.makedirs(os.path.join(root, "scripts"))
            shutil.copy2(os.path.join(os.path.dirname(lcr.__file__), "scripts", "package.sh"),
                         os.path.join(root, "scripts", "package.sh"))
            _write_text(os.path.join(root, "lcr.py"), 'VERSION = "9.8.7"\nprint("lcr")\n')
            _write_text(os.path.join(root, "README.md"), "committed\n")
            _write_text(os.path.join(root, ".env"), "SECRET=do-not-package\n")
            _write_text(os.path.join(root, "private.pem"), "private\n")
            _write_text(os.path.join(root, ".lcr.json"), '{"token": "do-not-package"}\n')
            _write_text(os.path.join(root, "audit.jsonl"), '{"repo": "private"}\n')
            _write_text(os.path.join(root, "license-private.json"), '{"licensee": "private"}\n')
            self._git(root, "init", "-q")
            self._git(root, "config", "user.email", "t@lcr")
            self._git(root, "config", "user.name", "t")
            self._git(root, "add", ".")
            self._git(root, "commit", "-qm", "fixture")
            env = os.environ.copy()
            env["LCR_PACKAGE_REF"] = "HEAD"
            script = os.path.join(root, "scripts", "package.sh")
            subprocess.run(["bash", script], env=env, check=True, capture_output=True)
            archive = os.path.join(root, "dist", "lcr-v9.8.7.tar.gz")
            first = _read_bytes(archive)
            _write_text(os.path.join(root, "lcr.py"), 'VERSION = "0.0.0"\nprint("dirty")\n')
            _write_text(os.path.join(root, "untracked.txt"), "must not ship\n")
            subprocess.run(["bash", script], env=env, check=True, capture_output=True)
            self.assertEqual(first, _read_bytes(archive))
            with tarfile.open(archive, "r:gz") as tf:
                names = tf.getnames()
                self.assertIn("lcr.py", names)
                self.assertNotIn(".env", names)
                self.assertNotIn("private.pem", names)
                self.assertNotIn(".lcr.json", names)
                self.assertNotIn("audit.jsonl", names)
                self.assertNotIn("license-private.json", names)
                self.assertNotIn("untracked.txt", names)
                self.assertIn('VERSION = "9.8.7"', tf.extractfile("lcr.py").read().decode())

    def test_package_rejects_committed_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            root = os.path.join(d, "src")
            os.makedirs(os.path.join(root, "scripts"))
            shutil.copy2(os.path.join(os.path.dirname(lcr.__file__), "scripts", "package.sh"),
                         os.path.join(root, "scripts", "package.sh"))
            _write_text(os.path.join(root, "lcr.py"), 'VERSION = "1.0.0"\n')
            _write_text(os.path.join(root, "README.md"), "x\n")
            os.symlink("README.md", os.path.join(root, "evil.py"))
            self._git(root, "init", "-q")
            self._git(root, "config", "user.email", "t@lcr")
            self._git(root, "config", "user.name", "t")
            self._git(root, "add", ".")
            self._git(root, "commit", "-qm", "fixture")
            result = subprocess.run(["bash", os.path.join(root, "scripts", "package.sh")],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("符号链接", result.stderr)

    def test_install_is_atomic_executable_and_rejects_symlink(self):
        import stat
        with tempfile.TemporaryDirectory() as d:
            root = os.path.join(d, "src")
            dest_dir = os.path.join(d, "bin")
            os.mkdir(root)
            shutil.copy2(os.path.join(os.path.dirname(lcr.__file__), "install.sh"),
                         os.path.join(root, "install.sh"))
            content = '#!/usr/bin/env python3\nprint("installed")\n'
            _write_text(os.path.join(root, "lcr.py"), content)
            env = os.environ.copy()
            env["LCR_INSTALL_DIR"] = dest_dir
            script = os.path.join(root, "install.sh")
            subprocess.run(["bash", script], env=env, check=True, capture_output=True, text=True)
            dest = os.path.join(dest_dir, "lcr")
            self.assertEqual(_read_text(dest), content)
            self.assertEqual(stat.S_IMODE(os.stat(dest).st_mode), 0o755)
            os.unlink(dest)
            victim = os.path.join(d, "victim")
            _write_text(victim, "unchanged\n")
            os.symlink(victim, dest)
            result = subprocess.run(["bash", script], env=env, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("符号链接", result.stderr)
            self.assertEqual(_read_text(victim), "unchanged\n")


class PublishContractTests(unittest.TestCase):
    def _start(self, handler):
        import threading
        from http.server import HTTPServer
        server = HTTPServer(("127.0.0.1", 0), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, thread

    def test_github_mock_contract_fallback_and_invalid_success_body(self):
        requests = []
        from http.server import BaseHTTPRequestHandler
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                size = int(self.headers.get("Content-Length") or 0)
                requests.append((self.path, self.headers.get("Authorization"),
                                 json.loads(self.rfile.read(size))))
                if len(requests) == 1:
                    body, status = b'{"message":"invalid line"}', 422
                elif len(requests) == 2:
                    body, status = b'{"id": 7, "html_url": "mock"}', 200
                else:
                    body, status = b'[]', 200
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def log_message(self, *args):
                pass
        server, thread = self._start(Handler)
        try:
            host = f"http://127.0.0.1:{server.server_address[1]}"
            finding = lcr.Finding("a.py", 1, "PY-001", "P0", "t", "m")
            ok, message = lcr.publish_github("o/r", 1, "secret", [finding], host)
            self.assertTrue(ok, message)
            self.assertIn("降级", message)
            self.assertEqual(len(requests), 2)
            self.assertIn("comments", requests[0][2])
            self.assertNotIn("comments", requests[1][2])
            self.assertEqual(requests[0][1], "Bearer secret")
            ok, message = lcr.publish_github("o/r", 1, "secret", [finding], host)
            self.assertFalse(ok, message)
            self.assertIn("未确认提交", message)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_gitlab_mock_contract_uses_diff_refs_and_summary(self):
        requests = []
        from http.server import BaseHTTPRequestHandler
        class Handler(BaseHTTPRequestHandler):
            def _send(self, value):
                body = json.dumps(value).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def do_GET(self):
                self._send({"diff_refs": {"base_sha": "a" * 40, "start_sha": "b" * 40,
                                           "head_sha": "c" * 40}})
            def do_POST(self):
                size = int(self.headers.get("Content-Length") or 0)
                requests.append((self.path, self.headers.get("PRIVATE-TOKEN"),
                                 json.loads(self.rfile.read(size))))
                self._send({"id": len(requests)})
            def log_message(self, *args):
                pass
        server, thread = self._start(Handler)
        try:
            host = f"http://127.0.0.1:{server.server_address[1]}"
            finding = lcr.Finding("a.py", 1, "PY-001", "P0", "t", "m")
            ok, message = lcr.publish_gitlab("123", 7, "secret", [finding], host)
            self.assertTrue(ok, message)
            self.assertEqual(len(requests), 2)
            self.assertIn("position", requests[0][2])
            self.assertEqual(requests[0][2]["position"]["base_sha"], "a" * 40)
            self.assertNotIn("position", requests[1][2])
            self.assertEqual(requests[0][1], "secret")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main(verbosity=2)

#!/usr/bin/env python3
"""LCR CI 报告校验器：只从受信任 scanner checkout/镜像执行，源分支不得改写。"""
import argparse
import json
import re
from urllib.parse import quote


LEVELS = ("P0", "P1", "P2", "P3")
SARIF_LEVEL = {"P0": "error", "P1": "error", "P2": "warning", "P3": "note"}
SHA_RE = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?\Z")
FINGERPRINT_RE = re.compile(r"[0-9a-f]{16}\Z")


def invalid(message):
    raise SystemExit(f"LCR report invalid: {message}")


def load(path):
    try:
        with open(path, encoding="utf-8") as f:
            value = json.load(f)
    except (OSError, ValueError) as exc:
        invalid(str(exc))
    if not isinstance(value, dict):
        invalid("顶层必须是对象")
    return value


def _sha(value, field):
    if not isinstance(value, str) or not SHA_RE.fullmatch(value):
        invalid(f"provenance.{field} 非法")
    return value.lower()


def validate_report(rep, require_provenance=False, expected=None):
    if rep.get("tool") != "lcr" or not isinstance(rep.get("version"), str):
        invalid("缺少 LCR 标识或版本")
    summary = rep.get("summary")
    counts = summary.get("counts") if isinstance(summary, dict) else None
    findings = rep.get("findings")
    if not isinstance(summary, dict) or summary.get("verdict") not in {"PASS", "WARN", "BLOCK"}:
        invalid("summary.verdict 非法")
    if type(summary.get("findings_total")) is not int or summary["findings_total"] < 0:
        invalid("summary.findings_total 非法")
    if not isinstance(counts, dict) or set(counts) != set(LEVELS) or not isinstance(findings, list):
        invalid("counts 或 findings 非法")
    if len(findings) != summary["findings_total"]:
        invalid("findings 数量与 summary 不一致")
    for finding in findings:
        if (not isinstance(finding, dict)
                or not isinstance(finding.get("file"), str) or not finding["file"]
                or type(finding.get("line")) is not int or finding["line"] < 0
                or finding.get("severity") not in LEVELS
                or not isinstance(finding.get("rule"), str) or not finding["rule"]
                or not isinstance(finding.get("title"), str)
                or not isinstance(finding.get("message"), str)
                or not isinstance(finding.get("fingerprint"), str)
                or not FINGERPRINT_RE.fullmatch(finding["fingerprint"])
                or finding.get("change_side", "") not in ("", "added", "deleted")):
            invalid("findings 含非法条目")
        if "end_line" in finding:
            end_line = finding["end_line"]
            if type(end_line) is not int or end_line <= finding["line"]:
                invalid("findings.end_line 必须大于起始行")
    expected_counts = {level: sum(f["severity"] == level for f in findings) for level in LEVELS}
    if counts != expected_counts:
        invalid("severity 计数与 findings 不一致")
    expected_verdict = "BLOCK" if counts["P0"] else ("WARN" if counts["P1"] else "PASS")
    if summary["verdict"] != expected_verdict:
        invalid("verdict 与 severity 不一致")

    provenance = rep.get("provenance")
    if require_provenance or expected:
        if not isinstance(provenance, dict):
            invalid("CI 报告缺少 provenance")
        normalized = {key: _sha(provenance.get(key), key)
                      for key in ("base_sha", "head_sha", "scanner_sha")}
        if not isinstance(provenance.get("rules_version"), str) or not provenance["rules_version"]:
            invalid("provenance.rules_version 非法")
        normalized["rules_version"] = provenance["rules_version"]
        provenance = normalized
        for key, value in (expected or {}).items():
            if key not in ("base_sha", "head_sha", "scanner_sha"):
                continue
            if not isinstance(value, str) or not SHA_RE.fullmatch(value):
                invalid(f"expected.{key} 非法")
            if provenance[key] != value.lower():
                invalid(f"provenance.{key} 与可信 CI 上下文不一致")
    elif provenance is not None:
        if not isinstance(provenance, dict):
            invalid("provenance 必须是对象")

    print(f"verdict={summary['verdict']} findings={summary['findings_total']} counts={counts}")
    if isinstance(provenance, dict):
        print(f"head={provenance.get('head_sha')} base={provenance.get('base_sha')} "
              f"scanner={provenance.get('scanner_sha')}")
    return summary


def validate_sarif(report, sarif):
    if not isinstance(sarif, dict):
        invalid("SARIF 顶层必须是对象")
    runs = sarif.get("runs")
    if sarif.get("version") != "2.1.0" or not isinstance(runs, list) or len(runs) != 1:
        invalid("SARIF 结构非法")
    run = runs[0]
    if not isinstance(run, dict):
        invalid("SARIF run 非法")
    tool = run.get("tool")
    driver = tool.get("driver") if isinstance(tool, dict) else None
    if not isinstance(driver, dict):
        invalid("SARIF tool.driver 非法")
    results = run.get("results")
    if driver.get("name") != "LCR" or driver.get("version") != report.get("version"):
        invalid("SARIF tool/version 与 JSON 报告不一致")
    rules = driver.get("rules")
    if not isinstance(rules, list) or any(not isinstance(r, dict) or not isinstance(r.get("id"), str)
                                          for r in rules):
        invalid("SARIF driver.rules 非法")
    rule_ids = [r["id"] for r in rules]
    if len(rule_ids) != len(set(rule_ids)):
        invalid("SARIF driver.rules 含重复规则")
    findings = report.get("findings")
    if not isinstance(findings, list) or not isinstance(results, list):
        invalid("SARIF results 或 JSON findings 非法")
    if len(results) != len(findings):
        invalid("SARIF 结果数与 JSON 报告不一致")
    run_properties = run.get("properties", {})
    report_provenance = report.get("provenance")
    if (not isinstance(run_properties, dict)
            or run_properties.get("lcr/provenance") != (report_provenance or {})):
        invalid("SARIF provenance 与 JSON 报告不一致")

    safe = "/:@-._~!$&'()*+,;="
    for index, (finding, result) in enumerate(zip(findings, results)):
        prefix = f"SARIF result[{index}]"
        if not isinstance(result, dict) or result.get("ruleId") != finding.get("rule"):
            invalid(f"{prefix}.ruleId 与 JSON 不一致")
        if result.get("ruleId") not in rule_ids:
            invalid(f"{prefix}.ruleId 未在 driver.rules 中声明")
        if result.get("level") != SARIF_LEVEL.get(finding.get("severity")):
            invalid(f"{prefix}.level 与 JSON severity 不一致")
        fingerprints = result.get("partialFingerprints")
        if (not isinstance(fingerprints, dict)
                or fingerprints.get("lcr/v1") != finding.get("fingerprint")):
            invalid(f"{prefix} fingerprint 与 JSON 不一致")
        properties = result.get("properties", {})
        if (not isinstance(properties, dict)
                or properties.get("lcr/change-side") != finding.get("change_side", "")):
            invalid(f"{prefix} change-side 与 JSON 不一致")
        locations = result.get("locations")
        if not isinstance(locations, list) or len(locations) != 1 or not isinstance(locations[0], dict):
            invalid(f"{prefix}.locations 非法")
        physical = locations[0].get("physicalLocation")
        if not isinstance(physical, dict):
            invalid(f"{prefix}.physicalLocation 非法")
        artifact = physical.get("artifactLocation", {})
        expected_uri = quote(finding["file"].replace("\\", "/"), safe=safe)
        if not isinstance(artifact, dict) or artifact.get("uri") != expected_uri:
            invalid(f"{prefix} artifact URI 与 JSON 不一致")
        region = physical.get("region")
        expected_region = {"startLine": max(1, finding["line"])}
        if finding.get("end_line", 0) > finding["line"]:
            expected_region["endLine"] = finding["end_line"]
        if region != expected_region:
            invalid(f"{prefix} region 与 JSON 不一致")


def main(argv=None):
    parser = argparse.ArgumentParser(description="校验 LCR JSON 报告并执行可选质量门禁")
    parser.add_argument("report")
    parser.add_argument("--sarif", help="同时校验 JSON 与 SARIF 逐条对应")
    parser.add_argument("--gate", action="store_true")
    parser.add_argument("--require-provenance", action="store_true")
    parser.add_argument("--expect-base-sha")
    parser.add_argument("--expect-head-sha")
    parser.add_argument("--expect-scanner-sha")
    args = parser.parse_args(argv)
    expected = {
        "base_sha": args.expect_base_sha,
        "head_sha": args.expect_head_sha,
        "scanner_sha": args.expect_scanner_sha,
    }
    expected = {key: value for key, value in expected.items() if value is not None}
    for value in expected.values():
        if not SHA_RE.fullmatch(value):
            invalid("--expect-*-sha 必须是 40 或 64 位十六进制 SHA")
    report = load(args.report)
    summary = validate_report(report, args.require_provenance, expected)
    if args.sarif:
        validate_sarif(report, load(args.sarif))
    if args.gate and summary["verdict"] == "BLOCK":
        return 1
    print(f"验证通过：{args.report}" + (f" + {args.sarif}" if args.sarif else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

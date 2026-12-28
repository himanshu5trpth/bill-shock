"""Unit and CLI integration tests for Bill Shock (billbomb)."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "bill-shock" / "scripts"
EXAMPLES_DIR = REPO_ROOT / "examples" / "runaway-saas"
FIXED_DIR = EXAMPLES_DIR / "fixed"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import billbomb  # noqa: E402
from engine.blast_estimator import estimate_blast_radius, load_pricing_catalog  # noqa: E402
from engine.iac_loop_scanner import detect_trigger_cycles, parse_yaml_subset  # noqa: E402
from engine.models import CostFinding, Severity, TriggerEdge  # noqa: E402
from engine.query_loop_scanner import scan_code_file  # noqa: E402


class TestQueryLoopScanner(unittest.TestCase):
    def _scan_temp(self, filename: str, content: str) -> list[CostFinding]:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / filename
            p.write_text(content, encoding="utf-8")
            findings, warnings = scan_code_file(p, filename)
            self.assertEqual(warnings, [])
            return findings

    def test_python_n_plus_one_django_and_sqlalchemy(self) -> None:
        code = (
            "def f(session, ids):\n"
            "    for oid in ids:\n"
            "        User.objects.get(id=oid)\n"
            "        session.execute('SELECT id FROM orders WHERE owner_id = 1')\n"
        )
        rules = {f.rule_id for f in self._scan_temp("sample.py", code)}
        self.assertIn("BS-PY-001", rules)

    def test_python_llm_loop_and_missing_max_tokens(self) -> None:
        code = (
            "def run(client, paths):\n"
            "    for p in paths:\n"
            "        txt = open(p).read()\n"
            "        client.chat.completions.create(model='gpt-4o', messages=[{'role': 'user', 'content': txt}])\n"
        )
        rules = {f.rule_id for f in self._scan_temp("llm.py", code)}
        self.assertIn("BS-PY-003", rules)
        self.assertIn("BS-PY-005", rules)

    def test_python_llm_bounded_read_and_max_tokens_clean(self) -> None:
        code = (
            "def run(client, path):\n"
            "    txt = open(path).read()[:4000]\n"
            "    client.chat.completions.create(model='gpt-4o', messages=[{'role': 'user', 'content': txt}], max_tokens=256)\n"
        )
        findings = self._scan_temp("llm_ok.py", code)
        self.assertEqual(findings, [])

    def test_python_unbounded_while_true_and_guarded_retry(self) -> None:
        bad = (
            "import httpx\n"
            "def retry(url):\n"
            "    while True:\n"
            "        httpx.get(url)\n"
        )
        good = (
            "import httpx, time\n"
            "def retry(url):\n"
            "    attempts = 0\n"
            "    while True:\n"
            "        attempts += 1\n"
            "        r = httpx.get(url)\n"
            "        if r.status_code == 200:\n"
            "            return r\n"
            "        if attempts >= 3:\n"
            "            raise RuntimeError('stop')\n"
            "        time.sleep(2 ** attempts)\n"
        )
        self.assertIn("BS-PY-004", {f.rule_id for f in self._scan_temp("bad.py", bad)})
        self.assertNotIn("BS-PY-004", {f.rule_id for f in self._scan_temp("good.py", good)})

    def test_python_cloud_sdk_loop_and_cache_guard(self) -> None:
        bad = (
            "def fetch_all(s3, keys):\n"
            "    return [s3.get_object(Bucket='b', Key=k) for k in keys]\n"
        )
        good = (
            "from functools import lru_cache\n"
            "@lru_cache\n"
            "def fetch_all(s3, keys):\n"
            "    return [s3.get_object(Bucket='b', Key=k) for k in keys]\n"
        )
        self.assertIn("BS-PY-002", {f.rule_id for f in self._scan_temp("s3.py", bad)})
        self.assertNotIn("BS-PY-002", {f.rule_id for f in self._scan_temp("s3_ok.py", good)})

    def test_python_inline_ignore_comment(self) -> None:
        code = (
            "def f(session, ids):\n"
            "    for oid in ids:\n"
            "        # billbomb: ignore BS-PY-001\n"
            "        session.execute('SELECT id FROM orders WHERE owner_id = 1')\n"
        )
        self.assertEqual(self._scan_temp("ignored.py", code), [])

    def test_js_prisma_http_and_findmany(self) -> None:
        js = (
            "async function go(ids) {\n"
            "  const rows = await prisma.order.findMany();\n"
            "  await Promise.all(ids.map(async (id) => {\n"
            "    await prisma.user.findUnique({ where: { id } });\n"
            "    await fetch(`/u/${id}`);\n"
            "  }));\n"
            "  return rows;\n"
            "}\n"
        )
        rules = {f.rule_id for f in self._scan_temp("jobs.ts", js)}
        self.assertTrue({"BS-JS-001", "BS-JS-002", "BS-JS-003"}.issubset(rules))

    def test_sql_full_scan_and_partitioned_select_star(self) -> None:
        bad_sql = "SELECT * FROM analytics.events;"
        star_partitioned = "SELECT * FROM analytics.events WHERE _PARTITIONDATE = CURRENT_DATE() LIMIT 100;"
        clean_sql = "SELECT id, name FROM analytics.events WHERE _PARTITIONDATE = CURRENT_DATE() LIMIT 100;"
        self.assertIn("BS-SQL-001", {f.rule_id for f in self._scan_temp("a.sql", bad_sql)})
        self.assertIn("BS-SQL-002", {f.rule_id for f in self._scan_temp("b.sql", star_partitioned)})
        self.assertEqual(self._scan_temp("c.sql", clean_sql), [])


class TestIaCAndCycles(unittest.TestCase):
    def test_yaml_subset_parser(self) -> None:
        yml = (
            "name: Demo\n"
            "on:\n"
            "  push:\n"
            "    branches:\n"
            "      - main\n"
            "jobs:\n"
            "  build:\n"
            "    timeout-minutes: 15\n"
            "    steps:\n"
            "      - name: Test\n"
            "        run: echo ok\n"
        )
        parsed = parse_yaml_subset(yml)
        self.assertEqual(parsed["name"], "Demo")
        self.assertEqual(parsed["jobs"]["build"]["timeout-minutes"], 15)
        self.assertEqual(parsed["on"]["push"]["branches"], ["main"])

    def test_multihop_trigger_cycle_detection(self) -> None:
        edges = [
            TriggerEdge("aws_s3_bucket.a", "aws_lambda_function.f1", "triggers", "main.tf", 10),
            TriggerEdge("aws_lambda_function.f1", "aws_s3_bucket.b", "writes", "main.tf", 20),
            TriggerEdge("aws_s3_bucket.b", "aws_lambda_function.f2", "triggers", "main.tf", 30),
            TriggerEdge("aws_lambda_function.f2", "aws_s3_bucket.a", "writes", "main.tf", 40),
        ]
        cycles, findings = detect_trigger_cycles(edges)
        self.assertEqual(len(cycles), 1)
        self.assertFalse(cycles[0].is_guarded)
        self.assertEqual(findings[0].rule_id, "BS-IAC-001")

    def test_disjoint_prefix_cycle_is_guarded(self) -> None:
        edges = [
            TriggerEdge("aws_s3_bucket.a", "aws_lambda_function.f1", "triggers", "main.tf", 10, guard="read_prefix=in/"),
            TriggerEdge("aws_lambda_function.f1", "aws_s3_bucket.a", "writes", "main.tf", 20, guard="write_prefix=out/"),
        ]
        cycles, findings = detect_trigger_cycles(edges)
        self.assertEqual(len(cycles), 1)
        self.assertTrue(cycles[0].is_guarded)
        self.assertEqual(findings, [])


class TestContainerCostChecks(unittest.TestCase):
    def scan(self, filename: str, content: str):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / filename
            path.write_text(content, encoding="utf-8")
            return billbomb.run_scan([str(path)], fail_on="leak")

    def test_missing_hpa_max_with_source_line(self):
        receipt = self.scan("hpa.yaml", """apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: api
spec:
  minReplicas: 2
""")
        finding, = receipt.findings
        self.assertEqual((finding.rule_id, finding.line), ("BS-IAC-003", 2))
        self.assertIn("maxReplicas: 20", finding.fix_snippet)
        self.assertIn("Not priced", finding.formula)
        self.assertTrue(receipt.threshold_breached)

    def test_hpa_multiple_documents_and_bounded_ratio(self):
        receipt = self.scan("autoscaling.yml", """apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
spec:
  minReplicas: 3
  maxReplicas: 30
---
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
spec:
  minReplicas: 3
  maxReplicas: 31
---
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
spec:
  maxReplicas: 10
""")
        finding, = receipt.findings
        self.assertEqual((finding.line, finding.evidence),
                         (11, "spec.maxReplicas=31, minReplicas=3"))

    def test_hpa_suppression_and_unresolved_value(self):
        receipt = self.scan("autoscaling.yml", """apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
spec:
  # billbomb: ignore BS-IAC-003
  maxReplicas: 100
---
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
spec:
  maxReplicas: "{{ .Values.maxReplicas }}"
""")
        self.assertEqual(receipt.findings, [])

    def test_unrelated_yaml_and_configmap_debug_are_not_flagged(self):
        self.assertEqual(self.scan("config.yml", "maxReplicas: 100\nLOG_LEVEL: DEBUG\n").findings, [])
        self.assertEqual(self.scan("configmap.yml", """apiVersion: v1
kind: ConfigMap
data:
  LOG_LEVEL: DEBUG
""").findings, [])

    def test_pod_environment_indentless_list(self):
        receipt = self.scan("pod.yaml", """apiVersion: v1
kind: Pod
metadata:
  name: web
spec:
  containers:
  - name: app
    image: example
    env:
    - name: LOG_LEVEL
      value: DEBUG
  - name: sidecar
    env:
    - name: LOG_LEVEL
      value: INFO
""")
        finding, = receipt.findings
        self.assertEqual((finding.rule_id, finding.line), ("BS-IAC-006", 10))
        self.assertIn("container 'app'", finding.title)
        self.assertIn('"INFO"', finding.fix_snippet)

    def test_kubernetes_deployment_env_and_suppression(self):
        receipt = self.scan("deployment.yaml", """apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      containers:
        - name: web
          env:
            # billbomb: ignore BS-IAC-006
            - name: LOG_LEVEL
              value: DEBUG
        - name: worker
          env:
            - name: LOG_LEVEL
              value: debug
""")
        finding, = receipt.findings
        self.assertEqual(finding.line, 14)
        self.assertIn("worker", finding.title)

    def test_dockerfile_debug_multiple_env_forms(self):
        for setting in ('ENV LOG_LEVEL=DEBUG OTHER=1', 'ENV LOG_LEVEL "DEBUG"', 'ENV OTHER=1 LOG_LEVEL=debug'):
            with self.subTest(setting=setting):
                finding, = self.scan("Dockerfile", f"FROM python:3.12\n{setting}\n").findings
                self.assertEqual((finding.rule_id, finding.line), ("BS-IAC-006", 2))
                self.assertEqual(finding.fix_snippet, "ENV LOG_LEVEL=INFO")

    def test_dockerfile_override_and_builder_stage_are_clean(self):
        receipt = self.scan("Dockerfile.production", """FROM python:3.12 AS builder
ENV LOG_LEVEL=DEBUG
FROM python:3.12
ENV LOG_LEVEL=DEBUG
ENV LOG_LEVEL=INFO
""")
        self.assertEqual(receipt.findings, [])


class TestBlastAndExamples(unittest.TestCase):
    def test_defective_example_hits_all_major_rules(self) -> None:
        receipt = billbomb.run_scan(
            [str(EXAMPLES_DIR)],
            exclude_patterns=["fixed/*"],
            fail_on="detonation",
        )
        rules = {f.rule_id for f in receipt.findings}
        expected = {
            "BS-PY-001", "BS-PY-002", "BS-PY-003", "BS-PY-004", "BS-PY-005", "BS-PY-006",
            "BS-JS-001", "BS-JS-002", "BS-JS-003",
            "BS-SQL-001",
            "BS-IAC-001", "BS-IAC-002", "BS-IAC-003", "BS-IAC-004", "BS-IAC-005", "BS-IAC-006",
        }
        missing = expected - rules
        self.assertEqual(missing, set(), f"Missing expected rules: {sorted(missing)}")
        self.assertTrue(receipt.threshold_breached)
        self.assertGreater(receipt.blast_radius.total_monthly_usd, 0.0)
        self.assertEqual(len(receipt.sha256_digest), 64)

    def test_fixed_example_is_completely_clean(self) -> None:
        receipt = billbomb.run_scan([str(FIXED_DIR)], fail_on="leak")
        self.assertEqual(receipt.findings, [], f"Unexpected findings: {[f.to_dict() for f in receipt.findings]}")
        self.assertFalse(receipt.threshold_breached)
        self.assertEqual(receipt.blast_radius.total_monthly_usd, 0.0)

    def test_blast_radius_scales_with_traffic(self) -> None:
        catalog = load_pricing_catalog()
        f1 = CostFinding("BS-PY-001", Severity.HIGH_BURN, "n_plus_one", "N+1", "a.py", 1, "x", "y", "z")
        f2 = CostFinding("BS-PY-001", Severity.HIGH_BURN, "n_plus_one", "N+1", "a.py", 1, "x", "y", "z")
        low = estimate_blast_radius([f1], traffic_rpm=10, rows_per_request=50, catalog=catalog)
        high = estimate_blast_radius([f2], traffic_rpm=100, rows_per_request=50, catalog=catalog)
        self.assertAlmostEqual(high.total_monthly_usd / low.total_monthly_usd, 10.0, places=2)


class TestCLIOptions(unittest.TestCase):
    def _run_cli(self, args: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = billbomb.main(args)
        return rc, out.getvalue(), err.getvalue()

    def test_help_and_version_subprocess(self) -> None:
        script = str(SCRIPTS_DIR / "billbomb.py")
        h = subprocess.run([sys.executable, script, "--help"], capture_output=True, text=True, check=True)
        v = subprocess.run([sys.executable, script, "--version"], capture_output=True, text=True, check=True)
        self.assertIn("--traffic-rpm", h.stdout)
        self.assertIn("--html", h.stdout)
        self.assertIn("0.1.0", v.stdout)

    def test_formats_json_sarif_markdown_text_and_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg_path = tmp_path / "cfg.json"
            cfg_path.write_text(
                json.dumps({"traffic_rpm": 50, "rows": 100, "exclude": ["fixed/*"]}),
                encoding="utf-8",
            )
            out_json = tmp_path / "r.json"
            out_html = tmp_path / "dossier.html"
            rc, _, _ = self._run_cli([
                str(EXAMPLES_DIR), "--config", str(cfg_path),
                "--format", "json", "--output", str(out_json),
                "--html", str(out_html), "--fail-on", "detonation", "--verbose",
            ])
            self.assertEqual(rc, 1)
            payload = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(payload["blast_radius"]["traffic_rpm"], 50)
            self.assertEqual(payload["blast_radius"]["rows_per_request"], 100)
            self.assertIn("sha256_digest", payload)
            html_text = out_html.read_text(encoding="utf-8")
            self.assertIn("Invoice Autopsy Dossier", html_text)
            self.assertNotIn("http://", html_text)

            out_sarif = tmp_path / "r.sarif"
            rc_s, _, _ = self._run_cli([
                str(FIXED_DIR), "--format", "sarif", "--output", str(out_sarif), "--fail-on", "leak",
            ])
            self.assertEqual(rc_s, 0)
            sarif = json.loads(out_sarif.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["results"]), 0)

            rc_m, md, _ = self._run_cli([
                str(EXAMPLES_DIR / "api.py"), "--format", "markdown", "--suggest-fixes",
            ])
            self.assertEqual(rc_m, 0)
            self.assertIn("## Suggested Fixes", md)
            self.assertIn("BS-PY-003", md)

            rc_t, txt, _ = self._run_cli([
                str(EXAMPLES_DIR / "api.py"), "--traffic-rpm", "80", "--rows", "40", "--suggest-fixes", "--verbose",
            ])
            self.assertEqual(rc_t, 0)
            self.assertIn("ESTIMATE ASSUMPTIONS:", txt)
            self.assertIn("Patch :", txt)

    def test_dry_run_skips_writes_and_forces_zero_exit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "should_not_exist.json"
            html_file = Path(tmp) / "should_not_exist.html"
            rc, out, err = self._run_cli([
                str(EXAMPLES_DIR / "api.py"),
                "--format", "json",
                "--output", str(out_file),
                "--html", str(html_file),
                "--fail-on", "detonation",
                "--dry-run",
            ])
            self.assertEqual(rc, 0)
            self.assertFalse(out_file.exists())
            self.assertFalse(html_file.exists())
            self.assertIn("[dry-run]", err)
            self.assertTrue(json.loads(out)["dry_run"])


if __name__ == "__main__":
    unittest.main()

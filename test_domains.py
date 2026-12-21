"""Offline integration test for convert.py and the ruleset preparation step."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parent
BASES = """cdn-apple.com apple.com icloud.com itunes.com apple icloud-content.com
apple-dns.net mzstatic.com apple-cloudkit.com aaplimg.com apple-mapkit.com
digicert.com entrust.net sectigo.com me.com mac.com apple-livephotoskit.com
edgesuite.net apple.co""".split()


class DomainTests(unittest.TestCase):
    def test_conversion(self):
        patterns = ["+." + base + ".*" * n for n in (2, 3) for base in BASES]
        # Include the configured single-label iCloud fallback in all format checks.
        config = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
        self.assertIn("+.icloud.com.*", config["categories"]["myapple"]["inline_rules"])
        patterns.append("+.icloud.com.*")
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / "apple.yaml").write_text(
                "payload:\n" + "".join(f"  - '{p}'    # CDN\n" for p in patterns)
            )
            config = {
                "categories": {"apple": {
                    "local_files": [{"url": "apple.yaml", "attr": "cdn"}],
                    "inline_rules": [
                        "+.example.org", ".sub.example", "*.one.example",
                        "DOMAIN-WILDCARD,*.glob.example", "+.skip.*",
                        r"regexp:^foo[0-9]{2,3}\.net$",
                        r"DOMAIN-REGEX,^bar.*\.org$",
                    ],
                    "exclude_rules": ["+.skip.*"],
                }},
                "ruleset_outputs": {fmt: ["apple"] for fmt in ("srs", "mrs", "surge")},
                "ruleset_attr_outputs": {"mrs": {"apple": ["cdn"]}},
            }
            (work / "config.json").write_text(json.dumps(config))
            subprocess.run([sys.executable, str(ROOT / "convert.py")], cwd=work, check=True)
            lines = (work / "data/apple").read_text().splitlines()
            self.assertIn(r"regexp:^foo[0-9]{2,3}\.net$", lines)
            self.assertIn(r"regexp:^bar.*\.org$", lines)
            self.assertIn(r"regexp:^.*\.glob\.example$", lines)
            self.assertFalse(any("skip" in line for line in lines))
            native = json.loads((work / "mrs-patterns.json").read_text())
            cdn = [line.removesuffix(" @cdn") for line in lines if line.endswith(" @cdn")]
            self.assertCountEqual([native[r] for r in cdn], patterns)
            for rule in cdn:
                pattern = native[rule]
                base = pattern[2:].split(".*")[0]
                name = base + ".x" * pattern.count(".*")
                with self.subTest(pattern=pattern):
                    rx = re.compile(rule.removeprefix("regexp:"))
                    if pattern == "+.icloud.com.*":
                        for host in ("icloud.com.cn", "www.icloud.com.cn", "icloud.com.hk"):
                            self.assertRegex(host, rx)
                        self.assertNotRegex("icloud.com.hk.cn", rx)
                    for host in (name, "www." + name, "api.www." + name):
                        self.assertRegex(host, rx)
                    for host in (base, name[:-2], name + ".x", "bad" + name, name[:-1] + ".x"):
                        self.assertNotRegex(host, rx)

            # Exercise the actual embedded Python from build.yml, without publishing.
            workflow = (ROOT / ".github/workflows/build.yml").read_text()
            step = workflow.split("- name: Prepare selected SRS", 1)[1]
            script = textwrap.dedent(step.split("python <<'PY'\n", 1)[1].split("\n          PY\n", 1)[0])
            out = work / "ruleset-source"
            for fmt in ("mrs", "srs", "surge"):
                (out / fmt).mkdir(parents=True)
            def prepare():
                (work / "config.json").write_text(json.dumps(config))
                return subprocess.run(
                    [sys.executable, "-c", script], cwd=work, check=True,
                    env=dict(os.environ, GITHUB_OUTPUT=str(work / "outputs")),
                    stdout=subprocess.PIPE, text=True,
                )

            result = prepare()
            self.assertCountEqual((out / "mrs/apple-cdn.txt").read_text().splitlines(), patterns)
            self.assertCountEqual((out / "mrs/apple.txt").read_text().splitlines(),
                                  patterns + ["+.example.org", "*.one.example", ".sub.example"])
            srs = json.loads((out / "srs/apple.json").read_text())
            self.assertCountEqual(srs["rules"][0]["domain_regex"],
                                  [r.split()[0][7:] for r in lines if r.startswith("regexp:")])
            self.assertIn("Warning: Surge skipped", result.stdout)
            surge = out / "surge/apple.list"
            expected = ["DOMAIN-SUFFIX,example.org", "DOMAIN-WILDCARD,*.one.example",
                        "DOMAIN-WILDCARD,*.sub.example"]
            for p in patterns:
                expected.extend(["DOMAIN-WILDCARD," + p[2:], "DOMAIN-WILDCARD,*." + p[2:]])
            self.assertCountEqual(surge.read_text().splitlines(), expected)
            config["surge_options"] = {"convert_domain_wildcards": True}
            prepare()
            self.assertCountEqual(surge.read_text().splitlines(), expected)
            config["surge_options"]["convert_domain_wildcards"] = False
            prepare()
            self.assertEqual(surge.read_text().strip(), "DOMAIN-SUFFIX,example.org")

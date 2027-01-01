"""Convert every Sigma rule in rules/ into Splunk SPL and Microsoft Sentinel KQL.

For each rule it writes:
  queries/splunk/<rule>.spl
  queries/kql/<rule>.kql

Proxy rules are mapped to Sentinel's CommonSecurityLog table and field names
(see pipelines/sentinel_proxy.yml). The AI gateway rules use a custom table
called LLMGateway_CL, which is where a Sentinel data connector for an AI
gateway would usually send its logs.

Run:  python convert.py
Exit code is 0 if every rule converted, 1 if any failed (useful for CI).
"""
import sys
from pathlib import Path

from sigma.backends.kusto import KustoBackend
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.processing.pipeline import ProcessingPipeline

ROOT = Path(__file__).parent
OUT = ROOT / "queries"

# Which Sentinel table each kind of log lives in.
KQL_TABLES = {"proxy": "CommonSecurityLog"}
DEFAULT_KQL_TABLE = "LLMGateway_CL"


def main() -> int:
    sentinel_pipeline = ProcessingPipeline.from_yaml(
        (ROOT / "pipelines" / "sentinel_proxy.yml").read_text()
    )
    splunk = SplunkBackend()
    failures = 0

    for rule_file in sorted((ROOT / "rules").glob("*.yml")):
        name = rule_file.stem
        try:
            collection = SigmaCollection.from_yaml(rule_file.read_text())
            rule = collection.rules[0]

            spl = splunk.convert(collection)[0]

            kusto = KustoBackend(processing_pipeline=sentinel_pipeline)
            table = KQL_TABLES.get(rule.logsource.category, DEFAULT_KQL_TABLE)
            kql = f"{table}\n| where {kusto.convert(collection)[0]}"
        except Exception as error:  # report every failure, then carry on
            print(f"FAIL {name}: {error}")
            failures += 1
            continue

        for folder, ext, query in (("splunk", "spl", spl), ("kql", "kql", kql)):
            path = OUT / folder / f"{name}.{ext}"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"// {rule.title}\n{query}\n" if ext == "kql" else f"``` {rule.title} ```\n{query}\n")
        print(f"OK   {name}")

    print(f"\n{failures} failed" if failures else "\nAll rules converted. See the queries/ folder.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

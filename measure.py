"""Shows the escalation paths before and after the fix.

Run: python measure.py
"""
from pathlib import Path

from analyze import analyze
from fix import clean

HERE = Path(__file__).parent


def count_risky(policies_file):
    return sum(1 for _, is_admin, paths in analyze(policies_file)
               if not is_admin and paths)


def main():
    if not (HERE / "account" / "policies_fixed.json").exists():
        clean()
    before = count_risky("policies.json")
    after = count_risky("policies_fixed.json")
    lines = ["# Results", "",
             "| Policies | Users who can reach admin |",
             "|---|---|",
             f"| Original | {before} |",
             f"| After the fix | {after} |"]
    table = "\n".join(lines) + "\n"
    (HERE / "results.md").write_text(table, encoding="utf-8")
    print(table)


if __name__ == "__main__":
    main()

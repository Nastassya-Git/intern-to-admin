"""Makes a safer copy of the policies by removing the permissions that allow escalation.

It reads account/policies.json and writes account/policies_fixed.json.
Only the dangerous permissions are taken out; everything else is kept.

Run: python fix.py
"""
import copy
import json
from pathlib import Path

HERE = Path(__file__).parent
ACCOUNT = HERE / "account"

# The permissions that let a normal user become admin. These are removed.
# In a real account you would scope them tightly instead of allowing them on "*".
DANGEROUS = {
    "iam:AttachUserPolicy",
    "iam:AddUserToGroup",
    "iam:CreatePolicyVersion",
    "iam:CreateAccessKey",
    "iam:PassRole",
}


def clean():
    policies = json.loads((ACCOUNT / "policies.json").read_text(encoding="utf-8"))
    fixed = copy.deepcopy(policies)
    removed = []
    for name, policy in fixed.items():
        if name == "AdministratorAccess":
            continue  # the real admin is meant to keep full rights
        for statement in policy.get("Statement", []):
            kept = [a for a in statement.get("Action", []) if a not in DANGEROUS]
            for action in statement.get("Action", []):
                if action in DANGEROUS:
                    removed.append(f"{name}: {action}")
            statement["Action"] = kept
        # drop any statement that now allows nothing
        policy["Statement"] = [s for s in policy["Statement"] if s.get("Action")]

    out = ACCOUNT / "policies_fixed.json"
    out.write_text(json.dumps(fixed, indent=2), encoding="utf-8")
    print(f"Removed {len(removed)} dangerous permission(s):")
    for item in removed:
        print(f"  {item}")
    print(f"\nSaved {out.name}")


if __name__ == "__main__":
    clean()

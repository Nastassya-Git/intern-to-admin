"""Reads AWS IAM policies and finds users who can escalate to full admin.

It does NOT connect to AWS. It reads the sample files in account/.

Each "technique" below is a real, published way to turn a small permission into
admin rights. If a user has all the permissions a technique needs, the tool
reports the path from that user to admin.

Usage: python analyze.py
"""
import json
from pathlib import Path

HERE = Path(__file__).parent
ACCOUNT = HERE / "account"

# Known privilege-escalation techniques. Each needs ALL of its permissions.
# Based on Rhino Security Labs' well-known AWS IAM privesc research.
TECHNIQUES = [
    {
        "name": "Attach admin policy to yourself",
        "needs": ["iam:AttachUserPolicy"],
        "path": "Attach the AdministratorAccess policy straight onto your own user.",
    },
    {
        "name": "Add yourself to an admin group",
        "needs": ["iam:AddUserToGroup"],
        "path": "Add your user to a group that already has admin rights.",
    },
    {
        "name": "Create a new version of a policy",
        "needs": ["iam:CreatePolicyVersion"],
        "path": "Rewrite a policy you are attached to, giving it admin rights.",
    },
    {
        "name": "Run code as a powerful role",
        "needs": ["lambda:CreateFunction", "iam:PassRole"],
        "path": "Create a Lambda function running as an admin role, then run your code through it.",
    },
    {
        "name": "Make access keys for another user",
        "needs": ["iam:CreateAccessKey"],
        "path": "Create access keys for an admin user and log in as them.",
    },
]


def load(name):
    return json.loads((ACCOUNT / name).read_text(encoding="utf-8"))


def allowed_actions(user, policies):
    """Return {action: policy that grants it} for everything a user is allowed."""
    actions = {}
    for policy_name in user["AttachedPolicies"]:
        for statement in policies.get(policy_name, {}).get("Statement", []):
            if statement.get("Effect") == "Allow":
                for action in statement.get("Action", []):
                    actions.setdefault(action, policy_name)
    return actions


def has_admin(actions):
    return "*" in actions


def find_paths(user, policies):
    """Return the escalation techniques this user could use."""
    actions = allowed_actions(user, policies)
    if has_admin(actions):
        return []  # already admin, nothing to escalate
    found = []
    for technique in TECHNIQUES:
        if all(need in actions for need in technique["needs"]):
            # note which policy grants each dangerous permission, so the fix is clear
            sources = sorted({actions[need] for need in technique["needs"]})
            found.append({**technique, "from_policies": sources})
    return found


def analyze(policies_file="policies.json"):
    users = load("users.json")["Users"]
    policies = load(policies_file)
    results = []
    for user in users:
        results.append((user["UserName"], has_admin(allowed_actions(user, policies)),
                        find_paths(user, policies)))
    return results


if __name__ == "__main__":
    import sys
    policies_file = sys.argv[1] if len(sys.argv) > 1 else "policies.json"
    print(f"\nChecking who can become admin (using {policies_file}):\n")
    risky = 0
    for name, is_admin, paths in analyze(policies_file):
        if is_admin:
            print(f"  {name:12} already admin")
        elif paths:
            risky += 1
            print(f"  {name:12} CAN ESCALATE TO ADMIN")
            for technique in paths:
                print(f"               via: {technique['name']}")
                print(f"                    {technique['path']}")
                print(f"                    danger comes from policy: {', '.join(technique['from_policies'])}")
        else:
            print(f"  {name:12} safe")
    print(f"\n{risky} non-admin user(s) can reach admin\n")

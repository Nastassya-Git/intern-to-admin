# Intern to Admin

![tests](https://github.com/Nastassya-Git/intern-to-admin/actions/workflows/tests.yml/badge.svg)

> All accounts and policies are sample files in the AWS format. Nothing connects to a real cloud.

A company gives an intern one small, helpful-looking permission. This project shows that the single permission is enough for the intern to make themselves a full administrator. A tool finds the path automatically, then a fix closes it.

## Results

| Policies | Users who can reach admin |
|---|---|
| Original | **2** |
| After the fix | **0** |

![The fix removes every path](images/fix-removes-paths.png)

## The idea

In AWS, an **IAM policy** says who can do what. Some permissions look harmless but let a user quietly grant themselves more power. This is **privilege escalation**.

Two users here look low-level but can reach admin:

| User | The one permission that does it | The path |
|---|---|---|
| intern | `iam:AttachUserPolicy` | Attach the admin policy straight onto themselves |
| developer | `lambda:CreateFunction` + `iam:PassRole` | Run code as an admin role |

The `viewer` has only read permissions, so they are genuinely safe. That contrast is the point: it is not about how junior the user is, but about which permissions they hold.

## The tool

`analyze.py` holds a list of known escalation techniques, based on published AWS research. For each user it gathers every permission they have, checks whether they hold all the permissions any technique needs, and if so, names the path **and the exact policy at fault**.

## The fix

`fix.py` removes the dangerous permissions and keeps the rest. In a real account you would **scope** them instead of deleting them: for example, let the developer pass only the specific roles they need, never the admin role.

## Run it

```
pip install -r requirements.txt
python analyze.py
python fix.py
python analyze.py policies_fixed.json
python measure.py
python -m pytest
```

## What I learned

- A junior account still matters, because the danger comes from the permissions it holds, not the job title. One over-broad permission can be enough to reach full admin.
- Removing a permission is not always the right fix, because the user may need it for their job. The better fix is to scope it, giving access only to what is actually needed.

Full details are in [REPORT.md](REPORT.md).

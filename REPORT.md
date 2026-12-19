# Cloud Security Report: Intern to Admin

**Date:** 19 December 2026
**Tested by:** Nastassya-Git

## 1. Summary
Two low-privilege users in a sample AWS account could make themselves full administrators, each through a single over-broad permission. A tool found both paths automatically. After removing the dangerous permissions, no non-admin user could reach admin.

## 2. Scope
Sample IAM users and policies in the AWS format, analysed on my own computer. No real AWS account was used, and nothing was deployed.

## 3. Finding
| | |
|---|---|
| **Name** | IAM privilege escalation to administrator |
| **Severity** | High: a normal user can gain full control of the account |
| **Affected** | intern (via SelfServiceHelper), developer (via DeveloperAccess) |

## 4. Method
1. Read the account's users and policies.
2. For each user, gather every allowed action.
3. Compare against a list of known escalation techniques from published AWS research.
4. Report any user who holds all the permissions a technique needs, and the policy at fault.
5. Remove the dangerous permissions and repeat.

## 5. Results

| User | Can reach admin (before) | The permission at fault | After the fix |
|---|---|---|---|
| intern | Yes | iam:AttachUserPolicy | Safe |
| developer | Yes | iam:PassRole (+ Lambda) | Safe |
| viewer | No | - | Safe |
| admin | Already admin | - | Already admin |

### What I noticed
- **It is about permissions, not job title.** The intern and the viewer are both junior, but only the intern held a dangerous permission.
- **One permission was enough.** The intern needed only iam:AttachUserPolicy to attach the admin policy to themselves.
- **The tool must name the source.** Pointing to the exact policy is what makes the finding fixable.

## 6. Impact
In a real company, an attacker who steals any low-level account, or a disgruntled employee, could become a full administrator and control the whole cloud. They could read all data, delete backups, or shut services down.

## 7. Fix
Remove or tightly scope the dangerous permissions. This project removes them to prove the paths close. In a real account, the better fix is to scope them: allow iam:PassRole only for the specific non-admin roles a user needs, so their work continues but the admin path is closed.

## 8. Limitations
- The tool checks a fixed list of techniques, so it would miss a technique not on the list.
- It does not yet follow permissions granted through groups or role chains.
- The account is small and simple compared with a real one, which can have hundreds of users, groups and roles with far more complex links between them.

## 9. Next step
Instead of deleting iam:PassRole, I would scope it: allow the developer to pass only the specific non-admin roles they need for their work, not any role. Their Lambda work keeps running, but they can no longer pass the admin role, so the path to admin is closed.

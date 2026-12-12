# Manual Graph fallback for the July 2026 preview

Use this path only when native Sentinel Repository synchronization fails in the
Microsoft Security provider after the documented prerequisites and permissions
have been verified. It is a tenant-scoped Microsoft Graph workaround, not a
replacement for Sentinel Repositories.

Since the November 13, 2026 source change, `Apply` targets the generally
available Microsoft Graph v1.0 endpoint and read-only `Inspect` uses beta, the
only version that publishes `lastRunDetails` and `schedule.nextRunDateTime`.
The v1.0 write path was checked offline only, against Microsoft's v1.0
reference and by the repository's offline suite; it has not been run against a
tenant. The July 2026 validation runs used beta for both modes.

## Security model

Create a dedicated single-tenant Entra application for this workflow. Grant it
only the Microsoft Graph **application** permission:

| Permission | App role ID |
|---|---|
| `CustomDetection.ReadWrite.All` | `e0fd9c8d-a12e-4cc9-9827-20c8c3cd6fb8` |

Grant tenant admin consent. Do not give this identity an Azure subscription or
resource-group role. The Graph permission is tenant-wide, so compensate with a
dedicated identity, GitHub environment controls, branch protection, CODEOWNERS,
and manual execution.

The permission can configure tenant-wide custom detections that include
automated response actions, not just edit query text. Zero Azure RBAC and this
repository's zero-action checks do not narrow the app's Graph authorization.
Protect the federation, source workflow and environment as privileged assets.
The historical validation used zero response actions; that observation is not
a permission boundary. See the [Graph automated-action model](https://learn.microsoft.com/en-us/graph/api/resources/security-automatedactionset?view=graph-rest-1.0).

Create one federated identity credential on the application:

| Field | Value |
|---|---|
| Issuer | `https://token.actions.githubusercontent.com` |
| Audience | `api://AzureADTokenExchange` |
| Subject | `repo:OWNER/REPOSITORY:environment:custom-detection-fallback` |

No client secret is required or expected.

## GitHub environment

Create the environment `custom-detection-fallback` and restrict its deployment
branch policy to `main`. If the repository plan supports required reviewers,
add one. Private repositories on plans without environment reviewers should
retain the `main` guard, exact confirmation input, and branch protection in the
checked-in workflow.

Add these environment variables; neither value is a credential:

| Variable | Value |
|---|---|
| `CUSTOM_DETECTION_CLIENT_ID` | Application (client) ID of the dedicated app |
| `AZURE_TENANT_ID` | Tenant ID containing Defender XDR |

These values, the application, and the federated credential must belong to
your own environment. The public repository supplies no reusable tenant access,
and the workflow cannot authenticate until you create and authorize this
dedicated identity. `Apply` mutates tenant-scoped custom-detection objects;
`Inspect` is limited to exact-ID reads and refuses to attribute an unmarked
same-ID object to this lab, and local `Plan` obtains no token.

## Run order

The manual Graph fallback is the only active custom-detection writer checked
into `.github/workflows`. It retains the
`nls-gigawiper-custom-detection-writer` concurrency group and
`cancel-in-progress: false` so a separately reviewed, freshly generated native
workflow can use the same lock during a deliberate ownership transition.

The original tenant-specific native workflow and helper are retained under
`evidence/generated/sentinel-repository/` as non-reusable validation artifacts.
Do not move them back into `.github/workflows`. A new Sentinel Repository
connection in your environment must generate fresh files, which must be
reviewed and hardened before use.

1. Confirm that no native Sentinel Repository writer is active or queued and
   that the Graph path is the intended owner for the six stable IDs.
2. Run **Deploy custom detections - preview fallback** from `main`.
3. Change the default operation from `Inspect` to `Apply`, select `Canary` and type `DEPLOY_PREVIEW_FALLBACK`.
4. Confirm `nls-gw-000-canary` is read back as `disabled` with zero response
   actions. The first `Apply` after the November 13, 2026 move to v1.0 is the
   first time this writer's requests reach that endpoint, so do not skip the
   canary.
5. Start a fresh approved dispatch on current `main` with `Apply` and `All`. Re-running an old job cannot apply changes.
6. Retain the step-summary table as evidence.
7. Disable this fallback before authorizing a fresh native workflow, and keep it
   disabled after native Repository synchronization succeeds.

The script checks every selected ID before writing and checks again during
the update. An incomplete action model blocks writes even if the owner marker
matches. Read the per-rule summary after any failure. A failed verification
can follow a successful write, and the set of changes is not atomic.

The script performs exact-ID GET/POST/PATCH operations only. It never deletes
or prunes rules. Before any write, every compiled desired rule must carry the
exact root description `nlzt-owner:gigawiper-detection-as-code:v1` and have zero
current or deprecated response actions. An existing exact ID is updated only
when it already carries that same marker and is alert-only; otherwise the
operation stops as a collision. It also refuses to adopt a name/title conflict
when the expected stable ID is absent. This deliberately means an older
unmarked deployment is not auto-adopted: reconcile or retire it through a
separately reviewed exact-ID procedure before applying the current fallback.

## Retire the fallback

After the six stable IDs have been deleted or deliberately transferred to a
working native owner, delete the dedicated
`nls-gigawiper-custom-detection-fallback` app registration. Then remove the
`CUSTOM_DETECTION_CLIENT_ID` and `AZURE_TENANT_ID` variables from the
`custom-detection-fallback` GitHub environment and remove that environment if
it has no other purpose. Do not delete the identity before any separately
authorized exact-ID rule cleanup that depends on it.

## References

- [Create detectionRule (v1.0, used by `Apply`)](https://learn.microsoft.com/en-us/graph/api/security-rulesroot-post-detectionrules?view=graph-rest-1.0)
- [Update detectionRule (v1.0, used by `Apply`)](https://learn.microsoft.com/en-us/graph/api/security-detectionrule-update?view=graph-rest-1.0)
- [Get detectionRule (v1.0, used by `Apply`)](https://learn.microsoft.com/en-us/graph/api/security-detectionrule-get?view=graph-rest-1.0)
- [Get detectionRule (beta, used by `Inspect`)](https://learn.microsoft.com/en-us/graph/api/security-detectionrule-get?view=graph-rest-beta)
- [What's new in Microsoft Graph](https://learn.microsoft.com/en-us/graph/whats-new-overview)
- [CustomDetection.ReadWrite.All](https://learn.microsoft.com/en-us/graph/permissions-reference#customdetectionreadwriteall)
- [GitHub OIDC with Azure](https://learn.microsoft.com/en-us/azure/developer/github/connect-from-azure-openid-connect)

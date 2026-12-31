# Sylin Windows signing

**Staged.** There is no approved Sylin certificate subject or renewal date on record.
Do not infer a publisher from the organization name. Do not turn enforcement on
until all four proofs pass. No private key, ID document or billing data belongs here.

## Who can sign

The release operator controls the Azure subscription, validation and release
branches. Builds run without Azure access. The [reusable workflow](../.github/workflows/sign-windows.yml)
accepts a single immutable artifact ID from the caller's run. It checks the
operator (also on retries), event, current branch head, caller path and reviewed
workflow SHA-256. The signer checks out only pinned automation and never runs
code from the artifact. [Authorize.ps1](Authorize.ps1) owns the complete file list.
A new workflow revision requires review and a new digest. Restrict release branch
and tag writes to trusted maintainers. Review build scripts, lockfiles and workflow
dependencies as signing inputs. Anyone able to change the trusted source can
change what the build produces.

| Project | Production | Proof branch | Files |
| --- | --- | --- | --- |
| Suzu | dispatch on version tag at green main HEAD | main | suzu-windows-x86_64.exe, install.ps1 |
| S2 | push to main with new binaries | main | s2-windows-x86_64.exe |
| Koi | push to main with new binaries | main | koi.exe, koi-k8s.exe |
| Ghostlight | candidate dispatch from dev after CI | dev | ghostlight.exe, ghostlight-service.exe, ghostlight-desktop.exe |

Only the signing job targets `windows-signing`. The Azure managed identity has
one role at one profile. Its federated credentials require the exact environment
subject, numeric repository and owner IDs and pinned `job_workflow_ref`. This uses
[flexible credentials (preview)](https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-flexible-federated-identity-credentials).
If unsupported, stop. An environment subject alone would let other workflows
request signing tokens. Keep the existing npm and crates.io subjects unchanged.

The service signs SHA-256 with Microsoft's RFC 3161 timestamp. Windows checks
trust. The verifier compares the exact subject and durable profile EKU, matches
the embedded signer and verifies the timestamp imprint and algorithm. Leaf
rotation requires no configuration change. A valid signature identifies the
publisher and protects integrity. SmartScreen reputation, Smart App Control
policy and Defender detections remain independent decisions.

## Operator setup

1. Inspect existing resources, account type and permissions first. Use the
   [individual setup](https://learn.microsoft.com/en-us/azure/artifact-signing/quickstart)
   with matching legal identity and sold-to address on a paid Individual billing
   account. Register Microsoft.CodeSigning and Microsoft.ManagedIdentity if needed.
   Use one East US group `rg-sylin-signing`. Only after purchase approval deploy
   [account.bicep](account.bicep). Basic lists at USD 9.99 per month including
   5,000 signatures, then USD 0.005 each. [Billing](https://azure.microsoft.com/en-us/pricing/details/artifact-signing/)
   begins on account creation for the full period, even during validation.
2. Give the human validator the Artifact Signing Identity Verifier role at the
   account. In the portal choose Individual, Public and complete ID verification.
   After approval deploy [profile.bicep](profile.bicep) with the validation ID
   supplied privately. Check Public Trust, street and postal code off, and East US
   endpoint `https://eus.codesigning.azure.net`. Export only the public certificate
   from the profile. Record its exact Windows Subject, profile EKU, validation
   expiry and a monitored renewal contact in the private operator record.
3. Before access, inspect the identity for other roles or credentials. Resolve the
   built-in Artifact Signing Certificate Profile Signer role GUID in the actual
   subscription. Deploy [access.bicep](access.bicep) with that `signerRoleId`,
   `workflowCommit` equal to the reviewed 40-character reusable workflow pin and
   `enable` listing just ready projects. Use incremental deployments. For example,
   review `az deployment group what-if -g rg-sylin-signing -f access.bicep -p @params.json`
   before `az deployment group create` with the same arguments. Keep parameters
   outside Git. Confirm profile scope and no broader grants.
4. Set environment deployment policies to the proof branch in the table, plus
   tags `v*` for Suzu. Use environment variables `SIGNING_ACTOR_ID` (numeric
   GitHub operator ID), `SIGNING_TENANT_ID`, `SIGNING_CLIENT_ID` (managed identity),
   `SIGNING_SUBSCRIPTION_ID`, `SIGNING_SUBJECT`, `SIGNING_EKU` and
   `SIGNING_WORKFLOW_SHA256` (exact Git blob contents of the caller's release.yml,
   not the blob ID or a CRLF checkout). No secrets or routine reviewers required.
   Read the [profile-specific EKU](https://learn.microsoft.com/en-us/azure/artifact-signing/concept-certificate-management)
   from the certificate. It starts with `1.3.6.1.4.1.311.97.`. Publish the verified
   subject and EKU independently before the first production signature.

## Cutover

Keep the pinned workflow and its script commit reachable. Coordinate any
squash merge by repinning callers and federation to retained commits.
Run `./signing/Test.ps1` with Microsoft PowerShell 7.4+ on Windows. Tests use
the installed Microsoft binary as a fixture and do not sign software.

For each reviewed branch head, temporarily set `SIGNING_PROOF_SHA` to the full
commit and dispatch `release.yml` there with `signing_proof=true`. Remove the
proof variable immediately afterwards. Never promote the rehearsal. Confirm
OIDC, successful verification summaries, archive contents and final digests.
Verify each download independently on Windows using the recorded subject and
EKU. Check provenance separately where provided.

```powershell
$publisher = @{Subject=$subject; ProfileEku=$eku; Checksums='./SHA256SUMS.txt'}
./signing/Verify.ps1 -Path ./suzu-windows-x86_64.exe @publisher
./signing/Verify.ps1 -Path ./suzu-windows-x86_64.zip @publisher
signtool verify /pa /all /tw /v ./suzu-windows-x86_64.exe
```

Use `CHECKSUMS.txt` for Koi and `SHA256SUMS` for Ghostlight. Verify each raw
executable and ZIP or MCPB. Compare SHA-256 values with the trusted job summary.
A checksum file downloaded beside an asset cannot establish identity by itself.

Make enforcement a reviewed source change. Replace `enforce: false` with
`enforce: ${{ github.event_name == 'push' }}` for S2 and Koi,
`enforce: ${{ github.ref_type == 'tag' }}` for Suzu and `enforce: true` for
Ghostlight. Update the reviewed digest for the new workflow. Missing credentials,
invalid signatures and unavailable signing must then stop packaging. Never
repair a published release in place. Developer, PR, scheduled Suzu and Koi dev
rehearsal builds need no signing access.

## Maintenance and recovery

- Track the portal's actual validation expiry. Set calendar reminders 60, 30
  and 14 days ahead. Begin [renewal](https://learn.microsoft.com/en-us/azure/artifact-signing/how-to-renew-identity-validation)
  at the first reminder. Confirm the same profile and EKU after renewal.
- For OIDC errors check the environment policy, operator, workflow pin, numeric
  IDs, subject prefix and federation propagation. For signing errors check role
  scope, endpoint, validation and quota. For trust failures check Windows root
  updates, revocation access, the subject and timestamp. Never disable verification.
- To add a project, review its source boundary, extend the closed list, plan and
  negative tests, pin a reviewed signer, check its live GitHub OIDC subject and
  numeric IDs, configure a restricted environment and repeat the proof.
- To suspend one project delete its federated credential and stop active runs.
  Removing a name from an incremental deployment does not delete a credential.
  For an incident remove the signer role, disable signing workflows, cancel
  runs, review signing history and preserve logs. Allow for outstanding tokens
  and authorization caches. Request revocation of affected certificates through
  Artifact Signing and notify affected users. Rebuild from reviewed source under
  a new version only after recovery.
- Recreate lost resources from the templates after checking existing resources
  and reauthorizing any spend. A recreated profile changes its EKU. Recheck the
  public certificate, update the record and repeat all proofs before resuming.
- To retire, stop releases, withdraw credentials and grants, export evidence and
  remove the dedicated identity, profile and signing account. Check billing has
  stopped. Validation is subscription-wide. Delete it only after checking for
  other profiles. Retain historical public verification data.

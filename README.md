# pulumi-selfhost

The Pulumi stack a tesser self-host customer deploys into their own AWS account. This repo is the only copy of the self-host setup; `tesser cloud check` dry-runs its IAM at connect.

One region: a VPC with a private box subnet in each of `azIds` (default 3 zones in us-west-2 and us-east-1, the first is home), one NAT and an S3 endpoint; the box security group (self only: TCP 14650-14655, TCP 22000-23999, UDP 51820); box and fleet host roles; the snapshots bucket; `tesser-member-access` for Session Manager ssh. Optional: `parameterStore`, and CI/cloud-agent roles via `oidcAccess`.

Every stack runs tesser's actuator: one Fargate ARM64 task that dials out to tesser and makes its AWS calls as `tesser-actuator`, which can't touch its audit log `/tesser/actuator`. The image is pinned by digest in `index.ts`; its source is [tesser-sh/actuator](https://github.com/tesser-sh/actuator), and `gh attestation verify oci://public.ecr.aws/tesser/actuator@<digest> -R tesser-sh/actuator` checks the image was built from it.

```sh
pulumi config set tesser:orgId <org id> && pulumi config set aws:region <region> && pulumi up
# then run the `connect` output (tesser cloud connect ...)
```

When AWS runs out of fleet hosts in one zone, the fleet launches in the next, and boxes follow it. `azIds` is append-only: a zone's subnet CIDR comes from its place in the list. The box subnets share one NAT in the home zone, since a zone runs out of capacity far more often than it goes down, and a NAT per zone costs ~$33/month each.

Members can ssh with the company's own IdP instead of IAM Identity Center: make an OIDC public client (Okta native app, Entra public client) with the authorization code + PKCE, refresh token and device code grants, the Login redirect URI `http://127.0.0.1:7679/__tesser/oidc/callback` (tesser listens there only while a sign-in waits), and assignment required; then `pulumi config set --path memberOidc.issuerUrl https://<you>.okta.com` and `memberOidc.clientId <client id>` (`memberOidc.providerArn` if the account already has an IAM OIDC provider for that issuer). That makes `tesser-members`: Session Manager ssh, trusting tokens whose `aud` is that client. Members get it for 15 minutes at a time and re-sign-in only when the IdP ends their refresh token; IAM won't set a role's max session below an hour, so revoking someone in the IdP cuts them off within that hour, or at once with the role's "revoke active sessions".

An org that is already connected adds only the actuator part of `index.ts`, then runs `tesser cloud connect --actuator tesser-actuator`. Every other setting stays. Leave out `--account`: it swaps in the default role name, which connect refuses while the fleet holds boxes.

## Testing ground

Deploys to `rohan-admin-devacc` (016370843728, us-west-2) as the selfhost staging org `org_b4e0cd03ff75`. PRs get a `pulumi preview --diff` comment, main runs `pulumi up`. State and KMS are in that account (`bootstrap/bootstrap.sh`), no Pulumi Cloud.

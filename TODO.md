# TODO

- [ ] Review and commit the GCP and AWS discovery rewrite. Leave out the `.venv` symlink. PR #13 conflicts with master.
- [ ] GKE control plane: a public endpoint limited to a few addresses fails, while the same setup on EKS passes. Pick
      one rule for both.
- [ ] Judge open ingress by port and purpose: an intended public web gateway is reported like an open SSH port.
- [ ] Scan every AWS region. Only the configured one is read today.
- [ ] Collect what policies still report as unverified: network firewalls, transit gateway attachment, DNS resolver.
- [ ] `INSPECTION_VPC_ENFORCEMENT` only looks for "inspection" in a VPC ID, which real IDs never contain.
- [ ] Flag trust from other clouds on the GCP side too: identity pools without an attribute condition.
- [ ] Read `bin/xcloud_mtls.py` evidence from managed-cloud-infra, so a verdict covers the link between accounts.
- [ ] VPC Service Controls and organization firewalls stay unverified for a project without an organization.

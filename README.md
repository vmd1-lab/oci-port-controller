# oci-port-controller

A small Kubernetes controller that reconciles `FirewallRule` (type `OCI`) resources, and legacy `OCIPortRule` resources,
into OCI security lists and host firewalls (over SSH). It only adds missing rules and never removes any. It runs as
root because the SSH key is mounted `0600` root-owned.

Tests: `python -m unittest -v test_controller`.

The image is published to `ghcr.io/vmd1-lab/oci-port-controller` (`linux/amd64` and `linux/arm64`, tags `:latest`
and `:<commit-sha>`), built by the [shared workflow](https://github.com/vmd1-lab/.github/blob/main/.github/workflows/image.yaml).

Its deployment manifests (RBAC and Deployment) live with the rest of the cluster, in
[vmd1-lab/kubernetes](https://github.com/vmd1-lab/kubernetes/tree/main/resources/operators/oci-port-controller).

## Host keys

SSH connections (only to nodes that run `sshd`) require the node's host key in the file named by `SSH_KNOWN_HOSTS`
(default `/etc/ssh-known-hosts/known_hosts`); mount it from a ConfigMap. Unknown hosts are refused.

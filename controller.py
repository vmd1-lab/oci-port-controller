import os
import sys
import time
import base64
import logging
import subprocess
from datetime import datetime, timezone

import oci
from kubernetes import client, config
from kubernetes.client.rest import ApiException

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("oci-port-controller")

POLL_INTERVAL = int(os.environ.get("POLL_INTERVAL", "30"))
NAMESPACE     = os.environ.get("POD_NAMESPACE", "oci-controller")
SSH_KEY_PATH  = "/etc/ssh-key/id_rsa"
# Host keys of the nodes reached over SSH. Without an entry the connection is refused.
SSH_KNOWN_HOSTS = os.environ.get("SSH_KNOWN_HOSTS", "/etc/ssh-known-hosts/known_hosts")

GROUP   = "network.vmd1.dev"
VERSION = "v1alpha1"
# (plural, kind). OCIPortRule objects are treated as implicit FirewallRules of type OCI, with a deprecation warning.
KINDS = [
    ("firewallrules", "FirewallRule"),
    ("ociportrules",  "OCIPortRule"),
]
DEPRECATION_MESSAGE = "OCIPortRule is deprecated; replace it with a FirewallRule of type OCI (network.vmd1.dev/v1alpha1)."
DEFAULT_SOURCE = "0.0.0.0/0"

v1 = None
custom_api = None

def init_kube():
    global v1, custom_api
    try:
        config.load_incluster_config()
    except Exception:
        logger.warning("Could not load in-cluster config, using local kubeconfig.")
        config.load_kube_config()
    v1 = client.CoreV1Api()
    custom_api = client.CustomObjectsApi()

_oci_client_cache: dict = {}

def _decode_secret_key(secret, key: str) -> str:
    if secret.data and key in secret.data:
        return base64.b64decode(secret.data[key]).decode("utf-8").strip()
    raise KeyError(f"Key '{key}' not found in secret")

def get_oci_clients(account_name: str):
    if account_name in _oci_client_cache:
        return _oci_client_cache[account_name]

    secret_name = f"oci-credentials-{account_name}"
    logger.info(f"Loading OCI credentials from secret '{secret_name}' in namespace '{NAMESPACE}'")
    try:
        secret = v1.read_namespaced_secret(secret_name, NAMESPACE)
    except ApiException as e:
        logger.error(f"Error reading secret '{secret_name}': {e}")
        return None

    try:
        oci_config = {
            "user":        _decode_secret_key(secret, "OCI_USER_OCID"),
            "key_content": _decode_secret_key(secret, "OCI_KEY_CONTENT"),
            "fingerprint": _decode_secret_key(secret, "OCI_FINGERPRINT"),
            "tenancy":     _decode_secret_key(secret, "OCI_TENANCY_OCID"),
            "region":      _decode_secret_key(secret, "OCI_REGION"),
        }
        compartment_id = _decode_secret_key(secret, "OCI_COMPARTMENT_OCID")
        oci.config.validate_config(oci_config)
    except Exception as e:
        logger.error(f"Invalid OCI config for account '{account_name}': {e}")
        return None

    compute_client = oci.core.ComputeClient(oci_config)
    network_client = oci.core.VirtualNetworkClient(oci_config)
    _oci_client_cache[account_name] = (compute_client, network_client, compartment_id)
    return compute_client, network_client, compartment_id

def _proto_num(protocol: str) -> str:
    return "17" if protocol.lower() == "udp" else "6"

def rule_allows(ingress_rules, port: int, protocol: str, source: str) -> bool:
    """True if an existing ingress rule already covers port/protocol from exactly this source CIDR."""
    proto_num = _proto_num(protocol)
    for rule in ingress_rules:
        if rule.protocol == proto_num and rule.source == source:
            opts = rule.udp_options if proto_num == "17" else rule.tcp_options
            if opts and opts.destination_port_range:
                if opts.destination_port_range.min <= port <= opts.destination_port_range.max:
                    return True
    return False

def build_ingress_rule(port: int, protocol: str, source: str):
    proto_num = _proto_num(protocol)
    port_range = oci.core.models.PortRange(min=port, max=port)
    if proto_num == "17":
        return oci.core.models.IngressSecurityRule(
            protocol=proto_num, source=source, is_stateless=False,
            udp_options=oci.core.models.UdpOptions(destination_port_range=port_range))
    return oci.core.models.IngressSecurityRule(
        protocol=proto_num, source=source, is_stateless=False,
        tcp_options=oci.core.models.TcpOptions(destination_port_range=port_range))

def reconcile_oci_security_list(compute_client, network_client, compartment_id: str, node_name: str, entries: list) -> bool:
    """entries: list of (port, protocol, source_cidr). Only ever adds missing ingress rules, never removes."""
    try:
        instances = compute_client.list_instances(compartment_id=compartment_id, display_name=node_name, lifecycle_state="RUNNING").data
        if not instances:
            logger.error(f"No running OCI instance found with display_name='{node_name}'")
            return False
        instance_id = instances[0].id

        vnic_attachments = compute_client.list_vnic_attachments(compartment_id=compartment_id, instance_id=instance_id).data
        if not vnic_attachments:
            logger.error(f"No VNIC attachment found for instance '{node_name}'")
            return False

        vnic = network_client.get_vnic(vnic_attachments[0].vnic_id).data
        subnet = network_client.get_subnet(vnic.subnet_id).data

        for sec_list_id in subnet.security_list_ids:
            sec_list = network_client.get_security_list(sec_list_id).data
            ingress_rules = list(sec_list.ingress_security_rules)
            updated = False

            for port, protocol, source in entries:
                if rule_allows(ingress_rules, port, protocol, source):
                    continue
                logger.info(f"Adding OCI Security List ingress rule for port {port}/{protocol} from {source} on {node_name}")
                ingress_rules.append(build_ingress_rule(port, protocol, source))
                updated = True

            if updated:
                details = oci.core.models.UpdateSecurityListDetails(ingress_security_rules=ingress_rules)
                network_client.update_security_list(sec_list_id, update_security_list_details=details)
                logger.info(f"Updated OCI Security List '{sec_list.display_name}' for node '{node_name}'")

        return True
    except Exception as e:
        logger.error(f"Error updating OCI Security List for node '{node_name}': {e}")
        return False

def node_has_sshd(node) -> bool:
    """False for nodes running the edge-node image (no sshd, no host firewall: inbound is gated only by the OCI security list).

    Those nodes set the node.vmd1.dev/image-version annotation themselves at boot, which makes the check self-describing:
    a node that runs the image can never be reached over SSH, so there is nothing to configure and nothing to fail."""
    annotations = (node.metadata.annotations or {})
    return "node.vmd1.dev/image-version" not in annotations


def reconcile_node_ssh_firewall(public_ip: str, username: str, ports: list, protocol: str = "tcp") -> bool:
    if not os.path.exists(SSH_KEY_PATH):
        logger.error(f"SSH key file not found at {SSH_KEY_PATH}")
        return False

    proto_flag = "-p udp" if protocol.lower() == "udp" else "-p tcp"

    ssh_base_cmd = [
        "ssh",
        "-i", SSH_KEY_PATH,
        "-o", "StrictHostKeyChecking=yes",
        "-o", f"UserKnownHostsFile={SSH_KNOWN_HOSTS}",
        "-o", "ConnectTimeout=10",
        f"{username}@{public_ip}"
    ]

    all_ok = True
    for port in ports:
        check_cmd = ssh_base_cmd + [f"sudo iptables -C INPUT -m state --state NEW {proto_flag} --dport {port} -j ACCEPT"]
        res = subprocess.run(check_cmd, capture_output=True, text=True)

        if res.returncode != 0:
            logger.info(f"Opening port {port}/{protocol} via SSH on node {public_ip}")
            add_cmd = ssh_base_cmd + [f"sudo iptables -I INPUT 6 -m state --state NEW {proto_flag} --dport {port} -j ACCEPT && (sudo netfilter-persistent save || true)"]
            add_res = subprocess.run(add_cmd, capture_output=True, text=True)
            if add_res.returncode == 0:
                logger.info(f"Port {port}/{protocol} opened on node {public_ip} via SSH")
            else:
                logger.error(f"Failed to open port {port}/{protocol} on node {public_ip}: {add_res.stderr.strip()}")
                all_ok = False
    return all_ok

def normalize_rule(obj: dict, kind: str):
    """Turn a FirewallRule or an OCIPortRule into one common dict, or None if it is not for this controller.

    An OCIPortRule is an implicit FirewallRule of type OCI (spec.protocol applies to every port, source 0.0.0.0/0)."""
    meta = obj.get("metadata", {})
    spec = obj.get("spec", {}) or {}
    deprecated = kind == "OCIPortRule"
    if deprecated:
        rule_type = "OCI"
        proto = (spec.get("protocol") or "tcp").lower()
        ports = [(int(p), proto) for p in spec.get("ports", []) or []]
        sources = [DEFAULT_SOURCE]
        account = None
    else:
        rule_type = spec.get("type")
        ports = [(int(p["port"]), (p.get("protocol") or "TCP").lower()) for p in spec.get("ports", []) or []]
        sources = spec.get("sources") or [DEFAULT_SOURCE]
        account = (spec.get("oci") or {}).get("account")
    if rule_type != "OCI":
        return None  # type Host (Phase F) is enforced on the node, not here
    return {
        "name": meta["name"],
        "kind": kind,
        "generation": meta.get("generation"),
        "deprecated": deprecated,
        "ports": ports,
        "sources": sources,
        "nodeName": spec.get("nodeName"),
        "nodeSelector": spec.get("nodeSelector"),
        "account": account,
    }

def entries_for(rule: dict) -> list:
    return [(port, proto, src) for src in rule["sources"] for port, proto in rule["ports"]]

def select_nodes(rule: dict) -> list:
    name = rule["name"]
    if rule["nodeName"]:
        try:
            return [v1.read_node(rule["nodeName"])]
        except Exception as e:
            logger.error(f"Could not find node '{rule['nodeName']}' for rule '{name}': {e}")
    elif rule["nodeSelector"]:
        selector_str = ",".join([f"{k}={v}" for k, v in rule["nodeSelector"].items()])
        try:
            return v1.list_node(label_selector=selector_str).items
        except Exception as e:
            logger.error(f"Failed to list nodes with selector '{selector_str}': {e}")
    return []

def sync_node(rule: dict, node) -> tuple:
    """Returns (ok, message) for one node."""
    node_name = node.metadata.name
    labels = node.metadata.labels or {}
    public_ip = labels.get("node.vmd1.dev/public-ip")
    username  = labels.get("node.vmd1.dev/username", "ubuntu")
    account   = rule["account"] or labels.get("node.vmd1.dev/oci-account") or labels.get("oci-account")

    if not account:
        logger.warning(f"Node '{node_name}' lacks 'node.vmd1.dev/oci-account' or 'oci-account' label. Skipping.")
        return False, "Missing OCI account label"

    if not public_ip:
        logger.warning(f"Node '{node_name}' lacks 'node.vmd1.dev/public-ip' label. Skipping SSH firewall sync.")
    elif not node_has_sshd(node):
        logger.debug(f"Node '{node_name}' runs the edge-node image (no sshd, no host firewall). Skipping SSH firewall sync.")
        public_ip = None

    clients = get_oci_clients(account)
    if not clients:
        return False, f"Could not load OCI credentials for account '{account}'"
    compute_client, network_client, compartment_id = clients

    oci_ok = reconcile_oci_security_list(compute_client, network_client, compartment_id, node_name, entries_for(rule))

    ssh_ok = True
    if public_ip:
        for proto in sorted({p for _, p in rule["ports"]}):
            ports = [port for port, p in rule["ports"] if p == proto]
            ssh_ok = reconcile_node_ssh_firewall(public_ip, username, ports, proto) and ssh_ok

    if oci_ok and ssh_ok:
        return True, "Synced"
    return False, f"Partial/Failed (OCI: {oci_ok}, SSH: {ssh_ok})"

def build_status(rule: dict, results: dict, previous, now: str) -> dict:
    """results: node name -> (ok, message). Pure function so it can be unit tested."""
    previous = previous or {}
    if not rule["ports"]:
        ready, reason, message = "False", "NoPorts", "Rule has no ports"
    elif not results:
        ready, reason, message = "False", "NoNodes", "No node matches nodeName/nodeSelector"
    elif all(ok for ok, _ in results.values()):
        ready, reason, message = "True", "Synced", f"All {len(results)} node(s) synced"
    else:
        bad = sorted(n for n, (ok, _) in results.items() if not ok)
        ready, reason, message = "False", "SyncFailed", f"Failed on node(s): {', '.join(bad)}"

    old = next((c for c in previous.get("conditions", []) if c.get("type") == "Ready"), {})
    transition = old.get("lastTransitionTime", now) if old.get("status") == ready else now
    conditions = [{
        "type": "Ready", "status": ready, "reason": reason, "message": message,
        "lastTransitionTime": transition,
    }]
    if rule["deprecated"]:
        conditions.append({
            "type": "Deprecated", "status": "True", "reason": "OCIPortRuleDeprecated",
            "message": DEPRECATION_MESSAGE, "lastTransitionTime": now,
        })

    status = {"conditions": conditions}
    if rule["deprecated"]:
        # The OCIPortRule schema has no per-node list or observedGeneration; keep its legacy field.
        status["syncedNodes"] = {n: (f"Synced at {now}" if ok else f"Failed at {now}: {msg}") for n, (ok, msg) in results.items()}
    else:
        status["observedGeneration"] = rule["generation"]
        status["nodes"] = [
            {"name": n, "state": "Synced" if ok else "Failed", "message": msg, "lastSyncTime": now}
            for n, (ok, msg) in sorted(results.items())
        ]
    return status

def reconcile_rule(obj: dict, kind: str, plural: str):
    rule = normalize_rule(obj, kind)
    if rule is None:
        return
    name = rule["name"]
    if rule["deprecated"]:
        logger.warning(f"OCIPortRule '{name}': {DEPRECATION_MESSAGE}")
    if not rule["ports"]:
        logger.warning(f"{kind} '{name}' has no ports specified. Skipping.")

    results = {}
    if rule["ports"]:
        for node in select_nodes(rule):
            results[node.metadata.name] = sync_node(rule, node)

    now = datetime.now(timezone.utc).isoformat()
    status = build_status(rule, results, obj.get("status"), now)
    try:
        custom_api.patch_cluster_custom_object_status(
            group=GROUP, version=VERSION, plural=plural, name=name, body={"status": status})
    except Exception as e:
        logger.error(f"Failed to update status for {kind} '{name}': {e}")

def main():
    init_kube()
    logger.info("OCI Port Controller started (FirewallRule type OCI; OCIPortRule deprecated but still reconciled).")
    while True:
        for plural, kind in KINDS:
            try:
                items = custom_api.list_cluster_custom_object(group=GROUP, version=VERSION, plural=plural).get("items", [])
            except ApiException as e:
                if e.status == 404:
                    logger.debug(f"{kind} CRD not installed, skipping.")
                else:
                    logger.exception(f"Failed to list {kind}: {e}")
                continue
            except Exception as e:
                logger.exception(f"Failed to list {kind}: {e}")
                continue
            for obj in items:
                try:
                    reconcile_rule(obj, kind, plural)
                except Exception as e:
                    logger.exception(f"Unhandled exception reconciling {kind}: {e}")
        time.sleep(POLL_INTERVAL)

if __name__ == "__main__":
    main()

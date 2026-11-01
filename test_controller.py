"""Unit tests for the pure parts of the controller. Run: python3 -m unittest -v test_controller (from this directory).

The `oci` and `kubernetes` packages are replaced by light stubs when they are not installed, so the tests need no
dependencies and never talk to a cluster or to OCI."""
import sys
import types
import unittest
from types import SimpleNamespace as NS
from unittest import mock

sys.dont_write_bytecode = True


def _install_stubs():
    try:
        import oci  # noqa: F401
        import kubernetes  # noqa: F401
        return
    except ImportError:
        pass

    def model(name):
        class M:
            def __init__(self, **kw):
                self.__dict__.update(kw)
        M.__name__ = name
        return M

    oci = types.ModuleType("oci")
    oci.config = NS(validate_config=lambda c: None)
    oci.core = NS(models=NS(**{n: model(n) for n in
        ["PortRange", "TcpOptions", "UdpOptions", "IngressSecurityRule", "UpdateSecurityListDetails"]}),
        ComputeClient=object, VirtualNetworkClient=object)
    sys.modules["oci"] = oci

    k = types.ModuleType("kubernetes")
    k.client = NS(CoreV1Api=object, CustomObjectsApi=object)
    k.config = NS(load_incluster_config=lambda: None, load_kube_config=lambda: None)
    rest = types.ModuleType("kubernetes.client.rest")

    class ApiException(Exception):
        def __init__(self, status=0):
            self.status = status
    rest.ApiException = ApiException
    sys.modules.update({"kubernetes": k, "kubernetes.client": k.client, "kubernetes.client.rest": rest})


_install_stubs()
import controller as c  # noqa: E402

NOW = "2026-11-01T00:00:00+00:00"


def fw(**spec):
    base = {"type": "OCI", "nodeSelector": {"node-role.kubernetes.io/ingress": "true"},
            "ports": [{"port": 53, "protocol": "TCP"}, {"port": 53, "protocol": "UDP"}]}
    base.update(spec)
    return {"metadata": {"name": "dns", "generation": 3}, "spec": base}


class NormalizeTests(unittest.TestCase):
    def test_firewallrule_per_port_protocol(self):
        r = c.normalize_rule(fw(), "FirewallRule")
        self.assertEqual(r["ports"], [(53, "tcp"), (53, "udp")])
        self.assertEqual(r["sources"], ["0.0.0.0/0"])
        self.assertFalse(r["deprecated"])
        self.assertEqual(r["generation"], 3)

    def test_protocol_defaults_to_tcp_and_is_case_insensitive(self):
        r = c.normalize_rule(fw(ports=[{"port": 80}, {"port": 443, "protocol": "udp"}]), "FirewallRule")
        self.assertEqual(r["ports"], [(80, "tcp"), (443, "udp")])

    def test_sources_and_account_override(self):
        r = c.normalize_rule(fw(sources=["10.0.0.0/8", "192.0.2.0/24"], oci={"account": "uk-london-a1"}), "FirewallRule")
        self.assertEqual(r["sources"], ["10.0.0.0/8", "192.0.2.0/24"])
        self.assertEqual(r["account"], "uk-london-a1")
        self.assertEqual(len(c.entries_for(r)), 4)

    def test_host_type_is_ignored(self):
        self.assertIsNone(c.normalize_rule(fw(type="Host"), "FirewallRule"))

    def test_legacy_ociportrule_is_implicit_oci_firewallrule(self):
        obj = {"metadata": {"name": "tailscale-wireguard"},
               "spec": {"nodeSelector": {"a": "b"}, "protocol": "udp", "ports": [41641, 41642]}}
        r = c.normalize_rule(obj, "OCIPortRule")
        self.assertTrue(r["deprecated"])
        self.assertEqual(r["ports"], [(41641, "udp"), (41642, "udp")])
        self.assertEqual(c.entries_for(r), [(41641, "udp", "0.0.0.0/0"), (41642, "udp", "0.0.0.0/0")])

    def test_legacy_protocol_defaults_to_tcp(self):
        r = c.normalize_rule({"metadata": {"name": "x"}, "spec": {"ports": [80]}}, "OCIPortRule")
        self.assertEqual(r["ports"], [(80, "tcp")])


class StatusTests(unittest.TestCase):
    def rule(self, **kw):
        return c.normalize_rule(fw(**kw), "FirewallRule")

    def test_all_synced(self):
        s = c.build_status(self.rule(), {"hera-01": (True, "Synced")}, None, NOW)
        self.assertEqual(s["observedGeneration"], 3)
        self.assertEqual(s["conditions"][0]["status"], "True")
        self.assertEqual(s["nodes"], [{"name": "hera-01", "state": "Synced", "message": "Synced", "lastSyncTime": NOW}])

    def test_failure_makes_ready_false(self):
        s = c.build_status(self.rule(), {"a": (True, "Synced"), "b": (False, "boom")}, None, NOW)
        self.assertEqual(s["conditions"][0]["status"], "False")
        self.assertEqual(s["conditions"][0]["reason"], "SyncFailed")
        self.assertIn("b", s["conditions"][0]["message"])

    def test_no_nodes_is_not_ready(self):
        s = c.build_status(self.rule(), {}, None, NOW)
        self.assertEqual(s["conditions"][0]["reason"], "NoNodes")

    def test_transition_time_kept_while_status_unchanged(self):
        prev = {"conditions": [{"type": "Ready", "status": "True", "lastTransitionTime": "old"}]}
        s = c.build_status(self.rule(), {"a": (True, "Synced")}, prev, NOW)
        self.assertEqual(s["conditions"][0]["lastTransitionTime"], "old")
        s = c.build_status(self.rule(), {"a": (False, "x")}, prev, NOW)
        self.assertEqual(s["conditions"][0]["lastTransitionTime"], NOW)

    def test_legacy_status_has_deprecation_condition_and_syncednodes(self):
        r = c.normalize_rule({"metadata": {"name": "x"}, "spec": {"ports": [80]}}, "OCIPortRule")
        s = c.build_status(r, {"a": (True, "Synced")}, None, NOW)
        dep = [x for x in s["conditions"] if x["type"] == "Deprecated"]
        self.assertEqual(len(dep), 1)
        self.assertIn("FirewallRule", dep[0]["message"])
        self.assertIn("a", s["syncedNodes"])
        self.assertNotIn("nodes", s)
        self.assertNotIn("observedGeneration", s)


def sl_rule(proto, source, lo, hi):
    port_range = NS(min=lo, max=hi)
    return NS(protocol=proto, source=source,
              tcp_options=NS(destination_port_range=port_range) if proto == "6" else None,
              udp_options=NS(destination_port_range=port_range) if proto == "17" else None)


class SecurityListTests(unittest.TestCase):
    def test_rule_allows_matches_range_protocol_and_source(self):
        rules = [sl_rule("6", "0.0.0.0/0", 80, 90), sl_rule("17", "0.0.0.0/0", 53, 53)]
        self.assertTrue(c.rule_allows(rules, 85, "tcp", "0.0.0.0/0"))
        self.assertTrue(c.rule_allows(rules, 53, "udp", "0.0.0.0/0"))
        self.assertFalse(c.rule_allows(rules, 53, "tcp", "0.0.0.0/0"))
        self.assertFalse(c.rule_allows(rules, 85, "tcp", "10.0.0.0/8"))
        self.assertFalse(c.rule_allows(rules, 91, "tcp", "0.0.0.0/0"))

    def test_build_ingress_rule(self):
        t = c.build_ingress_rule(443, "tcp", "10.0.0.0/8")
        self.assertEqual((t.protocol, t.source), ("6", "10.0.0.0/8"))
        self.assertEqual(t.tcp_options.destination_port_range.min, 443)
        u = c.build_ingress_rule(53, "udp", "0.0.0.0/0")
        self.assertEqual(u.protocol, "17")
        self.assertEqual(u.udp_options.destination_port_range.max, 53)

    def _clients(self, existing):
        compute = mock.Mock()
        compute.list_instances.return_value = NS(data=[NS(id="i1")])
        compute.list_vnic_attachments.return_value = NS(data=[NS(vnic_id="v1")])
        network = mock.Mock()
        network.get_vnic.return_value = NS(data=NS(subnet_id="s1"))
        network.get_subnet.return_value = NS(data=NS(security_list_ids=["sl1"]))
        network.get_security_list.return_value = NS(data=NS(display_name="def", ingress_security_rules=list(existing)))
        return compute, network

    def test_only_missing_rules_are_added_and_nothing_removed(self):
        existing = [sl_rule("6", "0.0.0.0/0", 80, 80), sl_rule("6", "0.0.0.0/0", 22, 22)]
        compute, network = self._clients(existing)
        entries = [(80, "tcp", "0.0.0.0/0"), (53, "tcp", "0.0.0.0/0"), (53, "udp", "0.0.0.0/0")]
        self.assertTrue(c.reconcile_oci_security_list(compute, network, "comp", "hera-01", entries))
        details = network.update_security_list.call_args.kwargs["update_security_list_details"]
        rules = details.ingress_security_rules
        self.assertEqual(len(rules), 4)
        self.assertIs(rules[0], existing[0])
        self.assertIs(rules[1], existing[1])
        self.assertEqual({(r.protocol, r.source) for r in rules[2:]}, {("6", "0.0.0.0/0"), ("17", "0.0.0.0/0")})

    def test_no_update_when_everything_present(self):
        compute, network = self._clients([sl_rule("6", "0.0.0.0/0", 80, 80)])
        self.assertTrue(c.reconcile_oci_security_list(compute, network, "comp", "n", [(80, "tcp", "0.0.0.0/0")]))
        network.update_security_list.assert_not_called()

    def test_missing_instance_reports_failure(self):
        compute, network = self._clients([])
        compute.list_instances.return_value = NS(data=[])
        self.assertFalse(c.reconcile_oci_security_list(compute, network, "comp", "n", [(80, "tcp", "0.0.0.0/0")]))


class ReconcileTests(unittest.TestCase):
    def test_host_rule_does_not_patch_status(self):
        with mock.patch.object(c, "custom_api", mock.Mock()) as api:
            c.reconcile_rule(fw(type="Host"), "FirewallRule", "firewallrules")
            api.patch_cluster_custom_object_status.assert_not_called()

    def test_oci_rule_patches_firewallrules_status(self):
        node = NS(metadata=NS(name="hera-01", labels={"node.vmd1.dev/oci-account": "a"}, annotations={}))
        v1 = mock.Mock()
        v1.list_node.return_value = NS(items=[node])
        api = mock.Mock()
        with mock.patch.object(c, "custom_api", api), mock.patch.object(c, "v1", v1), \
                mock.patch.object(c, "sync_node", return_value=(True, "Synced")):
            c.reconcile_rule(fw(), "FirewallRule", "firewallrules")
        kw = api.patch_cluster_custom_object_status.call_args.kwargs
        self.assertEqual((kw["plural"], kw["name"]), ("firewallrules", "dns"))
        self.assertEqual(kw["body"]["status"]["conditions"][0]["status"], "True")

    def test_legacy_rule_patches_ociportrules_status_with_warning(self):
        node = NS(metadata=NS(name="n", labels={}, annotations={}))
        v1 = mock.Mock()
        v1.list_node.return_value = NS(items=[node])
        api = mock.Mock()
        obj = {"metadata": {"name": "web-ports"}, "spec": {"nodeSelector": {"a": "b"}, "protocol": "tcp", "ports": [80]}}
        with mock.patch.object(c, "custom_api", api), mock.patch.object(c, "v1", v1), \
                mock.patch.object(c, "sync_node", return_value=(True, "Synced")):
            c.reconcile_rule(obj, "OCIPortRule", "ociportrules")
        kw = api.patch_cluster_custom_object_status.call_args.kwargs
        self.assertEqual(kw["plural"], "ociportrules")
        self.assertIn("Deprecated", [x["type"] for x in kw["body"]["status"]["conditions"]])


if __name__ == "__main__":
    unittest.main()

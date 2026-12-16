from unittest import mock

import controller


def test_ssh_refuses_unknown_host_keys():
    done = mock.Mock(returncode=0, stderr="")
    with mock.patch.object(controller.os.path, "exists", return_value=True), \
            mock.patch.object(controller.subprocess, "run", return_value=done) as run:
        assert controller.reconcile_node_ssh_firewall("192.0.2.1", "ubuntu", [80])
    cmd = run.call_args[0][0]
    assert "StrictHostKeyChecking=yes" in cmd and "StrictHostKeyChecking=no" not in cmd
    assert f"UserKnownHostsFile={controller.SSH_KNOWN_HOSTS}" in cmd

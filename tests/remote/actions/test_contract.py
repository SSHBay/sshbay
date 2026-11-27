import json
from pathlib import Path
import sys
import unittest

SOURCE = Path(__file__).resolve().parents[3] / "src" / "remote" / "actions"
sys.path.insert(0, str(SOURCE))
from contract import Rejected, decode_request


class ContractTests(unittest.TestCase):
    def request(self, **changes):
        value = {"protocol": 1, "verb": "inspect", "machineId": "a" * 32,
                 "kind": "serviceRestart", "targets": ["sshbay-qualification.service"]}
        value.update(changes)
        return json.dumps(value).encode()

    def test_valid_inspection_preserves_typed_target(self):
        self.assertEqual("serviceRestart", decode_request(self.request()).get("kind"))

    def test_duplicate_properties_are_rejected(self):
        with self.assertRaises(Rejected):
            decode_request(b'{"protocol":1,"protocol":1}')

    def test_unknown_fields_and_protocol_types_are_rejected(self):
        for changes in ({"command": "id"}, {"protocol": True}, {"protocol": 2},
                        {"machineId": "../escape"}, {"verb": "shell"}):
            with self.subTest(changes=changes), self.assertRaises(Rejected):
                decode_request(self.request(**changes))

    def test_only_exact_qualification_targets_are_admitted(self):
        for targets in (["ssh.service"], ["../service"], [],
                        ["sshbay-qualification.service", "ssh.service"]):
            with self.subTest(targets=targets), self.assertRaises(Rejected):
                decode_request(self.request(targets=targets))

    def test_payload_and_non_json_values_are_bounded(self):
        for payload in (b"x" * 16385, b"[]", b"null", b"\xff", b'{"value":NaN}'):
            with self.subTest(payload=payload[:20]), self.assertRaises(Rejected):
                decode_request(payload)


if __name__ == "__main__":
    unittest.main()

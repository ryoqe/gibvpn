import unittest
import os
import json
import tempfile
import builder
import appcore


class TestSubscriptionParser(unittest.TestCase):
    def test_get_device_hwid(self):
        hwid = appcore.get_device_hwid()
        self.assertIsInstance(hwid, str)
        self.assertTrue(len(hwid) > 0)

    def test_xray_outbound_to_link_vless(self):
        ob = {
            "protocol": "vless",
            "tag": "proxy-1",
            "remark": "Test VLESS Server",
            "settings": {
                "vnext": [{
                    "address": "example.com",
                    "port": 443,
                    "users": [{
                        "id": "12345678-1234-1234-1234-123456789abc",
                        "encryption": "none",
                        "flow": "xtls-rprx-vision"
                    }]
                }]
            },
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "serverName": "google.com",
                    "publicKey": "testpubkey",
                    "shortId": "1234",
                    "spiderX": "/"
                }
            }
        }
        link = builder._xray_outbound_to_link(ob)
        self.assertIsNotNone(link)
        self.assertTrue(link.startswith("vless://"))
        self.assertIn("example.com:443", link)
        self.assertIn("xtls-rprx-vision", link)
        self.assertIn("pbk=testpubkey", link)

        parsed = builder.parse_link(link, "test")
        self.assertIsNotNone(parsed)
        self.assertEqual(builder.server_address(parsed), "example.com")
        self.assertEqual(builder.server_port(parsed), 443)

    def test_extract_links_from_json_array(self):
        sample_json = [
            {
                "protocol": "vless",
                "tag": "nl-vless",
                "remark": "Netherlands Fast",
                "settings": {
                    "vnext": [{
                        "address": "nl.example.com",
                        "port": 8443,
                        "users": [{"id": "11111111-2222-3333-4444-555555555555"}]
                    }]
                }
            },
            {
                "protocol": "vmess",
                "tag": "de-vmess",
                "settings": {
                    "vnext": [{
                        "address": "de.example.com",
                        "port": 443,
                        "users": [{"id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "alterId": 0}]
                    }]
                }
            }
        ]
        links = builder._extract_links_from_json(json.dumps(sample_json))
        self.assertEqual(len(links), 2)
        self.assertTrue(links[0].startswith("vless://"))
        self.assertTrue(links[1].startswith("vmess://"))

    def test_extract_links_from_singbox_json(self):
        sample_singbox = {
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "singbox-node",
                    "server": "singbox.example.com",
                    "server_port": 443,
                    "uuid": "abcdef12-3456-7890-abcd-ef1234567890",
                    "network": "tcp",
                    "tls": {
                        "enabled": True,
                        "server_name": "example.com"
                    }
                }
            ]
        }
        links = builder._extract_links_from_json(json.dumps(sample_singbox))
        self.assertEqual(len(links), 1)
        self.assertTrue(links[0].startswith("vless://"))
        self.assertIn("singbox.example.com", links[0])

    def test_parse_vless_finalmask_alpn_xhttp_extra_and_flat_settings(self):
        import urllib.parse
        fm = {"tcp": [{"type": "fragment", "settings": {"delay": "0", "length": "10-20", "packets": "tlshello"}}]}
        extra = {"scMaxEachPostBytes": 1000000}
        qs = urllib.parse.urlencode({
            "type": "xhttp",
            "security": "tls",
            "sni": "cdn.example.com",
            "fp": "firefox",
            "alpn": "h2,http/1.1",
            "path": "/api",
            "mode": "auto",
            "host": "cdn.example.com",
            "extra": json.dumps(extra, separators=(",", ":")),
            "fm": json.dumps(fm, separators=(",", ":")),
            "encryption": "none",
        })
        link = f"vless://12345678-1234-1234-1234-123456789abc@cdn.example.com:443?{qs}#FMNode"
        parsed_default = builder.parse_link(link, "fm-default")
        self.assertIsNotNone(parsed_default)
        self.assertNotIn("finalmask", parsed_default["streamSettings"])
        parsed = builder.parse_vless(link, "fm-test", include_finalmask=True)
        self.assertIsNotNone(parsed)
        self.assertNotIn("vnext", parsed["settings"])
        self.assertEqual(parsed["settings"]["address"], "cdn.example.com")
        self.assertEqual(parsed["settings"]["port"], 443)
        self.assertEqual(parsed["settings"]["id"], "12345678-1234-1234-1234-123456789abc")
        self.assertEqual(parsed["streamSettings"]["finalmask"], fm)
        self.assertEqual(parsed["streamSettings"]["tlsSettings"]["alpn"], ["h2", "http/1.1"])
        self.assertEqual(parsed["streamSettings"]["xhttpSettings"]["extra"], extra)
        roundtrip = builder._xray_outbound_to_link(parsed)
        self.assertIn("fm=", roundtrip)
        self.assertIn("extra=", roundtrip)

    def test_parse_vless_reality_base64url_pbk(self):
        import base64
        # 32-byte key whose base64url form contains both '-' and '_'.
        raw = bytes([0xfb, 0xff, 0xfe] + list(range(29)))
        pbk = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        self.assertIn("-", pbk)
        self.assertIn("_", pbk)
        link = (
            f"vless://12345678-1234-1234-1234-123456789abc@node.example.com:443"
            f"?encryption=none&flow=xtls-rprx-vision&security=reality&sni=example.com"
            f"&fp=firefox&pbk={pbk}&sid=1234&type=tcp#RealityURLSafe"
        )
        parsed = builder.parse_link(link, "r-urlsafe")
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["streamSettings"]["security"], "reality")
        self.assertEqual(parsed["streamSettings"]["realitySettings"]["publicKey"], pbk)


if __name__ == "__main__":
    unittest.main()

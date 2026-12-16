import hashlib
import json
import plistlib
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import sidestore as ss


class Publication(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.info = {"CFBundleShortVersionString": "21.50.4", "CFBundleVersion": "21.50.4",
                     "CFBundleIdentifier": ss.BUNDLE, "CFBundleDisplayName": "YouTube", "MinimumOSVersion": "17.0"}

    def ipa(self, ext_build="22", patched=True):
        (self.root / "Info.plist").write_bytes(plistlib.dumps(self.info))
        info = ss.stamp(self.root, "21.50.5", "22")
        ipa = self.root / "YouTube-22.ipa"
        with zipfile.ZipFile(ipa, "w") as archive:
            archive.write(self.root / "Info.plist", "Payload/YouTube.app/Info.plist")
            tweak = b"shouldSelectPivotBarRenderer:forNavigationEndpoint: hasReelWatchEndpoint YTKACEOriginalBundleVersion"
            archive.writestr("Payload/YouTube.app/Frameworks/YTKACE.dylib", tweak if patched else b"test")
            archive.writestr("Payload/YouTube.app/PlugIns/Test.appex/Info.plist",
                             plistlib.dumps(dict(info, CFBundleVersion=ext_build)))
        return ipa

    def test_build(self):
        self.assertEqual(ss.next_numbers(self.info, [], {}, 1), ("21.50.5", "22"))
        history = [{"version": "21.50.8", "buildVersion": "25"}]
        self.assertEqual(ss.next_numbers(self.info, history, ["YouTube-26.ipa"], 1), ("21.50.9", "27"))
        self.assertEqual(ss.next_numbers(self.info, history, [], 52), ("21.50.9", "52"))

    def test_client_version(self):
        # Le numéro d’origine peut différer de la version commerciale de YouTube.
        self.info["CFBundleVersion"] = "21.51.3"
        ipa = self.ipa()
        with zipfile.ZipFile(ipa) as archive:
            app = plistlib.loads(archive.read("Payload/YouTube.app/Info.plist"))
        self.assertEqual(app["YTKACEOriginalBundleVersion"], "21.51.3")
        self.assertEqual(ss.inspect_ipa(ipa, original_build="21.51.3")["buildVersion"], "22")
        self.assertEqual(app["CFBundleShortVersionString"], "21.50.5")
        with self.assertRaisesRegex(ValueError, "client YouTube"):
            ss.inspect_ipa(ipa, original_build="22")

    def test_manifest(self):
        entry = ss.inspect_ipa(self.ipa())
        self.assertEqual((entry["version"], entry["buildVersion"]), ("21.50.5", "22"))
        entry.update(date="2026-01-02", downloadURL="https://example.org/YouTube-22.ipa")
        history = [dict(entry, version="21.50.3", buildVersion="9"),
                   dict(entry, version="21.50.4", buildVersion="11")]
        icon = json.loads(Path(__file__).with_name("base.json").read_bytes())["iconURL"]
        data = ss.manifest("test/repo", icon, entry, history, {})
        app = json.loads(json.dumps(data))["apps"][0]
        for item in (data, app):
            self.assertEqual(item["name"], "YouTube")
            self.assertEqual(item["iconURL"], icon)
        self.assertIn("logo_youtube", icon)
        self.assertEqual(app["bundleIdentifier"], "com.google.ios.youtube")
        self.assertEqual(data["identifier"], "io.github.test.repo")
        self.assertEqual(data["sourceURL"], "https://github.com/test/repo/releases/download/latest/source.json")
        self.assertEqual([x["buildVersion"] for x in app["versions"]], ["22", "11", "9"])
        for key in ("version", "buildVersion", "size", "sha256", "downloadURL"):
            self.assertEqual(app[key], app["versions"][0][key])
        with self.assertRaises(ValueError):
            ss.manifest("test/repo", icon, entry, [entry], {})

    def test_inconsistent_extension(self):
        with self.assertRaisesRegex(ValueError, "CFBundleVersion"):
            ss.inspect_ipa(self.ipa("21"))

    def test_missing_patch(self):
        with self.assertRaisesRegex(ValueError, "Correctif"):
            ss.inspect_ipa(self.ipa(patched=False))

    @patch("subprocess.check_output")
    def test_history(self, get):
        raw = b'{"apps":[]}\n'
        asset = {"id": 42, "size": len(raw), "digest": "sha256:" + hashlib.sha256(raw).hexdigest()}
        get.return_value = raw
        self.assertEqual(ss.read_history("releases", asset), {"apps": []})
        self.assertIn("releases/assets/42", get.call_args.args[0])
        get.return_value = raw[:-1] + b" "
        with self.assertRaisesRegex(ValueError, "Historique"):
            ss.read_history("releases", asset)

    @patch("builtins.print")
    @patch("sidestore.time.sleep")
    def test_public_download(self, _sleep, _print):
        ipa = self.ipa()
        entry = dict(ss.inspect_ipa(ipa), downloadURL=ipa.as_uri())
        dest = self.root / "public.ipa"
        ss.verify_ipa(entry, dest)
        for key in ("version", "buildVersion", "size", "sha256"):
            with self.subTest(key=key), self.assertRaises((ValueError, RuntimeError)):
                ss.verify_ipa(dict(entry, **{key: "0"}), dest)

    @patch("builtins.print")
    @patch("sidestore.time.sleep")
    def test_cached_source(self, sleep, _print):
        source = self.root / "source.json"
        public = self.root / "public.json"
        source.write_bytes(b'{"buildVersion":"23"}')
        expected = ss.digest(source)
        source.write_bytes(b'{"buildVersion":"22"}')
        sleep.side_effect = lambda delay: source.write_bytes(b'{"buildVersion":"23"}') if delay else None
        ss.download(source.as_uri(), public, source.stat().st_size, expected)
        self.assertEqual(ss.digest(public), expected)
        self.assertEqual(sleep.call_count, 2)

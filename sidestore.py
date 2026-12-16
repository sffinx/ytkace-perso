"""Publication de la source SideStore depuis un IPA recompilé."""

import hashlib
import json
import os
import plistlib
import re
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path


APP = Path("Payload/YouTube.app")
NAME = "YouTube"
BUNDLE = "com.google.ios.youtube"
SOURCE = "source.json"


def check(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def number(value):
    check(re.fullmatch(r"\d+\.\d+\.\d+", value), f"Version inattendue {value}")
    return tuple(map(int, value.split(".")))


def next_numbers(info, versions, assets, run_number):
    base = number(info["CFBundleShortVersionString"])
    major, minor, patch = max([base, *(number(v["version"]) for v in versions)])
    builds = [int(info["CFBundleVersion"].split(".")[0])]
    builds.extend(int(v["buildVersion"]) for v in versions)
    builds.extend(int(m[1]) for name in assets if (m := re.fullmatch(r"YouTube-(\d+)\.ipa", name)))
    build = max(run_number, max(builds) + 1)
    return f"{major}.{minor}.{patch + 1}", str(build)


def stamp(bundle, version, build):
    path = bundle / "Info.plist"
    info = plistlib.loads(path.read_bytes())
    if info["CFBundleIdentifier"] == BUNDLE:
        info["YTKACEOriginalBundleVersion"] = info["CFBundleVersion"]
    info.update(CFBundleShortVersionString=version, CFBundleVersion=build)
    path.write_bytes(plistlib.dumps(info, fmt=plistlib.FMT_BINARY, sort_keys=False))
    return info


def package(version, build):
    privacy, entitlements = {}, set()
    for bundle in [*sorted((APP / "PlugIns").glob("*.appex")), APP]:
        info = stamp(bundle, version, build)
        privacy.update({k: v for k, v in info.items() if k.endswith("UsageDescription")})
        binary = bundle / info["CFBundleExecutable"]
        rights = subprocess.check_output(["./ldid", "-e", binary])
        with tempfile.NamedTemporaryFile() as temp:
            temp.write(rights)
            temp.flush()
            subprocess.run(["./ldid", "-S" + temp.name if rights else "-S", binary], check=True)
        signed = subprocess.check_output(["./ldid", "-e", binary])
        check(signed or not rights, f"Droits perdus pour {bundle}")
        if signed:
            entitlements.update(plistlib.loads(signed))
    ipa = Path(f"YouTube-{build}.ipa")
    check(not ipa.exists(), "Le fichier IPA existe déjà")
    subprocess.run(["zip", "-qry", ipa, "Payload"], check=True)
    return ipa, {"entitlements": sorted(entitlements), "privacy": privacy}


def inspect_ipa(ipa, original_build=None):
    with zipfile.ZipFile(ipa) as archive:
        main = f"{APP.as_posix()}/Info.plist"
        check(archive.namelist().count(main) == 1, "Info.plist principal ambigu")
        info = plistlib.loads(archive.read(main))
        check(info["CFBundleIdentifier"] == BUNDLE, "Application inattendue")
        check(info["CFBundleDisplayName"] == NAME, "Nom de l’application inattendu")
        tweak = archive.read(f"{APP.as_posix()}/Frameworks/YTKACE.dylib")
        check(b"shouldSelectPivotBarRenderer:forNavigationEndpoint:" in tweak and
              b"hasReelWatchEndpoint" in tweak, "Correctif de retour des Shorts absent")
        check(b"YTKACEOriginalBundleVersion" in tweak and info.get("YTKACEOriginalBundleVersion"),
              "Version d’origine de YouTube absente")
        if original_build is not None:
            check(info["YTKACEOriginalBundleVersion"] == original_build,
                  "La version du client YouTube ne correspond pas à la base")
        for path in archive.namelist():
            if re.fullmatch(r"Payload/YouTube\.app/PlugIns/[^/]+\.appex/Info\.plist", path):
                ext = plistlib.loads(archive.read(path))
                for key in ("CFBundleVersion", "CFBundleShortVersionString"):
                    check(ext[key] == info[key], f"{key} incohérent dans {path}")
        return {"version": info["CFBundleShortVersionString"], "buildVersion": info["CFBundleVersion"],
                "minOSVersion": info["MinimumOSVersion"], "size": ipa.stat().st_size, "sha256": digest(ipa)}


def manifest(repo, icon, current, previous, permissions):
    url = f"https://github.com/{repo}/releases/download/latest"
    versions = sorted([current, *previous], key=lambda v: int(v["buildVersion"]), reverse=True)
    for newer, older in zip(versions, versions[1:]):
        check(int(newer["buildVersion"]) > int(older["buildVersion"]) and
              number(newer["version"]) > number(older["version"]), "Historique incohérent")
    check(versions[0] == current, "Ancienne version en tête")
    app = {
        "name": NAME, "bundleIdentifier": BUNDLE, "developerName": "YTKACE",
        "localizedDescription": "Version personnalisée avec YTKACE et retour à l’accueil depuis les Shorts.",
        "iconURL": icon, "appPermissions": permissions, "versions": versions,
        "versionDate": current["date"],
        **{k: current[k] for k in ("version", "buildVersion", "downloadURL", "size", "sha256")},
    }
    return {"name": NAME, "identifier": "io.github." + repo.replace("/", ".").lower(),
            "version": 2, "sourceURL": f"{url}/{SOURCE}", "iconURL": icon, "apps": [app], "news": []}


def download(url, dest, size, sha):
    # Contrôler exactement l’URL publique lue par SideStore, sans jeton ni paramètre anticache.
    for delay in (0, 3, 8, 15, 30, 60, 90, 120):
        time.sleep(delay)
        try:
            with urllib.request.urlopen(url, timeout=90) as response, dest.open("wb") as file:
                shutil.copyfileobj(response, file, 1024 * 1024)
            if dest.stat().st_size == size and digest(dest) == sha:
                return
            reason = "taille ou SHA-256 incorrect"
        except (urllib.error.URLError, TimeoutError) as exc:
            reason = str(exc)
        print(f"{url} indisponible ou en cache ({reason})", flush=True)
    raise RuntimeError(f"Vérification publique impossible pour {url}")


def verify_ipa(entry, dest):
    download(entry["downloadURL"], dest, entry["size"], entry["sha256"])
    for key, value in inspect_ipa(dest).items():
        check(entry[key] == value, f"IPA téléchargé incohérent pour {key}")
    print(f"{entry['downloadURL']} · version {entry['version']}, build {entry['buildVersion']}, "
          f"{entry['size']} octets, SHA-256 {entry['sha256']}", flush=True)


def gh(*args):
    return subprocess.check_output(["gh", *args], text=True).strip()


def read_history(api, asset):
    # Réserver l’URL publique au contrôle final pour éviter de mettre l’ancien JSON en cache.
    raw = subprocess.check_output(["gh", "api", f"{api}/assets/{asset['id']}",
                                   "-H", "Accept: application/octet-stream"])
    check(len(raw) == asset["size"] and "sha256:" + hashlib.sha256(raw).hexdigest() == asset["digest"],
          "Historique téléchargé incohérent")
    return json.loads(raw)


def publish():
    repo, commit = os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_SHA"]
    api = f"repos/{repo}/releases"
    url = f"https://github.com/{repo}/releases/download/latest"
    tags = gh("api", "--paginate", api, "--jq", ".[].tag_name").splitlines()
    if "latest" not in tags:
        gh("release", "create", "latest", "--target", commit, "--title", "YTKACE perso",
           "--notes", f"SideStore · {url}/{SOURCE}")
    release = json.loads(gh("api", api + "/tags/latest"))
    check(not release["draft"] and not release.get("immutable"), "Release non modifiable")

    def assets():
        pages = json.loads(gh("api", "--paginate", "--slurp", f"{api}/{release['id']}/assets?per_page=100"))
        return {a["name"]: a for page in pages for a in page}

    def rename(asset, name):
        gh("api", "-X", "PATCH", f"{api}/assets/{asset['id']}", "-f", f"name={name}")

    files = assets()
    backup = "source-previous.json"
    if SOURCE not in files and backup in files:
        rename(files[backup], SOURCE)
        files = assets()
    old = files.get(SOURCE)
    previous = []
    if old:
        feed = read_history(api, old)
        check(feed["sourceURL"] == f"{url}/{SOURCE}", "URL de la source inattendue")
        app, = feed["apps"]
        check(app["bundleIdentifier"] == BUNDLE, "Source existante différente")
        previous = app["versions"]
        check(previous, "Historique vide")
        for item in previous:
            name = f"YouTube-{item['buildVersion']}.ipa"
            check(item["downloadURL"] == f"{url}/{name}" and files[name]["size"] == item["size"] and
                  files[name]["digest"] == "sha256:" + item["sha256"], f"Archive incohérente pour {name}")
        prior = previous[0]["commit"]
        status = gh("api", f"repos/{repo}/compare/{prior}...{commit}", "--jq", ".status")
        check(status in ("identical", "ahead"), "Ce commit précède la dernière publication")

    info = plistlib.loads((APP / "Info.plist").read_bytes())
    version, build = next_numbers(info, previous, files, int(os.environ["GITHUB_RUN_NUMBER"]))
    ipa, permissions = package(version, build)
    entry = inspect_ipa(ipa, original_build=info["CFBundleVersion"])
    check((entry["version"], entry["buildVersion"]) == (version, build), "Version finale incorrecte")
    entry.update(date=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                 downloadURL=f"{url}/{ipa.name}", commit=commit)
    gh("release", "upload", "latest", str(ipa))
    verify_ipa(entry, Path("public.ipa"))

    icon = json.loads(Path("base.json").read_bytes())["iconURL"]
    feed = manifest(repo, icon, entry, previous, permissions)
    staged = Path(f"source-{build}.json")
    staged.write_text(json.dumps(feed, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    gh("release", "upload", "latest", str(staged))
    files = assets()
    new = files[staged.name]
    uploaded = files[ipa.name]
    check(uploaded["digest"] == "sha256:" + entry["sha256"] and uploaded["size"] == entry["size"],
          "Métadonnées GitHub de l’IPA incorrectes")
    check(new["digest"] == "sha256:" + digest(staged) and new["size"] == staged.stat().st_size,
          "Métadonnées GitHub de la source incorrectes")
    if old:
        if backup in files:
            gh("api", "-X", "DELETE", f"{api}/assets/{files[backup]['id']}")
        rename(old, backup)
    try:
        rename(new, SOURCE)
        public = Path(SOURCE)
        download(feed["sourceURL"], public, staged.stat().st_size, digest(staged))
        latest = json.loads(public.read_bytes())["apps"][0]["versions"][0]
        verify_ipa(latest, Path("public.ipa"))
        print(f"{feed['sourceURL']} · {public.stat().st_size} octets · SHA-256 {digest(public)}")
    except Exception:
        if assets().get(SOURCE, {}).get("id") == new["id"]:
            rename(new, staged.name)
        if old:
            rename(old, SOURCE)
        raise


if __name__ == "__main__":
    publish()

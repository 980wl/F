#!/usr/bin/env python3
"""Select an official stable core with a matching Android AAR."""
import json
import os
import re
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

API = "https://api.github.com"
AAR_REPO = "singbox-android/libbox"


def get_json(url, token=None, allow_missing=False, accept=None):
    headers = {"User-Agent": "F-SingBox-Release"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if accept:
        headers["Accept"] = accept
    # GitHub release 下载偶发 502/503/504（如 2026-11-08 第 16/17 次运行在读已发布清单时 504），
    # 单次失败不再直接炸掉构建，最多重试 5 次、每次递增等待 10/20/30/40 秒；404 不重试。
    last_error = None
    for attempt in range(1, 6):
        try:
            with urlopen(Request(url, headers=headers), timeout=30) as response:
                return json.load(response)
        except HTTPError as error:
            if allow_missing and error.code == 404:
                return None
            if error.code not in (502, 503, 504):
                raise
            last_error = error
        except URLError as error:
            last_error = error
        if attempt < 5:
            print(f"GET {url} attempt {attempt} failed ({last_error}); retrying in {attempt * 10}s", flush=True)
            time.sleep(attempt * 10)
    raise last_error


def version(value):
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", value):
        raise ValueError(f"Invalid stable version: {value!r}")
    return tuple(map(int, value.split(".")))


def libbox_digest(core, settings, token):
    if core == settings["fCoreVersion"]:
        return settings["fLibboxSha256"]
    aar_release = get_json(f"{API}/repos/{AAR_REPO}/releases/tags/{core}", token, allow_missing=True)
    if not aar_release or aar_release["draft"] or aar_release["prerelease"]:
        print(f"Waiting for stable Android libbox {core}")
        return None
    asset = next((a for a in aar_release["assets"]
                  if a["name"] == "libbox.aar" and a["state"] == "uploaded"), None)
    if not asset:
        print(f"Waiting for the Android libbox {core} AAR")
        return None
    checksum = re.fullmatch(r"sha256:([0-9a-f]{64})", asset.get("digest") or "")
    if not checksum:
        raise ValueError("Android libbox asset is missing a SHA-256 digest")
    return checksum[1]


def plan(repo, token, settings, head_sha):
    official = get_json(f"{API}/repos/SagerNet/sing-box/releases/latest", token)
    tag = official["tag_name"]
    if official["draft"] or official["prerelease"] or not tag.startswith("v"):
        raise ValueError("Official latest release is not stable")
    latest_core = tag[1:]
    latest_version = version(latest_core)
    baseline = settings["fCoreVersion"]
    if latest_version < version(baseline):
        print("Official latest is older than the local baseline")
        return {}

    # 版本号跟随内核：发版的 version_name 就是选中的内核版本；改版检测不再比版本号，
    # 改比当前 HEAD 与已发版的 target commit 是否一致（发版时 --target 记的就是构建 commit）。
    code = int(settings["fAppVersionCode"])
    published = get_json(f"{API}/repos/{repo}/releases/latest", token, allow_missing=True)
    published_core = None
    app_changed = True
    if published:
        release_tag = published["tag_name"]
        tag_match = re.fullmatch(r"f-core-([0-9]+\.[0-9]+\.[0-9]+)(?:-app-([0-9]+\.[0-9]+\.[0-9]+))?", release_tag)
        if not tag_match:
            raise ValueError("Latest release must be managed by F core workflow")
        published_core, tag_app = tag_match.groups()
        if latest_version < version(published_core):
            print("Official latest is older than the published core")
            return {}
        # 读已发布清单优先走 API 资产下载，绕开 github.com/releases/download 的 504
        #（2026-11-08 第 16/17/18 次运行都在这一步被 504 卡住；API 资产下载同日实测可用）。
        # published 已是 API 返回的 release 对象，自带 assets 列表；找不到资产时回落到旧地址。
        manifest = None
        asset = next((a for a in published.get("assets", []) if a["name"] == "f-updates.json"), None)
        if asset:
            manifest = get_json(f"{API}/repos/{repo}/releases/assets/{asset['id']}", token, accept="application/octet-stream")
        if manifest is None:
            manifest = get_json(f"https://github.com/{repo}/releases/download/{release_tag}/f-updates.json")
        published_app = manifest["version_name"]
        if manifest["core_version"] != published_core or (tag_app and published_app != tag_app):
            raise ValueError("Latest release and update manifest disagree")
        published_code = manifest["version_code"]
        if type(published_code) is not int or published_code < 1:
            raise ValueError("Latest manifest has an invalid version code")
        published_commit = published.get("target_commitish")
        if head_sha and published_commit:
            app_changed = head_sha != published_commit
            print(f"Published release is from {published_commit[:7]}; HEAD is {head_sha[:7]}; app_changed={app_changed}")
        code = max(code, published_code)

    # A newer core may not have a matching Android AAR yet. Publish an app
    # update against the current stable core in that case.
    for core in dict.fromkeys((latest_core, published_core or baseline)):
        if core == published_core and not app_changed:
            continue
        digest = libbox_digest(core, settings, token)
        if digest:
            return {"core": core, "libbox_sha256": digest, "version_code": code + 1, "app_version": core}
    return {}


if __name__ == "__main__":
    properties = Path("gradle.properties").read_text(encoding="utf-8").splitlines()
    settings = dict(line.split("=", 1) for line in properties if line.startswith("f"))
    outputs = plan(os.environ["GITHUB_REPOSITORY"], os.environ["GH_TOKEN"], settings,
                   os.environ.get("GITHUB_SHA"))
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as target:
        for name, value in outputs.items():
            print(f"{name}={value}", file=target)

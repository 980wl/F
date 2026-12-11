#!/usr/bin/env python3
"""Decide whether to publish: libbox is built in CI from the official
sing-box source (tools/build_libbox.sh), so a new stable core no longer
waits for a prebuilt Android AAR from singbox-android/libbox."""
import json
import os
import re
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

API = "https://api.github.com"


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

    # libbox 由 CI 从官方源码自编译（tools/build_libbox.sh），不再等上游现成
    # AAR：有新稳定内核、或 app 代码变了，就用最新稳定内核发版。内核没变且
    # 代码没变才跳过。app-only 更新时 version_name 与 tag 不变，发布步骤用
    # --clobber 覆盖资产，version_code 递增保证应用内更新检查能发现。
    if latest_core == published_core and not app_changed:
        print(f"Core {latest_core} already published from this commit; nothing to do")
        return {}
    return {"core": latest_core, "version_code": code + 1, "app_version": latest_core}


if __name__ == "__main__":
    properties = Path("gradle.properties").read_text(encoding="utf-8").splitlines()
    settings = dict(line.split("=", 1) for line in properties if line.startswith("f"))
    outputs = plan(os.environ["GITHUB_REPOSITORY"], os.environ["GH_TOKEN"], settings,
                   os.environ.get("GITHUB_SHA"))
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as target:
        for name, value in outputs.items():
            print(f"{name}={value}", file=target)

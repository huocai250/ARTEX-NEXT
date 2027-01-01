#!/usr/bin/env python3
"""Build ARTEX-NEXT's read-only public vulnerability corpus from official/public feeds.

Sources:
  * NIST NVD CVE API 2.0 yearly JSON feeds (2023, 2024, 2025).
  * nomi-sec/PoC-in-GitHub metadata archive.

The output is an index of source records, not a claim that every upstream PoC
was audited, executed, or works against a particular target. The build is
deterministic for a fixed source snapshot and selects 20,000 usable NVD records
from each year (60,000 total) spread evenly across that year's ordered records.
"""
from __future__ import annotations

import argparse
import datetime as dt
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import tarfile
import urllib.parse
import urllib.request
from pathlib import Path

YEARS = (2023, 2024, 2025)
NVD_PER_YEAR = 20000
POC_ARCHIVE = "https://codeload.github.com/nomi-sec/PoC-in-GitHub/tar.gz/refs/heads/master"
USER_AGENT = "ARTEX-NEXT-corpus-builder/1.0"
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
CWE_RE = re.compile(r"^CWE-[0-9]{1,5}$")
CVE_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")


def log(message: str) -> None:
    print(message, flush=True)


def download(url: str, destination: Path) -> None:
    if destination.exists() and destination.stat().st_size > 0:
        return
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".part")
    log(f"download {url}")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=180) as response, temporary.open("wb") as out:
        shutil.copyfileobj(response, out, length=1 << 20)
    os.replace(temporary, destination)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def clean(value: object, *, multiline: bool = True) -> str:
    if not isinstance(value, str):
        return ""
    value = value.replace("\r\n", "\n").replace("\r", "\n")
    value = CONTROL.sub("", value)
    if not multiline:
        value = re.sub(r"\s+", " ", value)
    return value.strip()


def clip(value: str, max_bytes: int) -> str:
    encoded = value.encode("utf-8")
    if len(encoded) <= max_bytes:
        return value
    return encoded[:max_bytes].decode("utf-8", "ignore").rstrip()


def valid_reference(value: object) -> str | None:
    value = clean(value, multiline=False)
    if not value or len(value.encode("utf-8")) > 2048:
        return None
    try:
        parsed = urllib.parse.urlsplit(value)
    except ValueError:
        return None
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
        return None
    return value


def nvd_sources(cache: Path) -> tuple[list[tuple[Path, str]], list[dict]]:
    sources: list[tuple[Path, str]] = []
    manifest = []
    for year in YEARS:
        url = f"https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.gz"
        path = cache / "nvd" / f"nvdcve-2.0-{year}.json.gz"
        download(url, path)
        sources.append((path, url))
        manifest.append({"year": year, "url": url, "bytes": path.stat().st_size, "sha256": sha256_file(path)})
    return sources, manifest


def ensure_poc_sources(cache: Path) -> tuple[Path, Path, str]:
    archive = cache / "poc-in-github.tar.gz"
    download(POC_ARCHIVE, archive)
    root = cache / "poc-in-github"
    if not any(root.rglob("*.json")):
        log("extract PoC-in-GitHub metadata archive")
        root.mkdir(parents=True, exist_ok=True)
        with tarfile.open(archive, "r:gz") as tar:
            tar.extractall(root, filter="data")
    return archive, root, sha256_file(archive)


def knowledge_from_nvd(cve: dict, year: int, retrieved: str) -> dict | None:
    cid = str(cve.get("id", "")).strip().upper()
    if not CVE_RE.fullmatch(cid):
        return None
    if str(cve.get("vulnStatus", "")).lower() == "rejected":
        return None
    desc = next((clean(x.get("value")) for x in (cve.get("descriptions") or []) if x.get("lang") == "en"), "")
    if not desc or desc.startswith("Rejected reason:"):
        return None
    summary = clip(desc, 4096)
    title = clip(f"{cid} · {clean(summary, multiline=False)}", 250)

    weaknesses: list[str] = []
    for weakness in cve.get("weaknesses") or []:
        for item in weakness.get("description") or []:
            if item.get("lang") != "en":
                continue
            value = str(item.get("value", "")).strip().upper()
            if CWE_RE.fullmatch(value) and value not in weaknesses:
                weaknesses.append(value)
    primary_cwe = next((w for w in weaknesses if w != "CWE-20"), weaknesses[0] if weaknesses else "")

    cpes: list[str] = []
    ranges: list[str] = []
    vendor = product = ""
    for config in cve.get("configurations") or []:
        for node in config.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                if not match.get("vulnerable"):
                    continue
                criteria = clean(match.get("criteria"), multiline=False)
                if not criteria.startswith("cpe:2.3:") or criteria in cpes:
                    continue
                cpes.append(criteria)
                parts = criteria.split(":")
                if not vendor and len(parts) > 4:
                    vendor = clean(parts[3], multiline=False)
                    product = clean(parts[4], multiline=False)
                bounds = [f"{key}={clean(match.get(key), multiline=False)}" for key in (
                    "versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding") if match.get(key)]
                ranges.append(criteria + ((" [" + ", ".join(bounds) + "]") if bounds else ""))

    cvss = ""
    for metric_name in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        metrics = (cve.get("metrics") or {}).get(metric_name) or []
        if not metrics:
            continue
        primary = next((m for m in metrics if m.get("type") == "Primary"), metrics[0])
        data = primary.get("cvssData") or {}
        severity = data.get("baseSeverity") or primary.get("baseSeverity") or ""
        cvss = f"{metric_name}: score={data.get('baseScore', 'unknown')} severity={severity} vector={data.get('vectorString', '')}".strip()
        break

    body_parts = [
        "来源：NIST NVD CVE API 2.0 官方年度数据源。以下为上游结构化描述与元数据，不代表已在任何目标上复现。",
        "", "## 官方描述（英文原文）", "", desc,
        "", "## 结构化元数据",
        f"- CVE: {cid}",
        f"- 发布时间: {clean(cve.get('published'), multiline=False)}",
        f"- 最后修改: {clean(cve.get('lastModified'), multiline=False)}",
        f"- NVD 状态: {clean(cve.get('vulnStatus'), multiline=False)}",
        f"- CWE: {', '.join(weaknesses) if weaknesses else '未给出可用的 CWE 编号'}",
        f"- CVSS: {cvss or '上游未给出可解析的评分'}",
    ]
    if ranges:
        body_parts += ["", "## 受影响的 CPE 配置（上游原始约束）", ""]
        body_parts += [f"- {clip(item, 1500)}" for item in ranges[:24]]
        if len(ranges) > 24:
            body_parts.append(f"- 其余 {len(ranges) - 24} 条配置请查阅 NVD 原始记录。")
    body_parts += ["", "## 使用边界", "", "这些字段描述的是上游披露。验证前仍需核对目标产品、版本、配置、鉴权前提与补丁状态；NVD 描述本身不是可复现证据。"]
    body = clip(clean("\n".join(body_parts)), 256 << 10)

    references: list[str] = []
    for reference in cve.get("references") or []:
        url = valid_reference(reference.get("url"))
        if url and url not in references:
            references.append(url)
        if len(references) >= 16:
            break

    component = "general"
    if vendor and vendor not in ("*", "-") and product not in ("*", "-"):
        component = clip(clean(f"{vendor}/{product}", multiline=False), 128) or "general"
    tags = ["nvd", "cve", f"cve-{year}"]
    if primary_cwe:
        tags.append(primary_cwe.lower())
    if cvss:
        severity_match = re.search(r"severity=([A-Za-z]+)", cvss)
        if severity_match:
            tags.append("severity-" + severity_match.group(1).lower())
    entry = {
        "id": "nvd-" + cid.lower(),
        "title": title or cid,
        "category": "vulnerability",
        "component": component,
        "tags": tags,
        "summary": summary,
        "body": body,
        "references": references,
        "source": f"NIST NVD CVE API 2.0 feed {year}, retrieved {retrieved}",
    }
    if primary_cwe:
        entry["cwe"] = primary_cwe
    return entry


def build_knowledge(sources: list[tuple[Path, str]], retrieved: str) -> tuple[list[dict], list[dict]]:
    entries: list[dict] = []
    feed_meta = []
    for path, _url in sources:
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            feed = json.load(handle)
        year = int(re.search(r"(20[0-9]{2})", path.name).group(1))
        usable = []
        for wrapper in feed.get("vulnerabilities") or []:
            cve = wrapper.get("cve") or {}
            candidate = knowledge_from_nvd(cve, year, retrieved)
            if candidate is not None:
                usable.append(candidate)
        usable.sort(key=lambda item: item["id"])
        count = min(NVD_PER_YEAR, len(usable))
        selected = [usable[(i * len(usable)) // count] for i in range(count)]
        log(f"NVD {year}: usable={len(usable)}, selected={len(selected)}")
        entries.extend(selected)
        feed_meta.append({"year": year, "feed_timestamp": feed.get("timestamp", ""), "usable": len(usable), "selected": len(selected)})
    entries.sort(key=lambda item: item["id"])
    return entries, feed_meta


def build_pocs(root: Path, retrieved: str) -> tuple[list[dict], int]:
    entries: list[dict] = []
    seen: set[str] = set()
    source_files = sorted(root.rglob("*.json"))
    for path in source_files:
        cve = path.stem.upper()
        if not CVE_RE.fullmatch(cve):
            continue
        try:
            repos = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            continue
        if not isinstance(repos, list):
            continue
        year = cve.split("-")[1]
        for repo in repos:
            if not isinstance(repo, dict):
                continue
            repo_id = repo.get("id")
            url = valid_reference(repo.get("html_url"))
            full_name = clean(repo.get("full_name"), multiline=False)
            if not isinstance(repo_id, int) or repo_id <= 0 or not url or not full_name:
                continue
            entry_id = f"pocgh-{repo_id}-{cve.lower()}"
            if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{1,95}", entry_id) or entry_id in seen:
                continue
            seen.add(entry_id)
            description = clean(repo.get("description"), multiline=False)
            summary = clip(
                f"{cve} 的公开 PoC 仓库索引：{full_name}。" +
                (f" 上游描述：{description}" if description else " 上游未提供仓库描述。") +
                " 这里仅收录 GitHub 元数据，代码未经 ARTEX 审计或执行。",
                4096,
            )
            topics = []
            for topic in repo.get("topics") or []:
                topic = clean(topic, multiline=False).lower()
                if topic and len(topic.encode("utf-8")) <= 64 and topic not in topics:
                    topics.append(topic)
                if len(topics) >= 16:
                    break
            tags = ["public-poc", "poc-in-github", "poc-index", f"cve-{year}"] + topics
            verification = "\n".join([
                "类型：PoC-in-GitHub 上游仓库元数据索引（不是已核验、可直接执行的 ARTEX 配方）。",
                f"- CVE: {cve}",
                f"- 上游仓库: {full_name}",
                f"- 仓库地址: {url}",
                f"- 上游描述: {description or '（未提供）'}",
                f"- 主题: {', '.join(topics) if topics else '（未提供）'}",
                f"- 快照星标/复刻: {int(repo.get('stargazers_count') or 0)}/{int(repo.get('forks_count') or 0)}",
                f"- 上游创建时间: {clean(repo.get('created_at'), multiline=False) or '（未知）'}",
                f"- 上游最后推送时间: {clean(repo.get('pushed_at'), multiline=False) or '（未知）'}",
                "",
                "安全核验流程（通用，不是针对该 CVE 的成功利用说明）：",
                "1. 仅在明确授权的测试范围内打开上游仓库，先阅读许可证、README 与源码；不要把仓库存在或星标数当作可利用证据。",
                "2. 对照 NVD/厂商公告核实受影响产品、版本、配置与鉴权前提；注意上游仓库可能是检测脚本、复现环境或仅部分实现。",
                "3. 在隔离环境审阅依赖与网络行为，优先选择无副作用的版本/配置检测；不要直接对生产或第三方目标运行未审计代码。",
                "4. 记录目标版本、请求/响应或状态差异、运行环境与失败条件；只有可重复的独立证据才可上报为确认结果。",
            ])
            refs = [url]
            metadata_url = f"https://github.com/nomi-sec/PoC-in-GitHub/blob/master/{year}/{cve}.json"
            if metadata_url not in refs:
                refs.append(metadata_url)
            entries.append({
                "id": entry_id,
                "title": clip(f"{cve} · {full_name}", 250),
                "cve": cve,
                "component": "github-public-poc",
                "tags": tags[:24],
                "summary": summary,
                "verification": clip(verification, 256 << 10),
                "prerequisites": [
                    "仅在明确授权且隔离的测试环境审阅并使用上游仓库",
                    "核对目标产品、版本、配置与漏洞公告是否匹配",
                ],
                "references": refs,
                "source": f"nomi-sec/PoC-in-GitHub metadata snapshot, retrieved {retrieved}",
            })
    entries.sort(key=lambda item: item["id"])
    return entries, len(source_files)


def write_snapshot(output: Path, knowledge: list[dict], pocs: list[dict]) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_suffix(output.suffix + ".tmp")
    snapshot = {"version": 1, "knowledge": knowledge, "poc": pocs}
    with temporary.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, compresslevel=9, mtime=0) as gz:
            with io.TextIOWrapper(gz, encoding="utf-8", newline="\n") as text:
                json.dump(snapshot, text, ensure_ascii=False, separators=(",", ":"))
    os.replace(temporary, output)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=Path(".cache/corpus-sources"))
    parser.add_argument("--output", type=Path, default=Path("next/public_corpus.json.gz"))
    parser.add_argument("--manifest", type=Path, default=Path("data/corpus/public-corpus-manifest.json"))
    args = parser.parse_args()
    cache = args.cache.resolve()
    retrieved = dt.datetime.now(dt.timezone.utc).date().isoformat()

    nvd_paths, nvd_manifest = nvd_sources(cache)
    knowledge, feed_meta = build_knowledge(nvd_paths, retrieved)
    poc_archive, poc_root, poc_archive_sha = ensure_poc_sources(cache)
    pocs, poc_source_files = build_pocs(poc_root, retrieved)
    if len(knowledge) < 50000 or len(pocs) < 30000:
        raise SystemExit(f"insufficient public records: knowledge={len(knowledge)} poc={len(pocs)}")

    write_snapshot(args.output, knowledge, pocs)
    manifest = {
        "schema": 1,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "snapshot": {
            "path": args.output.as_posix(),
            "bytes": args.output.stat().st_size,
            "sha256": sha256_file(args.output),
            "format": "gzip JSON corpusSnapshot v1",
        },
        "counts": {
            "knowledge": len(knowledge), "knowledge_target": 50000,
            "poc": len(pocs), "poc_target": 30000,
            "poc_source_files": poc_source_files,
        },
        "knowledge_selection": {
            "policy": "20,000 usable NVD records per year, evenly spaced through CVE-ID-sorted records",
            "feeds": feed_meta,
        },
        "sources": [
            {
                "name": "NIST NVD CVE API 2.0 JSON feeds", "homepage": "https://nvd.nist.gov/vuln/data-feeds",
                "files": nvd_manifest,
            },
            {
                "name": "nomi-sec/PoC-in-GitHub repository metadata", "homepage": "https://github.com/nomi-sec/PoC-in-GitHub",
                "archive_url": POC_ARCHIVE, "archive_bytes": poc_archive.stat().st_size,
                "archive_sha256": poc_archive_sha,
            },
        ],
        "notes": [
            "Knowledge entries are structured NVD descriptions and metadata, not independently reproduced exploit results.",
            "PoC entries index upstream GitHub repositories and metadata. Their code is not bundled, audited, or executed by this build.",
            "The catalog is read-only seed data embedded in ARTEX-NEXT; user imports remain in the separate writable corpus snapshot.",
        ],
    }
    args.manifest.parent.mkdir(parents=True, exist_ok=True)
    args.manifest.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    log(f"snapshot: {len(knowledge)} knowledge, {len(pocs)} PoCs, {args.output.stat().st_size} bytes")
    log(f"manifest: {args.manifest}")


if __name__ == "__main__":
    main()

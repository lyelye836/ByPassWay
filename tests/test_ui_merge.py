from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.skipif(shutil.which("node") is None, reason="node is required for JS behaviour test")
def test_merge_update_state_behaviour(tmp_path: Path) -> None:
    script = tmp_path / "check_merge.js"
    script.write_text(
        r'''
const fs = require("fs");
const src = fs.readFileSync(process.env.BW_APP_JS, "utf8");
const start = src.indexOf("function mergeUpdateState");
const end = src.indexOf("function applyState", start);
if (start < 0 || end < 0) {
  console.error("mergeUpdateState/applyState not found");
  process.exit(2);
}
eval(src.slice(start, end));
const eq = (actual, expected, label) => {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(label + ": got " + JSON.stringify(actual) + ", expected " + JSON.stringify(expected));
  }
};
const prev = { update: { state: "downloading", latest_version: "0.1.5", progress: 49 } };
eq(mergeUpdateState(prev, { update: { state: "downloading", latest_version: "0.1.5", progress: 41 } }).update.progress, 49, "max progress");
eq(mergeUpdateState(prev, { update: { state: "downloading", latest_version: "0.1.5", progress: 52 } }).update.progress, 52, "advance");
eq(mergeUpdateState(prev, { update: { state: "installing", latest_version: "0.1.5", progress: 100 } }).update.state, "installing", "installing");
eq(mergeUpdateState({ update: { state: "installing", latest_version: "0.1.5", progress: 100 } }, { update: { state: "downloading", latest_version: "0.1.5", progress: 0 } }).update.state, "installing", "no downgrade");
eq(mergeUpdateState(prev, { update: { state: "available", latest_version: "0.1.5", progress: 0 } }).update.state, "downloading", "stale available");
eq(mergeUpdateState(prev, { update: {} }).update.state, "downloading", "partial update keeps busy");
eq(mergeUpdateState(prev, { update: { state: "error", latest_version: "0.1.5", progress: 0 } }).update.state, "error", "error overrides");
eq(mergeUpdateState(prev, { update: { state: "downloading", latest_version: "0.1.6", progress: 5 } }).update.progress, 5, "new version");
eq(mergeUpdateState(prev, {}).update.progress, 49, "missing update keeps prev");
eq(mergeUpdateState({}, { update: { state: "available", latest_version: "0.1.5", progress: 0 } }).update.state, "available", "no prev");
console.log("merge_update_state_ok");
''',
        encoding="utf-8",
    )
    env = os.environ.copy()
    env["BW_APP_JS"] = str(ROOT / "src" / "bypassway" / "ui" / "app.js")
    node = shutil.which("node")
    res = subprocess.run([node, str(script)], capture_output=True, text=True, env=env, timeout=30)
    assert res.returncode == 0, res.stderr or res.stdout
    assert "merge_update_state_ok" in res.stdout

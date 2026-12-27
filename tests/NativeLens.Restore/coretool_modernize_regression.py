#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Windows integration gate for compiled Restore.CoreTool / PE Workbench / modernization.

Requires the actual DCC64-compiled NativeLens.Restore.CoreTool.exe. Generates inert
PE fixtures as test data; only starts CoreTool, NEVER starts a fixture PE.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from make_fixtures import generate


def need(ok: bool, why: str) -> None:
    if not ok:
        raise AssertionError(why)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test(coretool: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="nativelens-modernize-integration-") as temp:
        root = Path(temp)
        generate(root)
        original = root / "legacy.exe"
        old = sha(original.read_bytes())
        output = root / "edited.exe"
        plan = root / "workbench-plan.json"
        request = root / "request.json"
        checks = 0

        def invoke(steps: list[dict], ok: bool = True) -> dict:
            nonlocal checks
            request.write_text(json.dumps({
                "schema": "nativelens.restore.core/1", "source": str(original),
                "extra": "", "operations": steps}, ensure_ascii=False), encoding="utf-8")
            completed = subprocess.run([str(coretool), str(request)], timeout=90,
                                       capture_output=True, text=True, errors="replace")
            try:
                value = json.loads(completed.stdout)
            except json.JSONDecodeError as err:
                raise AssertionError(f"CoreTool did not return valid JSON: {completed.stdout[:600]} {completed.stderr[:300]}") from err
            need(value.get("ok") is ok, f"Unexpected status {value!r} / {completed.returncode}")
            need((completed.returncode == 0) is ok, f"Unexpected exit code {completed.returncode}")
            checks += 1
            return value

        inv = invoke([{"op": "workbench.inventory"}, {"op": "workbench.diff"},
                      {"op": "modernize.inventory"}, {"op": "modernize.profile", "name": "desktop"}])
        need(inv["workingSha256"] == old, "Inventory changed working image")
        need("dpi=permonitorv2" in inv["results"][3]["result"]["recipe"], "Modernize profile not wired")
        checks += 2
        edit = {"kind": "pe.field", "target": "coff.timestamp", "value": "0x01020304",
                "expectedSha256": old}
        p = invoke([{"op": "preview", **edit}])["results"][0]["result"]
        after1 = p["afterSha256"]
        need(after1 != old and p["beforeSha256"] == old, "Preview not a nonmutating edit")
        invoke([{"op": "stage", **edit}], ok=False)  # Confirmation gate
        invoke([{"op": "stage", **dict(edit, expectedSha256="0" * 64), "confirmed": True}], ok=False)
        staged = invoke([{"op": "stage", **edit, "confirmed": True}])
        need(staged["workingSha256"] == after1, "Stage differs from preview")
        # Every request starts a new session; a stale hash is only observable inside one request.
        invoke([{"op": "stage", **edit, "confirmed": True},
                {"op": "stage", **edit, "confirmed": True}], ok=False)  # stale hash
        checks += 2
        # A second operation must bind to the updated hash, not the source hash. Every request
        # starts a new session, so the dependent steps run inside one request.
        recipe = "risk-accepted=true\nnx=enable\nlarge-address=enable\nchecksum=true"
        modern = {"kind": "pe.modernize", "text": recipe, "expectedSha256": after1}
        stage_edit = {"op": "stage", **edit, "confirmed": True}
        r = invoke([stage_edit, {"op": "preview", **modern}])["results"][1]["result"]
        after2 = r["afterSha256"]
        need(after2 != after1 and r["beforeSha256"] == after1, "Modernization preview did not apply")
        invoke([stage_edit, {"op": "stage", **modern}], ok=False)
        staged = invoke([stage_edit, {"op": "stage", **modern, "confirmed": True},
                         {"op": "save.plan", "path": str(plan)},
                         {"op": "save.image", "path": str(output)}])
        need(staged["workingSha256"] == after2, "Working hash changed during save")
        need(sha(output.read_bytes()) == after2, "Saved image differs from preview")
        saved_plan = json.loads(plan.read_text(encoding="utf-8-sig"))
        need(saved_plan["schema"] == "nativelens.restore.plan/3", "Workbench plan schema incorrect")
        need(len(saved_plan["steps"]) == 2, "Plan lost a staged step")
        checks += 5
        # No step in an integration request is allowed to modify the original image.
        need(sha(original.read_bytes()) == old, "Original image changed on disk")
        replay = invoke([{"op": "load.plan", "path": str(plan)}])
        need(replay["workingSha256"] == after2, "Plan replay not byte-identical")
        undone = invoke([{"op": "load.plan", "path": str(plan)}, {"op": "undo"}])
        need(undone["workingSha256"] == after1, "Undo did not reverse the last edit")
        reset = invoke([{"op": "load.plan", "path": str(plan)}, {"op": "reset"}])
        need(reset["workingSha256"] == old, "Reset did not restore original image")
        invoke([{"op": "load.plan", "path": str(plan)},
                {"op": "save.image", "path": str(output)}], ok=False)
        # A replay on a different source must never silently stage changes.
        other = root / "legacy32.exe"
        request.write_text(json.dumps({"schema": "nativelens.restore.core/1", "source": str(other),
                                       "extra": "", "operations": [{"op": "load.plan", "path": str(plan)}]}), encoding="utf-8")
        proc = subprocess.run([str(coretool), str(request)], capture_output=True,
                              text=True, timeout=90, errors="replace")
        need(proc.returncode != 0 and json.loads(proc.stdout).get("ok") is False,
             "Plan replay was not bound to the source")
        checks += 5
        print(f"PASS CoreTool DCC64 integration: {checks} checks (inventory, preview, confirm, hash, stage, plan, save, undo, reset).")
        print("No PE fixture was executed.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("coretool", type=Path, help="DCC64-compiled NativeLens.Restore.CoreTool.exe")
    args = parser.parse_args()
    if not args.coretool.is_file():
        parser.error("The compiled CoreTool executable is required")
    test(args.coretool.resolve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Safe diagnostics for the reviewed inventory fixture and its simulation."""

import re

from .test_profiles import BASELINE_SNAPSHOT, CORRECTED_SNAPSHOT
from .workspace import clip_utf8

TEST_NAME = r"test_[a-z_]+"
TEST_LINE = re.compile(rf"{TEST_NAME} \(test_inventory\.InventoryTests\.{TEST_NAME}\) \.\.\. (?:ok|FAIL|ERROR)")
FAIL_LINE = re.compile(rf"(?:FAIL|ERROR): {TEST_NAME} \(test_inventory\.InventoryTests\.{TEST_NAME}\)")
TRACE_LINE = re.compile(rf'\s*File ".*[\\/]test_inventory\.py", line (\d{{1,3}}), in ({TEST_NAME})')
RUN_LINE = re.compile(r"Ran (\d{1,3}) tests? in \d+(?:\.\d+)?s")
FAIL_SUMMARY = re.compile(r"FAILED \(((?:failures|errors)=\d{1,3}(?:, (?:failures|errors)=\d{1,3})?)\)")
ASSERTIONS = {
    "AssertionError: 0 != 5", "AssertionError: 2 != 0",
    "AssertionError: 'paper: order 0' != 'paper: order 5'",
}


def unittest_result(worker_result, limit):
    state = {
        "timeout": "timed_out", "timed_out": "timed_out", "cancelled": "cancelled",
        "output_limit": "output_limit", "worker_error": "error",
    }.get(worker_result.state, "error")
    counts = {"tests_run": None, "failures": None, "errors": None}
    selected = []
    summary = None
    for line in worker_result.output.decode("utf-8", errors="replace").splitlines():
        if TEST_LINE.fullmatch(line) or FAIL_LINE.fullmatch(line) or line in ASSERTIONS:
            selected.append(line)
        elif match := TRACE_LINE.fullmatch(line):
            selected.append(f"test_inventory.py:{match[1]} in {match[2]}")
        elif match := RUN_LINE.fullmatch(line):
            counts["tests_run"] = int(match[1])
            selected.append(line)
        elif line == "OK":
            summary = "passed"
            counts.update(failures=0, errors=0)
            selected.append(line)
        elif match := FAIL_SUMMARY.fullmatch(line):
            summary = "failed"
            results = dict(part.split("=") for part in match[1].split(", "))
            counts.update(failures=int(results.get("failures", 0)), errors=int(results.get("errors", 0)))
            selected.append(line)
    if worker_result.state == "completed" and not worker_result.output_truncated and counts["tests_run"] == 3:
        if summary == "passed" and worker_result.exit_code == 0:
            state = "passed"
        elif summary == "failed" and worker_result.exit_code == 1 and (counts["failures"] or counts["errors"]):
            state = "failed"
    output, clipped = clip_utf8("\n".join(selected), limit)
    return {"state": state, "exit_code": worker_result.exit_code, "output": output,
            "output_truncated": clipped or worker_result.output_truncated, **counts}


def simulated_result(snapshot, cancel):
    outcome = {"exit_code": None, "output_truncated": False, "errors": None,
               "tests_run": None, "failures": None, "output": ""}
    if cancel.is_set():
        return outcome | {"state": "cancelled"}
    if snapshot == BASELINE_SNAPSHOT:
        return outcome | {"state": "failed", "tests_run": 3, "failures": 3, "errors": 0,
                          "output": "Simulation only. Expected inventory failure in test_inventory.py:11, 0 != 5."}
    if snapshot == CORRECTED_SNAPSHOT:
        return outcome | {"state": "passed", "tests_run": 3, "failures": 0, "errors": 0,
                          "output": "Simulation only. Expected 3 passing inventory tests."}
    return outcome | {"state": "unsupported", "output": "Simulation only. No canned result for this snapshot."}

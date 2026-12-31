"""The comparison of `lab/residue.py` between plain `ssh` and the tool: what it counts as a difference. No container."""

from __future__ import annotations

import residue


def run(procs: list[str]) -> residue.Run:
    return residue.Run(tool="x", end="exit", procs=procs)


def test_a_second_leftover_process_of_the_same_name_is_noticed():
    one = ["left root sleep N"]
    two = ["left root sleep N", "left root sleep N"]
    assert residue.compare(run(one), run(one))["processes"] == []
    assert residue.compare(run(two), run(two))["processes"] == []
    # Null control: the same name once on one side and twice on the other is a difference, in both directions.
    assert len(residue.compare(run(one), run(two))["processes"]) == 1
    assert len(residue.compare(run(two), run(one))["processes"]) == 1


def test_a_process_that_only_one_side_leaves_is_still_a_difference():
    assert residue.compare(run([]), run(["left root sleep N"]))["processes"] == ["left root sleep N: ssh no, shld yes"]
    assert residue.compare(run(["gone root sh N"]), run([]))["processes"] == ["gone root sh N: ssh yes, shld no"]

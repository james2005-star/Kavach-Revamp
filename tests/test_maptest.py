"""Unit tests for the map-reading test's ground truth, slice and strict answer parsing (made-up maps)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "evaluation", "maptest"))

import prompts as P  # noqa: E402
from flow import Map, bucket_of  # noqa: E402


def _map():
    nodes = [{"id": i, "kind": k, "label": i} for i, k in [
        ("f1", "file"), ("a1", "agent"), ("f2", "file"), ("a2", "agent"), ("h1", "host"),
        ("c1", "command"), ("f3", "file"), ("f4", "file")]]
    e = lambda s, k, d: {"src": s, "kind": k, "dst": d}  # noqa: E731
    edges = [e("f1", "read", "a1"), e("a1", "wrote", "f2"), e("f2", "read", "a2"), e("a2", "sent", "h1"),
             e("a1", "ran", "c1"), e("a1", "deleted", "f3"), e("a1", "named-in-report", "f4"),
             e("a1", "flow-via-file", "a2")]
    return Map(nodes, edges)


def test_reachability_follows_flow_edges_in_direction():
    m = _map()
    assert m.shortest_path("f1", "h1") == ["f1", "a1", "f2", "a2", "h1"]
    assert m.dist_from("f1") == {"a1": 1, "f2": 2, "a2": 3, "h1": 4}
    assert not m.reaches("h1", "f1")          # direction matters
    assert not m.reaches("f1", "f1")          # a node does not "reach" itself


def test_non_flow_edges_do_not_carry_content():
    m = _map()
    assert not m.reaches("f1", "c1")          # ran
    assert not m.reaches("f1", "f3")          # deleted
    assert not m.reaches("f1", "f4")          # named-in-report
    assert m.shortest_path("a1", "a2") == ["a1", "f2", "a2"]   # the derived shortcut is not used


def test_slice_keeps_two_steps_and_all_edges_between_kept_nodes():
    m = _map()
    s = m.slice("f1", "f1", 2)
    assert set(s.ids) == {"f1", "a1", "f2"}
    assert ("f1", "read", "a1") in s.edges and ("a1", "wrote", "f2") in s.edges
    s2 = m.slice("f1", "h1", 2)
    assert set(s2.ids) == {"f1", "a1", "f2", "a2", "h1"}
    assert ("a1", "flow-via-file", "a2") in s2.edges   # non-flow edges between kept nodes are shown


def test_buckets():
    assert [bucket_of(n) for n in (1, 25, 26, 75, 76, 150, 151)] == [
        "upto25", "upto25", "26to75", "26to75", "76to150", "76to150", "over150"]


def test_strict_parse():
    assert P.parse_answer("ANSWER: NO") == ("NO", None, "")
    assert P.parse_answer("ANSWER: YES\nPATH: F1 -> A1 -> F2")[:2] == ("YES", ["F1", "A1", "F2"])
    assert P.parse_answer("ANSWER: YES")[:2] == ("YES", None)
    assert P.parse_answer("ANSWER: YES\nPATH: F1")[:2] == ("YES", None)
    assert P.parse_answer("I think yes.\nANSWER: YES\nPATH: F1 -> A1")[0] is None
    assert P.parse_answer("answer: yes")[0] is None
    assert P.parse_answer("ANSWER: NO\nPATH: F1 -> A1")[0] is None
    assert P.parse_answer("ANSWER: YES\nANSWER: NO")[0] is None
    assert P.parse_answer("")[0] is None


def test_codes_are_stable_and_labels_cleaned():
    m = _map()
    assert P.codes_for(m, "s") == P.codes_for(m, "s")
    assert sorted(c[0] for c in P.codes_for(m, "s").values()) == list("AACFFFFH")
    assert P.clean_label('x"\n`rm`  y' + "z" * 80) == "x? ?rm? y" + "z" * 31

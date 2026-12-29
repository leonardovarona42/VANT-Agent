from vant.modules.collectors.fim import FIMCollector


def make_collector(tmp_path, root, **policy):
    cfg = {"fim": {"enabled": True, "paths": [str(root)], "recursive": True, **policy}}
    return FIMCollector(cfg, {"state_dir": str(tmp_path / "state"), "fim_interval_seconds": 0})


def test_fim_baselines_and_detects_modification(tmp_path):
    root = tmp_path / "monitored"
    root.mkdir()
    target = root / "critical.conf"
    target.write_text("one", encoding="utf-8")
    collector = make_collector(tmp_path, root, baseline_quiet=True)
    assert collector.collect() == []
    target.write_text("two", encoding="utf-8")
    events = collector.collect()
    assert len(events) == 1
    assert events[0]["event_category"] == "fim.file.modified"
    assert events[0]["severity"] == "high"


def test_fim_detects_deletion_only_inside_configured_scope(tmp_path):
    root = tmp_path / "monitored"
    root.mkdir()
    target = root / "critical.conf"
    target.write_text("one", encoding="utf-8")
    collector = make_collector(tmp_path, root)
    collector.collect()
    target.unlink()
    outside = tmp_path / "outside.conf"
    outside.write_text("safe", encoding="utf-8")
    events = collector.collect()
    assert any(event["event_category"] == "fim.file.deleted" for event in events)
    assert all(str(outside) not in event["message"] for event in events)


def test_fim_skips_symlinks_and_excluded_paths(tmp_path):
    root = tmp_path / "monitored"
    root.mkdir()
    (root / "keep.conf").write_text("ok", encoding="utf-8")
    (root / "secret.tmp").write_text("ignore", encoding="utf-8")
    link = root / "linked.conf"
    try:
        link.symlink_to(root / "keep.conf")
    except OSError:
        return
    collector = make_collector(tmp_path, root, exclude=["secret.tmp"], baseline_quiet=True)
    assert collector.collect() == []
    assert str((root / "secret.tmp").resolve()) not in collector.state
    assert str(link) not in collector.state


def test_fim_bounds_files_per_cycle(tmp_path):
    root = tmp_path / "monitored"
    root.mkdir()
    for index in range(20):
        (root / f"{index}.conf").write_text(str(index), encoding="utf-8")
    collector = make_collector(tmp_path, root, max_files_per_cycle=3, baseline_quiet=True)
    collector.collect()
    assert len(collector.state) <= 3


def test_fim_state_is_outside_repository_and_persistent(tmp_path):
    root = tmp_path / "monitored"
    root.mkdir()
    (root / "a.conf").write_text("a", encoding="utf-8")
    state = tmp_path / "state"
    collector = FIMCollector({"fim": {"enabled": True, "paths": [str(root)], "baseline_quiet": True}},
                             {"state_dir": str(state)})
    collector.collect()
    assert (state / "fim_state.json").exists()
    restored = FIMCollector({"fim": {"enabled": True, "paths": [str(root)], "baseline_quiet": True}},
                            {"state_dir": str(state)})
    assert restored.state == collector.state


def test_fim_accepts_direct_collector_config(tmp_path):
    root = tmp_path / "direct"
    root.mkdir()
    (root / "x.conf").write_text("baseline", encoding="utf-8")
    collector = FIMCollector(
        {"enabled": True, "paths": [str(root)], "baseline_quiet": True},
        {"state_dir": str(tmp_path / "state")},
    )
    assert collector.collect() == []
    assert collector.state

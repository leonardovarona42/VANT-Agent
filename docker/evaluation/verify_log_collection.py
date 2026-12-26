import time

from vant.modules.collectors.file_log import FileLogCollector


log_path = "/logs/events.jsonl"
collector = FileLogCollector(
    {
        "items": [
            {
                "path": log_path,
                "type": "file",
                "start_position": "beginning",
                "max_lines_per_cycle": 100,
                "source_name": "sample-auth-service",
            }
        ]
    },
    {"host_name": "vant-agent-evaluation"},
)

deadline = time.monotonic() + 15
while time.monotonic() < deadline:
    events = collector.collect()
    if events:
        event = events[0]
        assert event["source_name"] == "sample-auth-service"
        assert event["host_name"] == "vant-agent-evaluation"
        assert event["raw_payload"]["event_type"] == "auth"
        assert event["message"]
        print(f"Collected {len(events)} event(s) from sample-log-source")
        break
    time.sleep(0.5)
else:
    raise SystemExit(f"No events collected from {log_path} before timeout")

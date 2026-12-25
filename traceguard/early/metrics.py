"""Common definitions for the private trace audit and the public replay."""

from statistics import mean, median, stdev


def stats(values):
    values = list(values)
    if not values:
        return {"n": 0}
    return dict(
        n=len(values),
        mean=round(mean(values), 5),
        median=round(median(values), 5),
        sd=round(stdev(values), 5) if len(values) > 1 else None,
        min=min(values),
        max=max(values),
    )


def first_signals(rows, receipts):
    first = {}

    def add(key, t, alert):
        if alert:
            first[key] = min(t, first.get(key, t))

    for a in receipts:
        p = a["prediction"]
        add("host", a["receipt_qpc"], p["comparison"]["forest"] >= 0.5)
        add("host_checked", a["receipt_qpc"], p["quality"]["checked"])
    for row in rows:
        t = row["published"]
        add("local_raw", t, row["score"] >= 0.5)
        add("early", t, row["alert"])
        for limit in (2, 4):
            add("suffix" + str(limit), t, not row["verified"] and row["features"][15] >= limit)
    return first


def assess(local, host, timing, frequency):
    first = first_signals(local, host)
    result = dict(alerts=sorted(first))
    if timing:
        begin, end = timing

        def ms(t):
            return round(t * 1000 / frequency, 5)

        result.update(
            duration_ms=ms(end - begin),
            timely=sorted(k for k, t in first.items() if begin <= t < end),
            latency_ms={k: ms(t - begin) for k, t in first.items()},
        )
        if "early" in first:
            r = next(r for r in local if r["alert"])
            result.update(
                evidence_ms=ms(r["completed"] - begin),
                delivery_ms=ms(r["received"] - r["completed"]),
                evaluation_ms=ms(r["decided"] - r["received"]),
                logging_ms=ms(r["published"] - r["decided"]),
            )
    return result


def summarize(plan, sessions):
    """The unit of detection is a process, the unit of pairing is a session."""
    metrics = {}
    for method in plan["methods"]:

        def counts(names, field="alerts"):
            return {k: sum(method in s["cases"][k][field] for s in sessions) for k in names}

        normal = counts(plan["controls"])
        challenge = counts(plan["challenge"])
        detects = counts(plan["simulations"])
        on_time = counts(plan["simulations"], "timely")
        latency = {
            k: stats(
                s["cases"][k]["latency_ms"][method] for s in sessions if method in s["cases"][k]["alerts"]
            )
            for k in plan["simulations"]
        }
        metrics[method] = dict(
            false_alarms=normal,
            total_fp=sum(normal.values()),
            challenge=challenge,
            total_challenge=sum(challenge.values()),
            detected=detects,
            total_tp=sum(detects.values()),
            timely=on_time,
            total_timely=sum(on_time.values()),
            latency_ms=latency,
        )
    timing = {}
    for name in plan["simulations"]:
        timing[name] = {
            key: stats(s["cases"][name][key] for s in sessions if key in s["cases"][name])
            for key in ("duration_ms", "evidence_ms", "delivery_ms", "evaluation_ms", "logging_ms")
        }
    saved = {k: [s["modes"][k]["saved"] for s in sessions] for k in plan["modes"]}
    pace = {
        k: dict(
            total=sum(v),
            files=stats(v),
            stops=sum(s["modes"][k]["stopped"] for s in sessions),
            partial=sum(s["modes"][k]["partial"] for s in sessions),
            stop_ms=stats(s["modes"][k]["receipt_to_stop_ms"] for s in sessions if s["modes"][k]["stopped"]),
        )
        for k, v in saved.items()
    }
    fast = {}
    for mode in ("observe-32", "respond-32", "observe-128", "respond-128"):
        rows = [s["cooperative"][mode] for s in sessions]
        fast[mode] = dict(
            total=sum(r["saved"] for r in rows),
            files=stats(r["saved"] for r in rows),
            receipts=sum(r["receipt_ms"] is not None for r in rows),
            signals=sum(r["signalled"] for r in rows),
            latency_ms=stats(r["receipt_ms"] for r in rows if r["receipt_ms"] is not None),
        )
    resources = {
        k: stats(s[k] for s in sessions)
        for k in (
            "elapsed_ms",
            "baseline_ms",
            "monitored_ms",
            "collector_cpu_ms",
            "collector_peak_bytes",
        )
    }
    resources["overhead_pct"] = stats(
        round(100 * (s["monitored_ms"] / s["baseline_ms"] - 1), 5) for s in sessions
    )
    resources["collector_cpu_pct_of_core"] = stats(
        round(100 * s["collector_cpu_ms"] / s["elapsed_ms"], 5) for s in sessions
    )
    result = dict(
        n=len(sessions),
        methods=metrics,
        timing=timing,
        paced=pace,
        cooperative=fast,
        resources=resources,
        local_scores=sum(s["local_scores"] for s in sessions),
        watcher_errors=sum(s["watcher_errors"] for s in sessions),
        events_lost=sum(s["events_lost"] for s in sessions),
    )
    # Only the full raw audit contains the additional acquisition arm.
    if "F" in plan["modes"]:
        delta = [e - f for f, e in zip(saved["F"], saved["E"])]
        baseline, early = metrics["host_checked"], metrics["early"]
        primary = (
            early["total_timely"] > baseline["total_timely"]
            and early["total_fp"] <= baseline["total_fp"]
            and all(early["detected"][k] >= baseline["detected"][k] for k in plan["simulations"])
            and all(early["challenge"][k] >= baseline["challenge"][k] for k in plan["challenge"])
            and median(delta) > 0
        )
        resources.update({k: stats(s[k] for s in sessions) for k in ("host_cpu_ms", "host_peak_bytes")})
        result.update(
            paired_delta=delta,
            change=stats(delta),
            primary=primary,
            host_windows=sum(s["scored_windows"] for s in sessions),
        )
    return result

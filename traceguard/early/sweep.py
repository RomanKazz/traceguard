"""Exploratory rolling-window sensitivity on the *earlier* comparison set."""

from .portable import PROJECT, DATA, SOURCE
from .replay import confirmed, candidates, scores
from ..collection_v2 import digest
from ..live_ai import atomic_json
from ..native_suite import load
from ..study.models import frozen, require

DEST = PROJECT / "experiments/early_sweep.json"
WIDTHS = (50, 100, 250, 500, 1000, 2000)


def run(verify=False):
    forest = frozen(PROJECT, SOURCE)[0]["forest"]
    cases = load(SOURCE / "report.json")["cases"]
    require(len(cases) == 39 and sum(t["simulation"] for t in cases) == 12, "Unexpected development set")
    histories = {}
    groups = {}
    for trial in cases:
        g = trial["group"]
        if g not in groups:
            groups[g] = confirmed(DATA / g)
        events, frequency = groups[g]
        processes = [history for (pid, _), history in events.items() if pid == trial["pid"]]
        require(len(processes) == 1, "Unknown or ambiguous process in " + trial["scenario"])
        key = (g, trial["pid"])
        require(key not in histories, "Repeated process")
        histories[key] = (processes[0], frequency)
    result = []
    for width in WIDTHS:
        alerts = []
        for trial in cases:
            history, hz = histories[trial["group"], trial["pid"]]
            x = [v for _, v in candidates(history, hz, width)]
            alerts.append(max(scores(forest, x), default=0) >= 0.5)
        tp = sum(a and t["simulation"] for a, t in zip(alerts, cases))
        fp = sum(alerts) - tp
        result.append(
            dict(
                window_ms=width,
                detections=tp,
                false_alarms=fp,
                slow=sum(a and t["scenario"] == "simulation-paced" for a, t in zip(alerts, cases)),
            )
        )
    data = dict(
        development_sessions=len(groups),
        positive=12,
        negative=27,
        source=digest(SOURCE / "report.json"),
        raw_forest=result,
    )
    if verify:
        require(load(DEST) == data, "Development sensitivity differs")
    else:
        atomic_json(DEST, data)
    print(result)
    return data

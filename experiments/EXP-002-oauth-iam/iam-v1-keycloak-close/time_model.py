"""Integer-second projection only. No issuing, manipulating or submitting credentials."""

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def project(start, joined, own, sso, policy):
    # DefaultRefreshTokenProvider.getExpiration, online, no remember-me.
    return min(
        own + policy["idle"],
        sso + policy["idle"],
        joined + policy["maximum"],
        start + policy["maximum"],
    )


def model():
    planned = json.loads((HERE / "timing.json").read_bytes())
    target = planned["target"]
    assert target == {"at": 300, "idle": 604800, "maximum": 2592000}
    # Use a non-zero epoch well beyond the 32-bit millisecond range.
    t = 1_800_000_000
    cases = {}
    for label, times in (("target", target), ("diagnostic", planned["diagnostic"])):
        gap, cap = times["idle"], times["maximum"]
        issued = project(t, t, t, t, times)
        rolled = project(t, t, t + gap - 1, t + gap - 1, times)
        neighbour = project(t, t, t, t + gap - 1, times)
        late = project(t, t + cap - 10, t + cap - 9, t + cap - 9, times)
        assert issued == neighbour == t + gap and late == t + cap
        assert rolled == t + min(2 * gap - 1, cap)
        cases[label] = dict(
            initial_exp_s=issued - t,
            neighbour_active_exp_s=neighbour - t,
            renewed_at_s=gap - 1,
            renewed_exp_s=rolled - t,
            late_join_s=cap - 10,
            late_client_remaining_at_join_s=late - (t + cap - 10),
        )
    # Every six hours until the stated 30-day maximum. This is not a wall-clock test.
    until = project(t, t, t, t, target)
    results = []
    for hours in range(6, 721, 6):
        current = t + 3600 * hours
        if current >= until:
            assert hours == 720
            break
        until = project(t, t, current, current, target)
        results.append((hours, until - current))
    assert len(results) == 119 and results[3] == (24, 604800)
    assert results[4] == (30, 604800) and results[-1] == (714, 21600)
    return dict(
        type="arithmetic only, no elapsed-time or session-store evidence",
        anchors=["ISSUE", "SESSION", "REALM", "CLOCK", "CHECK", "EXP"],
        examples=cases,
        regular={
            "period_hours": 6,
            "permitted_by_formula": len(results),
            "remaining_s_at_hour": {
                str(h): n for h, n in results if h in (18, 24, 30, 552, 558, 714)
            },
            "absolute_session_cutoff_hour": 720,
        },
        assumptions=[
            "online",
            "remember-me disabled",
            "same existing SSO",
            "unchanged permissions and keys",
            "persistent sessions",
            "no eviction or operator termination",
            "no clock jumps",
        ],
        limitation="Source projection, no true 24h, 7d or 30d observation. Equality not sampled.",
    )


if __name__ == "__main__":
    print(json.dumps(model(), indent=2))

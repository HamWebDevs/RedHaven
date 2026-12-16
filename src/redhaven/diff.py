"""Re-scan diffing: what is new, fixed or still present since last time."""

from __future__ import annotations


def _key(finding: dict) -> tuple[str, str]:
    # Title+target is stable across scans; evidence text (and therefore the
    # finding ID) can change while the underlying issue is the same.
    return (finding.get("title", ""), finding.get("target", ""))


def compare_results(old: dict, new: dict) -> dict:
    old_map = {_key(f): f for f in old.get("findings", [])}
    new_map = {_key(f): f for f in new.get("findings", [])}

    def titles(keys) -> list[str]:
        return sorted(
            f"[{new_map.get(k, old_map.get(k, {})).get('severity', '?').upper()}] {k[0]}"
            for k in keys
        )

    return {
        "previous_finished_at": old.get("finished_at", ""),
        "mode_before": old.get("mode"),
        "mode_after": new.get("mode"),
        "mode_note": ("Modes differ between scans, so 'fixed' may simply mean "
                      "a check did not run this time."
                      if old.get("mode") != new.get("mode") else ""),
        "score_before": old.get("posture_score"),
        "score_after": new.get("posture_score"),
        "score_delta": (new.get("posture_score", 0) - old.get("posture_score", 0))
        if isinstance(old.get("posture_score"), int) else None,
        "new_findings": titles(new_map.keys() - old_map.keys()),
        "fixed_findings": titles(old_map.keys() - new_map.keys()),
        "persisting_findings": titles(new_map.keys() & old_map.keys()),
    }

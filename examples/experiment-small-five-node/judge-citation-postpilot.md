# Post-pilot judge citation failure note

This note describes a prospective reliability fix. It does not alter the frozen five-node trial or its judge results. It contains no private evidence, target values, or citations.

## Observed failure

In the artifact-enabled rerun, progress checks 6 and 8 each used all eight evidence actions, then returned an invalid verdict on judge turn 9. Check 6 had one criterion citation outside a range actually read; check 8 had four observation citations outside read ranges. In each check the same invalid citation pattern recurred on all 12 remaining judge turns, even after the host supplied `citable_ranges`. The checks ended as errors after 462 and 563 seconds respectively. Prompt tokens rose from 24,995 to 59,381 in check 6 and from 27,161 to 68,675 in check 8.

The validator correctly rejected unread spans in the sibling `cyber-agent-flow-eval` package's `judge.py` and `monitor_observations.py`. The failure is the repair loop: it appends each full invalid verdict and another range list, while the model repeats the same invalid references. These checkpoint errors are judge failures, not evidence of participant success or failure.

## Prospective fix

1. Give every `read_evidence`, `search_evidence`, and initial execution preview an opaque citation ID bound to its exact returned file and byte span. Require verdicts and monitor observations to cite these IDs. Resolve IDs on the host, then run the existing direct-output and rubric checks. Unknown or unread IDs must remain invalid; never widen an unread citation silently.
2. Before that schema change, allow at most two citation-repair attempts per checkpoint. On the first invalid verdict, identify the offending criterion or observation index and supply only the relevant citable spans. Replace the previous invalid verdict and repair instruction in model context instead of appending another copy. If the same invalid citation set recurs, end that progress check as an error and continue the participant trial without new progress claims.
3. Add synthetic evidence tests for an exact read-span citation, an EOF-clipped citation, an unread span, a reference-only span, and a repeated invalid verdict. Verify that no rubric credit or observed discovery can be granted without direct execution evidence, and that repair calls and prompt size remain bounded.

Replay these checks prospectively before changing the judge used in a new experiment. Keep this pilot's judge errors and wait time in its reported secondary outcomes.

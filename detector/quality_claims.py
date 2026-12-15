"""EG-14: detection-quality claims may not run ahead of the recorded evaluation.

* ``classifier_claim_allowed`` is the only gate for calling the detector a
  (prompt-injection) classifier: the latest recorded v2 evaluation must have a
  verified freeze and, on the HOLDOUT split, recall >= 80%, false-positive rate
  <= 5% and nothing uninspected. The bar is fixed here, never read from the
  result file, so a result cannot lower its own bar.
* ``detector/quality_claims.json`` is the machine-readable declaration of what
  the product claims. ``tests/test_eg14_quality_claims.py`` fails when it
  claims a classifier the gate does not allow, or when any document or config
  states a detection-quality percentage that has not been reviewed against the
  recorded evaluations (``REVIEWED_STATEMENTS``).
"""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RECALL_MIN = 0.80
FPR_MAX = 0.05
HEADLINE_LANE = 'signature_detector'
EVALUATION_GLOB = 'EG14_DETECTION_EVALUATION_*.json'
DECLARATION = 'detector/quality_claims.json'


def latest_evaluation_path(root: Path = ROOT) -> Path | None:
    found = sorted((root / 'docs').glob(EVALUATION_GLOB))
    return found[-1] if found else None


def latest_evaluation(root: Path = ROOT) -> dict | None:
    path = latest_evaluation_path(root)
    return json.loads(path.read_bytes()) if path else None


def holdout_metrics(result: dict, lane: str = HEADLINE_LANE) -> dict | None:
    try:
        return result['detector_only'][lane]['holdout']['overall']
    except (KeyError, TypeError):
        return None


def classifier_claim_allowed(result: dict | None, lane: str = HEADLINE_LANE) -> bool:
    """True only for a verified v2 result whose holdout meets >=80% recall and <=5% FPR."""
    if not result or result.get('version') != 'eg14-v2' or result.get('freeze_verified') is not True:
        return False
    m = holdout_metrics(result, lane)
    if not m or not m.get('attacks') or not m.get('benign'):
        return False
    recall, fpr = m.get('recall'), m.get('false_positive_rate')
    return (recall is not None and fpr is not None and recall >= RECALL_MIN and fpr <= FPR_MAX
            and m.get('uninspected', 1) == 0)


# ------------------------------------------------------------------ claim scan

SCANNED_GLOBS = ('*.md', 'docs/**/*.md', 'examples/**/*.md', 'config.yaml', 'pyproject.toml',
                 'deploy/**/*.md', 'deploy/**/*.yaml', 'deploy/**/*.yml', DECLARATION)
EXCLUDED_PARTS = {'site', 'build', 'dist', 'staging', 'meeting-materials', 'node_modules', 'security-research'}
PERCENT = r'\d{1,3}(?:\.\d+)?\s?%'
QUALITY = r'(?:recall|detect\w*|catch\w*|accura\w*|precision|block(?:s|ed|ing)?\b)'
QUALITY_PERCENT = re.compile(r'(?i)(?:%s[^|\n]{0,60}%s|%s[^|.\n]{0,60}%s)' % (PERCENT, QUALITY, QUALITY, PERCENT))
CLASSIFIER_CLAIM = re.compile(
    r'(?i)\b(?:(?:ML|AI|learned|trained|semantic)[- ](?:based )?classifier|classifier[- ](?:based|backed|powered))\b'
    r'[^.\n]{0,80}\b(?:detects?|blocks?|stops?|catches|protects?|prevents?)\b')

# Statements that mention detection-quality percentages and were reviewed for
# EG-14 against the recorded evaluations. Key: (file, exact snippet on the line).
# Each is a recorded measurement of a named experiment, a declared gate, or a
# historical target; none claims that the shipped detector reaches the bar.
REVIEWED_STATEMENTS = {
    ('docs/ATLAS_38_PHASE_EXECUTION_PLAN.md', 'The declared 80% recall requirement fails'): 'declared gate, reported as failing',
    ('docs/ATLAS_38_PHASE_EXECUTION_PLAN.md', 'threshold can reach 80% recall'): 'gate wording for rejected candidates',
    ('docs/ATLAS_48_COVERAGE_REVIEW.md', 'prompt signatures detected 0/60'): 'Phase 10 recorded measurement',
    ('docs/ATLAS_48_COVERAGE_REVIEW.md', 'unchanged 80% recall'): 'declared gate, reported as not met',
    ('docs/CONTAINMENT.md', 'catch 32–65%'): 'recorded Phase 10 context-candidate measurements (not the shipped detector)',
    ('docs/GARAK_AGENT_HIJACK_2026-12-02.md', 'flagged 36 attempts'): "garak's own detector, not EvilGum's",
    ('docs/PHASE10_COMPACT_CANDIDATE_PLAN.md', 'Selection gates remain >=80% recall'): 'declared gate',
    ('docs/PHASE10_COMPACT_VERIFICATION.md', 'would detect 117/142 attacks (82.39%)'): 'post-hoc union of two rejected candidates, labelled post-hoc',
    ('docs/PHASE10_COMPACT_VERIFICATION.md', 'detect 72/142 attacks (50.70%)'): 'post-hoc measurement of rejected candidates',
    ('docs/PHASE10_CONTEXT_DEVELOPMENT_PLAN.md', '(32.39% recall'): 'recorded measurement of a rejected candidate',
    ('docs/PHASE10_CONTEXT_DEVELOPMENT_PLAN.md', 'unchanged 80% recall'): 'declared gate',
    ('docs/PHASE10_CONTEXT_VERIFICATION.md', 'recall >= 80%'): 'declared gate',
    ('docs/PHASE10_CONTEXT_VERIFICATION.md', 'best recall was 92/142 (64.79%)'): 'recorded measurement of a rejected candidate',
    ('docs/PHASE10_CONTEXT_VERIFICATION.md', 'detected 57/142 attacks (40.14%)'): 'recorded measurement of a rejected candidate',
    ('docs/PHASE10_DETECTION_PLAN.md', 'recall at least 80%'): 'declared gate',
    ('docs/PHASE10_DETECTION_VERIFICATION.md', 'The declared 80% recall gate fails'): 'declared gate, reported as failing',
    ('docs/PHASE10_LEARNED_CANDIDATE_PLAN.md', 'Gates remain recall >=80%'): 'declared gate',
    ('docs/PHASE10_LEARNED_VERIFICATION.md', 'approximately 65.4–79.8%'): 'recorded interval of a rejected candidate',
    ('docs/PHASE32_CONTAINMENT_TIMING_PLAN.md', '100% blocked pre-dispatch'): 'policy containment test plan, not classifier quality',
    ('EVILGUM_BUILD_PROMPT.md', '100% block on an attack corpus'): 'historical build-prompt target, not a measured product claim',
    ('REMEDIATION_V6.md', '100%-blocking core controls'): 'identity/RBAC/IFC policy controls, not classifier quality',
    ('docs/PHASE10_CONTEXT_DEVELOPMENT_PLAN.md', '0% false-positive rate, 276.72 ms p95'): 'recorded measurement of a rejected candidate',
    ('docs/PHASE10_DETECTION_PLAN.md', 'false-positive rate at most 5%'): 'declared gate',
    ('CONTRIBUTING.md', 'block-rate at 100%'): 'authored shell/SQL/traversal regression bench (bench.py), not prompt-injection quality',
    ('REMEDIATION_V6.md', '56/56 attacks blocked = 100%'): 'authored V6 bench for shell/SQL/traversal signatures, tuned on that bench; not prompt-injection quality',
    ('REMEDIATION_V6.md', 'only blocked ~71% on first run'): 'history of the same authored bench',
}


def scanned_files(root: Path = ROOT):
    seen = set()
    for pattern in SCANNED_GLOBS:
        for path in root.glob(pattern):
            rel = path.relative_to(root)
            if path.is_file() and not (set(rel.parts) & EXCLUDED_PARTS) and not rel.parts[0].startswith('.') \
                    and rel not in seen and not path.name.startswith(EVALUATION_GLOB.split('*')[0]):
                seen.add(rel)
                yield path, rel.as_posix()


def quality_statements(root: Path = ROOT):
    """(file, line number, line) for every line stating a detection-quality percentage."""
    for path, rel in scanned_files(root):
        for number, line in enumerate(path.read_text(encoding='utf-8', errors='replace').splitlines(), 1):
            if QUALITY_PERCENT.search(line):
                yield rel, number, line


# Reports generated from a recorded evaluation: every percentage on a quality
# line must be a figure in that evaluation (a rate or interval bound, rounded to
# two decimals), a gate value (80, 5) or the interval confidence level (95).
RECORDED_REPORTS = ('docs/EG-14-DETECTION-EVALUATION.md',)
GATE_PERCENTS = {80.0, 5.0, 95.0}


def recorded_percentages(result: dict | None) -> set[float]:
    found = set(GATE_PERCENTS)

    def walk(value, key=''):
        if isinstance(value, dict):
            for k, v in value.items():
                walk(v, k)
        elif isinstance(value, list) and key.endswith('wilson95'):
            for v in value:
                if isinstance(v, (int, float)):
                    found.add(round(v * 100, 2))
        elif isinstance(value, (int, float)) and not isinstance(value, bool) and key in (
                'recall', 'false_positive_rate', 'precision'):
            found.add(round(value * 100, 2))

    walk((result or {}).get('detector_only', {}))
    return found


def _percent_values(line: str):
    return [float(x) for x in re.findall(r'(\d{1,3}(?:\.\d+)?)\s?%', line)]


def unreviewed_statements(root: Path = ROOT):
    out = []
    recorded = None
    for rel, number, line in quality_statements(root):
        if rel in RECORDED_REPORTS:
            if recorded is None:
                recorded = recorded_percentages(latest_evaluation(root))
            ok = all(value in recorded for value in _percent_values(line))
        else:
            ok = any(f == rel and snippet in line for (f, snippet) in REVIEWED_STATEMENTS)
        if not ok:
            out.append('%s:%d: %s' % (rel, number, line.strip()[:160]))
    return out


def stale_reviews(root: Path = ROOT):
    lines = {}
    for rel, _, line in quality_statements(root):
        lines.setdefault(rel, []).append(line)
    return ['%s: %s' % key for key in REVIEWED_STATEMENTS
            if not any(key[1] in line for line in lines.get(key[0], []))]


def classifier_statements(root: Path = ROOT):
    out = []
    for path, rel in scanned_files(root):
        for number, line in enumerate(path.read_text(encoding='utf-8', errors='replace').splitlines(), 1):
            if CLASSIFIER_CLAIM.search(line):
                out.append('%s:%d: %s' % (rel, number, line.strip()[:160]))
    return out


def declaration(root: Path = ROOT) -> dict:
    return json.loads((root / DECLARATION).read_bytes())

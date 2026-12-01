# Phase 6 verification — transform-aware data flow

Status: implemented and verified locally; production continues to require coarse mode until the full gateway suite runs in a compatible environment.

Value-mode fingerprints now cover literal values, base64, URL-safe base64, hex, URL quoting, and concatenated token chunks under a strict token bound. Unrelated values remain unmatched. The previous base64 design-limit test is no longer marked expected-failure.

This is deterministic transform-aware tracking. Encryption, lossy transformations, model paraphrase, and unknown codecs remain outside coverage and must not be marketed as universally prevented.

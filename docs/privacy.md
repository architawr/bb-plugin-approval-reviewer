# Reviewer privacy

The plugin executes the original approval operation unchanged. It creates a
separate review view, masking recognizable credentials before reviewer or
pre-screen transmission and before plugin trace, history and log output. Masking
covers common assignments, Authorization header values, URL credentials,
recognizable token formats and private-key blocks. This is best-effort pattern
matching; other private information can remain visible.

Review context contains bounded, relevant action and permission excerpts from
user messages in chronological order. It omits thread titles and unrelated
sentences. A newest relevant cancellation blocks replay of earlier allowances
through same-request and file-change caches and skips pre-screen allows. The
reviewer receives the cancellation; without a model reviewer, the request stays
with the user. A newer action-specific instruction resumes normal assessment.

Without a matching always-allow rule, missing intent or missing, blocked,
truncated or materially hidden inspected script content leaves the request with
the user. Always-deny and deny-unless-I-ask rules take precedence over always-allow.

This does not scrub existing traces or provider-native histories, isolate the
worker filesystem, or inspect every possible execution form. Files can change
between review and execution.
